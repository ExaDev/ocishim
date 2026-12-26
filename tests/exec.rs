#![forbid(unsafe_code)]
#![cfg(unix)]
//! Pod boot, `exec()`, `docker run` and `docker commit` of the `fabricd` runtime, against a control socket that checks the wire form.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{
    attributes, ints, numbered, text, texts, variables, FakeFabricd, Guest, Value, Wait,
    CAPABILITIES, GIVING, SNAPSHOT_ROOT, VM_ATTACH_BIND, VM_BOOT, VM_BOOT_INTERACTIVE,
    VM_DETACH_BIND, VM_EXEC, VM_ID, VM_PUBLISH_PORT, VM_REPLACE_SECRETS, VM_SHELL, VM_SNAPSHOT,
    VM_STOP, VM_WAIT,
};
use fabric_schema::exec::{
    DroppedCapabilities, ResourceLimit, SelfSyscallState, SignalState, StdioMode,
};
use fabric_schema::otel::W3cTraceContext;
use fabric_schema::runtime::ArtifactRoot;
use fabric_traits::{ContainerRuntime, ExecSpec, FabricError, FabricResult, LoopbackScope};
use ocishim::{
    captured_process_state, BuildkitSecretSpec, ContainerdShimFabricV2, DockerRunRequest,
    ExecEvent, ExecOutput, ExecProcess, FabricDaemonConfig, FabricDaemonRuntime, HostBind,
    MockOciRegistryServer, OciPullPolicy, OciRegistryClient, RunCommandSpec, EMPTY_DIR_SOURCE,
};

const KERNEL: &[u8] = b"kernel";
const GUEST_INIT: &[u8] = b"\x7fELF-guest-init";

struct Host {
    dir: tempfile::TempDir,
    fabricd: FakeFabricd,
    registry: MockOciRegistryServer,
    runtime: FabricDaemonRuntime,
}

fn layer(path: &str, data: &[u8]) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o755);
    header.set_size(u64::try_from(data.len()).expect("size"));
    let mut tar = tar::Builder::new(Vec::new());
    tar.append_data(&mut header, path, data).expect("append");
    tar.into_inner().expect("tar")
}

async fn host(guest: Guest) -> Host {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("vmlinux"), KERNEL).expect("kernel");
    std::fs::write(dir.path().join("init"), GUEST_INIT).expect("init");
    let registry = MockOciRegistryServer::start().await.expect("registry");
    registry
        .publish_image(
            "library/app",
            "v1",
            vec![(
                "application/vnd.oci.image.layer.v1.tar".into(),
                layer("bin/app", b"app-binary"),
                false,
            )],
            None,
        )
        .expect("publish");
    let fabricd = FakeFabricd::start(dir.path(), guest);
    let mut cfg = FabricDaemonConfig::host_default(fabricd.socket.clone());
    cfg.kernel_path = Some(dir.path().join("vmlinux"));
    cfg.guest_init_path = Some(dir.path().join("init"));
    cfg.registry_endpoint = Some(registry.endpoint());
    cfg.work_dir = dir.path().join("work");
    // Literals the requests are compared with, whatever the machine the tests run on.
    cfg.runtime_id = "core.kvm".into();
    cfg.target_arch = "amd64".into();
    cfg.vcpus = 3;
    cfg.memory_bytes = 128 << 20;
    let runtime = FabricDaemonRuntime::new(cfg);
    Host {
        dir,
        fabricd,
        registry,
        runtime,
    }
}

async fn host_with_pod(guest: Guest) -> Host {
    let host = host(guest).await;
    let image = host.runtime.resolve_oci("app:v1").await.expect("resolve");
    host.runtime
        .create_pod_microvm("pod-1", &image)
        .await
        .expect("create pod");
    host
}

fn spec(argv: &[&str]) -> ExecSpec {
    ExecSpec {
        argv: argv.iter().map(|s| (*s).to_string()).collect(),
        env: vec![("LANG".into(), "C".into())],
        cwd: "/srv".into(),
        uid: 0,
        gid: 0,
        pty: false,
        memoize_hermetic: false,
        trace: None,
        state: captured_process_state(),
    }
}

fn work_files(host: &Host) -> usize {
    std::fs::read_dir(host.dir.path().join("work")).map_or(0, Iterator::count)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Only an interactive microVM has the guest agent `exec()` talks to.
#[tokio::test]
async fn a_pod_boots_with_a_guest_agent_and_its_image() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    let [boot] = host
        .fabricd
        .requests(VM_BOOT_INTERACTIVE)
        .try_into()
        .expect("one boot");
    assert!(host.fabricd.requests(common::VM_BOOT).is_empty());

    assert_eq!(
        boot.field(0),
        &text(&host.dir.path().join("vmlinux").display().to_string())
    );
    let Value::Text(initrd) = boot.field(1) else {
        panic!("no initrd in {boot:?}");
    };
    let initrd = std::fs::read(Path::new(initrd)).expect("initrd exists while the pod runs");
    assert!(contains(&initrd, b"bin/app\0"));
    assert!(contains(&initrd, b"app-binary"));
    assert!(contains(&initrd, GUEST_INIT));
    assert!(
        !contains(&initrd, b"run.json"),
        "a run spec would power the pod off"
    );
    let Value::Text(cmdline) = boot.field(2) else {
        panic!("no command line in {boot:?}");
    };
    assert!(!cmdline.contains("fabric.run="), "{cmdline}");
    assert!(
        !cmdline.contains("console="),
        "fabricd knows its runtime's console: {cmdline}"
    );
    assert_eq!(
        boot.fields.len(),
        8,
        "the optional fields 8 to 12 are left out"
    );
    assert_eq!(boot.field(3), &Value::Int(3), "vcpus");
    assert!(
        initrd.len() < (2 << 20),
        "one huge page of archive, and one for what it unpacks to, come with the 128 MiB"
    );
    assert_eq!(boot.field(4), &Value::Int(132 << 20), "memory in bytes");
    assert_eq!(boot.field(5), &text("core.kvm"), "runtime id");
    assert_eq!(boot.field(6), &Value::Null, "workspace directory");
    assert_eq!(boot.field(7), &Value::Bool(false), "rosetta");
    assert_eq!(
        boot.field(9),
        &Value::Null,
        "the image is the root, not a disk"
    );

    host.runtime.stop_container_vm("pod-1").await.expect("stop");
    let [stop] = host.fabricd.requests(VM_STOP).try_into().expect("one stop");
    assert_eq!(stop.fields, [text(VM_ID)]);
    assert_eq!(work_files(&host), 0, "the initrd goes with the pod");
}

#[tokio::test]
async fn a_pod_needs_an_image_this_runtime_pulled() {
    let host = host(Guest::Echo { exit_code: 0 }).await;
    let elsewhere: ArtifactRoot =
        OciRegistryClient::new(host.registry.endpoint(), OciPullPolicy::Permissive)
            .pull_image("library/app", "v1")
            .await
            .expect("pull with another client")
            .artifact_root;
    let err = host
        .runtime
        .create_pod_microvm("pod-1", &elsewhere)
        .await
        .expect_err("its layers are not here");
    assert!(matches!(err, FabricError::NotFound(_)), "{err}");
    assert!(host.fabricd.requests(VM_BOOT_INTERACTIVE).is_empty());
}

#[tokio::test]
async fn a_pod_id_is_used_once() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    let image = host.runtime.resolve_oci("app:v1").await.expect("resolve");
    let err = host
        .runtime
        .create_pod_microvm("pod-1", &image)
        .await
        .expect_err("the first microVM would be lost");
    assert!(matches!(err, FabricError::InvalidState(_)), "{err}");
    assert_eq!(host.fabricd.requests(VM_BOOT_INTERACTIVE).len(), 1);
}

#[tokio::test]
async fn a_command_with_collected_output_runs_through_vm_exec() {
    let host = host_with_pod(Guest::Exec {
        exit_code: 3,
        stdout: b"out\xff".to_vec(),
        stderr: b"err".to_vec(),
    })
    .await;
    let mut request = spec(&["/bin/app", "--check"]);
    request.trace = Some(W3cTraceContext {
        trace_id: [0xab; 16],
        span_id: [0x01; 8],
        trace_flags: 1,
        tracestate: Some("vendor=1".into()),
        baggage: vec![("tenant".into(), "a, b=1".into())],
    });
    let handle = host.runtime.exec("pod-1", request).await.expect("exec");
    let [sent] = host.fabricd.requests(VM_EXEC).try_into().expect("one exec");
    let traceparent = format!("00-{}-{}-01", "ab".repeat(16), "01".repeat(8));
    assert_eq!(
        sent.fields,
        [
            text(VM_ID),
            texts(&["/bin/app", "--check"]),
            text("/srv"),
            variables(&[
                ("LANG", "C"),
                ("TRACEPARENT", &traceparent),
                ("TRACESTATE", "vendor=1"),
                ("BAGGAGE", "tenant=a%2C%20b=1"),
            ]),
            Value::Bytes(Vec::new()),
            Value::Bytes(handle.exec_id.to_vec()),
            attributes(0, 0, &[], 0o022),
        ]
    );
    let Some(ExecProcess::Finished(output)) = host.runtime.take_exec(handle.exec_id).await else {
        panic!("a finished process");
    };
    assert_eq!(
        output,
        ExecOutput {
            exit_code: 3,
            stdout: b"out\xff".to_vec(),
            stderr: b"err".to_vec()
        }
    );
    assert!(
        host.runtime.take_exec(handle.exec_id).await.is_none(),
        "taken once"
    );
}

#[tokio::test]
async fn a_terminal_runs_through_vm_shell() {
    let host = host_with_pod(Guest::Echo { exit_code: 7 }).await;
    let mut request = spec(&["/bin/sh", "-i"]);
    request.pty = true;
    let tty = StdioMode::Tty {
        rows: 50,
        cols: 132,
    };
    (
        request.state.stdin,
        request.state.stdout,
        request.state.stderr,
    ) = (tty, tty, tty);
    let handle = host.runtime.exec("pod-1", request).await.expect("exec");
    let [sent] = host
        .fabricd
        .requests(VM_SHELL)
        .try_into()
        .expect("one shell");
    assert_eq!(
        sent.fields,
        [
            text(VM_ID),
            texts(&["/bin/sh", "-i"]),
            text("/srv"),
            Value::Bool(true),
            Value::Int(50),
            Value::Int(132),
            variables(&[("LANG", "C")]),
            Value::Bytes(handle.exec_id.to_vec()),
            attributes(0, 0, &[], 0o022),
        ]
    );

    let Some(ExecProcess::Running(session)) = host.runtime.take_exec(handle.exec_id).await else {
        panic!("a running process");
    };
    let (mut input, mut events) = session.split();
    input.write(b"typed").await.expect("write");
    assert_eq!(
        events.next().await.expect("event"),
        ExecEvent::Stdout(b"typed".to_vec())
    );
    input.resize(24, 80).await.expect("resize");
    assert_eq!(
        events.next().await.expect("event"),
        ExecEvent::Stderr(b"24x80".to_vec())
    );
    input.close().await.expect("close");
    assert_eq!(events.next().await.expect("event"), ExecEvent::Exit(7));
}

#[tokio::test]
async fn a_running_process_is_signalled_by_its_id() {
    let host = host_with_pod(Guest::Stay).await;
    let mut request = spec(&["/bin/app"]);
    request.state.stdin = StdioMode::Pipe;
    let handle = host.runtime.exec("pod-1", request).await.expect("exec");
    let err = host
        .runtime
        .signal_exec("pod-1", [0; 16], 15, false)
        .await
        .expect_err("no such process");
    assert!(matches!(err, FabricError::InvalidState(_)), "{err}");
    host.runtime
        .signal_exec("pod-1", handle.exec_id, 15, true)
        .await
        .expect("signal");
    let sent = host.fabricd.signals().pop().expect("a signal");
    assert_eq!(
        sent.fields,
        [
            text(VM_ID),
            Value::Bytes(handle.exec_id.to_vec()),
            Value::Int(15),
            Value::Bool(true),
        ]
    );
    let Some(ExecProcess::Running(session)) = host.runtime.take_exec(handle.exec_id).await else {
        panic!("a running process");
    };
    let (_input, mut events) = session.split();
    assert_eq!(events.next().await.expect("event"), ExecEvent::Exit(143));
}

#[tokio::test]
async fn piped_input_streams_without_a_terminal() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    let mut request = spec(&["/bin/cat"]);
    request.env.clear();
    request.state.stdin = StdioMode::Pipe;
    let handle = host.runtime.exec("pod-1", request).await.expect("exec");
    let [sent] = host
        .fabricd
        .requests(VM_SHELL)
        .try_into()
        .expect("one shell");
    assert_eq!(sent.field(1), &texts(&["/bin/cat"]));
    assert_eq!(sent.field(3), &Value::Bool(false));
    assert_eq!((sent.field(4), sent.field(5)), (&Value::Null, &Value::Null));

    let Some(ExecProcess::Running(session)) = host.runtime.take_exec(handle.exec_id).await else {
        panic!("a running process");
    };
    let (mut input, mut events) = session.split();
    // More than one frame, so the split into frames is seen to keep every byte in order.
    let sent: Vec<u8> = (0..300_000u32).map(|i| i.to_le_bytes()[0]).collect();
    let writer = async {
        input.write(&sent).await.expect("write");
        input.close().await.expect("close");
    };
    let reader = async {
        let mut got = Vec::new();
        loop {
            match events.next().await.expect("event") {
                ExecEvent::Stdout(data) => got.extend(data),
                ExecEvent::Stderr(data) => panic!("stderr {data:?}"),
                ExecEvent::Exit(code) => return (got, code),
            }
        }
    };
    let ((), (got, code)) = tokio::join!(writer, reader);
    assert_eq!(code, 0);
    assert!(
        got == sent,
        "{} of {} bytes came back in order",
        got.len(),
        sent.len()
    );
}

#[tokio::test]
async fn a_guest_that_vanishes_has_no_exit_status() {
    let host = host_with_pod(Guest::Vanish).await;
    let mut request = spec(&["/bin/app"]);
    request.state.stdin = StdioMode::Pipe;
    let handle = host.runtime.exec("pod-1", request).await.expect("exec");
    let Some(ExecProcess::Running(session)) = host.runtime.take_exec(handle.exec_id).await else {
        panic!("a running process");
    };
    let (_input, mut events) = session.split();
    let err = events.next().await.expect_err("the stream just ends");
    assert!(matches!(err, FabricError::Transport(_)), "{err}");
}

#[tokio::test]
async fn a_refusal_from_the_guest_reaches_the_caller() {
    let host = host_with_pod(Guest::Refuse("agent is gone")).await;
    let collected = host.runtime.exec("pod-1", spec(&["/bin/app"])).await;
    assert!(collected
        .expect_err("exec")
        .to_string()
        .contains("agent is gone"));
    let mut request = spec(&["/bin/app"]);
    request.state.stdin = StdioMode::Pipe;
    let streamed = host.runtime.exec("pod-1", request).await;
    assert!(streamed
        .expect_err("shell")
        .to_string()
        .contains("agent is gone"));
}

#[tokio::test]
async fn an_exec_needs_a_pod_and_a_command() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    let err = host
        .runtime
        .exec("pod-2", spec(&["/bin/app"]))
        .await
        .expect_err("no such pod");
    assert!(matches!(err, FabricError::NotFound(_)), "{err}");
    let err = host
        .runtime
        .exec("pod-1", spec(&[]))
        .await
        .expect_err("no command");
    assert!(matches!(err, FabricError::InvalidState(_)), "{err}");

    let mut request = spec(&["/bin/app"]);
    request.env.push(("A=B".into(), "C".into()));
    let err = host
        .runtime
        .exec("pod-1", request)
        .await
        .expect_err("the guest would take it as another variable");
    assert!(matches!(err, FabricError::InvalidState(_)), "{err}");
    assert!(host.fabricd.requests(VM_EXEC).is_empty());
}

/// The index of `process` is 6 in `VmExec` and 8 in `VmShell`, and its fields are numbered as in `ProcessAttributes`.
#[tokio::test]
async fn the_whole_process_state_reaches_the_guest() {
    let mut request = spec(&["/bin/app"]);
    request.uid = 1000;
    request.gid = 1001;
    request.state.umask = 0o077;
    request.state.groups = vec![27, 1002];
    request.state.signals = SignalState {
        blocked: 1 << 9,
        ignored: 1 << 63,
    };
    request.state.rlimits = vec![ResourceLimit {
        resource: 7,
        soft: 1024,
        hard: u64::MAX,
    }];
    request.state.dropped_caps = DroppedCapabilities {
        bounding: !1,
        inheritable: u64::MAX,
        ambient: 1 << 40,
    };
    let expected = numbered(vec![
        Value::Int(1000),
        Value::Int(1001),
        ints(&[27, 1002]),
        Value::Int(0o077),
        numbered(vec![Value::Int(1 << 9), Value::Int(1 << 63)]),
        Value::Array(vec![numbered(vec![
            Value::Int(7),
            Value::Int(1024),
            Value::Int(u64::MAX.into()),
        ])]),
        numbered(vec![
            Value::Int((u64::MAX - 1).into()),
            Value::Int(u64::MAX.into()),
            Value::Int(1 << 40),
        ]),
    ]);

    let host = host_with_pod(Guest::Exec {
        exit_code: 0,
        stdout: Vec::new(),
        stderr: Vec::new(),
    })
    .await;
    host.runtime
        .exec("pod-1", request.clone())
        .await
        .expect("collected");
    let [sent] = host.fabricd.requests(VM_EXEC).try_into().expect("one exec");
    assert_eq!(sent.field(6), &expected);

    let host = host_with_pod(Guest::Stay).await;
    request.state.stdin = StdioMode::Pipe;
    host.runtime.exec("pod-1", request).await.expect("streamed");
    let [sent] = host
        .fabricd
        .requests(VM_SHELL)
        .try_into()
        .expect("one shell");
    assert_eq!(sent.field(8), &expected);
}

#[tokio::test]
async fn state_no_process_can_have_is_refused_before_it_is_sent() {
    type Change = fn(&mut ExecSpec);
    let changes: [(&str, Change); 4] = [
        ("umask", |s| s.state.umask = 0o1000),
        ("user", |s| s.uid = u32::MAX),
        ("limit", |s| {
            s.state.rlimits = vec![ResourceLimit {
                resource: 7,
                soft: 2,
                hard: 1,
            }];
        }),
        ("terminal without a pty", |s| {
            s.state.stdin = StdioMode::Tty { rows: 1, cols: 1 }
        }),
    ];
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    for (what, change) in changes {
        let mut request = spec(&["/bin/app"]);
        change(&mut request);
        let err = host.runtime.exec("pod-1", request).await.expect_err(what);
        assert!(
            matches!(err, FabricError::Schema(_) | FabricError::Unsupported(_)),
            "{what}: {err}"
        );
    }
    assert!(host.fabricd.requests(VM_EXEC).is_empty());
    assert!(host.fabricd.requests(VM_SHELL).is_empty());
}

/// Such a daemon would skip the fields it does not know and run the command as root.
#[tokio::test]
async fn a_daemon_that_ignores_process_state_gets_no_pod() {
    let host = host(Guest::Stay).await;
    let image = host.runtime.resolve_oci("app:v1").await.expect("resolve");
    let mut reports = vec![(None, CAPABILITIES[0])];
    for missing in CAPABILITIES {
        let mut others = CAPABILITIES.to_vec();
        others.retain(|name| *name != missing);
        reports.push((Some(others), missing));
    }
    for (report, missing) in reports {
        host.fabricd.report(report);
        let err = host
            .runtime
            .create_pod_microvm("pod-1", &image)
            .await
            .expect_err("too old");
        assert!(
            matches!(&err, FabricError::Unsupported(why) if why.contains(missing)),
            "{err}"
        );
    }
    assert!(host.fabricd.requests(VM_BOOT_INTERACTIVE).is_empty());
    assert_eq!(work_files(&host), 0);
}

/// What a caller captured about its own terminal is not a request to change the guest.
#[test]
fn the_reference_state_is_plain() {
    let SelfSyscallState {
        umask,
        groups,
        rlimits,
        foreground_pgid,
        ..
    } = captured_process_state();
    assert_eq!(
        (umask, groups.len(), rlimits.len(), foreground_pgid),
        (0o022, 0, 0, None)
    );
}

#[tokio::test]
async fn results_go_with_their_pod() {
    let host = host_with_pod(Guest::Exec {
        exit_code: 0,
        stdout: Vec::new(),
        stderr: Vec::new(),
    })
    .await;
    let first = host
        .runtime
        .exec("pod-1", spec(&["/bin/app"]))
        .await
        .expect("exec")
        .exec_id;
    let second = host
        .runtime
        .exec("pod-1", spec(&["/bin/app"]))
        .await
        .expect("exec")
        .exec_id;
    assert_ne!(first, second);
    host.runtime.stop_container_vm("pod-1").await.expect("stop");
    assert!(host.runtime.take_exec(first).await.is_none());
    assert!(host.runtime.take_exec(second).await.is_none());
}

/// Everything a running pod is given.
async fn give(rt: &FabricDaemonRuntime, pod_id: &str) -> [(&'static str, FabricResult<()>); 3] {
    [
        ("vm_binds", rt.attach_bind_mount(pod_id, "/a", "/b").await),
        (
            "vm_publish",
            rt.publish_port(pod_id, 80, LoopbackScope::Isolated).await,
        ),
        (
            "vm_secrets",
            rt.update_pod_secrets(pod_id, [("k".into(), vec![1])].into())
                .await,
        ),
    ]
}

/// The requests that give a running pod something.
fn gifts(host: &Host) -> usize {
    [VM_ATTACH_BIND, VM_PUBLISH_PORT, VM_REPLACE_SECRETS]
        .iter()
        .map(|op| host.fabricd.requests(*op).len())
        .sum()
}

#[tokio::test]
async fn secrets_replace_those_of_the_running_pod() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    let secrets = [
        ("tls.key".to_string(), vec![0, 0xff]),
        ("token".to_string(), b"v2".to_vec()),
    ];
    host.runtime
        .update_pod_secrets("pod-1", secrets.into())
        .await
        .expect("secrets");

    let secret = |name: &str, value: &[u8]| {
        Value::Map(vec![
            (Value::Int(0), text(name)),
            (Value::Int(1), Value::Bytes(value.to_vec())),
        ])
    };
    let files = Value::Array(vec![secret("tls.key", &[0, 0xff]), secret("token", b"v2")]);
    let [request] = &host.fabricd.requests(VM_REPLACE_SECRETS)[..] else {
        panic!("not one request");
    };
    assert_eq!(request.fields, [text(VM_ID), files]);
}

#[tokio::test]
async fn a_bind_mount_reaches_the_running_pod() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    host.runtime
        .attach_bind_mount("pod-1", "/srv/data", "/data")
        .await
        .expect("bind mount");

    let [request] = &host.fabricd.requests(VM_ATTACH_BIND)[..] else {
        panic!("not one request");
    };
    let expected = [
        text(VM_ID),
        text("/srv/data"),
        text("/data"),
        Value::Bool(false),
    ];
    assert_eq!(request.fields[..4], expected);
    assert_eq!(request.field(4), &Value::Null);
}

#[tokio::test]
async fn a_bind_mount_of_a_container_is_taken_away_again() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    let bind = HostBind {
        source: "/srv/data".into(),
        target: "/data".into(),
        read_only: true,
    };
    let runtime = &host.runtime;
    runtime
        .attach_bind("pod-1", &bind, None)
        .await
        .expect("mount");
    runtime
        .detach_bind("pod-1", "/data", None)
        .await
        .expect("unmount");
    let detached = runtime.detach_bind("pod-1", "/data", None).await;
    assert!(detached.is_err(), "it is not there any more");

    let [attach] = &host.fabricd.requests(VM_ATTACH_BIND)[..] else {
        panic!("not one request");
    };
    assert_eq!(attach.field(3), &Value::Bool(true));
    let detach = &host.fabricd.requests(VM_DETACH_BIND)[0];
    assert_eq!(detach.fields[..2], [text(VM_ID), text("/data")]);
    assert_eq!(detach.field(2), &Value::Null);
}

/// An `emptyDir` is a directory of the host for this pod alone, which any user in the pod can write to and which goes with the pod.
#[tokio::test]
async fn an_empty_dir_is_there_until_the_pod_stops() {
    use std::os::unix::fs::PermissionsExt;

    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    let before = work_files(&host);
    for target in ["/emptydir", "/scratch"] {
        host.runtime
            .attach_bind_mount("pod-1", EMPTY_DIR_SOURCE, target)
            .await
            .expect("emptyDir");
    }

    let sources: Vec<PathBuf> = host
        .fabricd
        .requests(VM_ATTACH_BIND)
        .iter()
        .map(|request| match request.field(1) {
            Value::Text(source) => PathBuf::from(source),
            other => panic!("the source {other:?}"),
        })
        .collect();
    let mode = |path: &Path| {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(sources.len(), 2);
    assert_ne!(sources[0], sources[1]);
    for source in &sources {
        assert!(source.starts_with(host.dir.path()));
        assert_eq!(std::fs::read_dir(source).expect("directory").count(), 0);
        assert_eq!(mode(source), 0o777);
        // Another user of the host cannot get to it.
        assert_eq!(mode(source.parent().expect("parent")), 0o700);
        std::fs::write(source.join("file"), "x").expect("write");
    }

    host.runtime.stop_container_vm("pod-1").await.expect("stop");
    assert!(work_files(&host) < before);
    assert!(sources.iter().all(|source| !source.exists()));
}

#[tokio::test]
async fn a_port_is_published_with_its_scope() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    let scopes = [LoopbackScope::Isolated, LoopbackScope::MeshShared];
    for scope in scopes {
        host.runtime
            .publish_port("pod-1", 8080, scope)
            .await
            .expect("port");
    }

    let sent: Vec<Vec<Value>> = host
        .fabricd
        .requests(VM_PUBLISH_PORT)
        .into_iter()
        .map(|request| request.fields)
        .collect();
    let expected = |scope| {
        vec![
            text(VM_ID),
            Value::Int(8080),
            Value::Int(8080),
            Value::Int(scope),
        ]
    };
    assert_eq!(sent, [expected(0), expected(1)]);
}

/// A daemon that does not know a request must not be sent it, but it still runs pods.
#[tokio::test]
async fn a_daemon_without_a_capability_is_not_sent_its_request() {
    let host = host(Guest::Echo { exit_code: 0 }).await;
    let older = CAPABILITIES.to_vec();
    host.fabricd.report(Some(older.clone()));
    let image = host.runtime.resolve_oci("app:v1").await.expect("resolve");
    let created = host.runtime.create_pod_microvm("pod-1", &image).await;
    created.expect("create pod");

    for (needed, result) in give(&host.runtime, "pod-1").await {
        let err = result.expect_err(needed);
        assert!(
            matches!(&err, FabricError::Unsupported(message) if message.contains(needed)),
            "{needed}: {err}"
        );
    }
    assert_eq!(gifts(&host), 0);

    for only in &GIVING {
        let mut some = older.clone();
        some.push(only);
        host.fabricd.report(Some(some));
        for (needed, result) in give(&host.runtime, "pod-1").await {
            assert_eq!(result.is_ok(), needed == *only, "{needed} with {only}");
        }
    }
}

#[tokio::test]
async fn what_the_daemon_refuses_is_an_error() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;
    host.fabricd.refuse_gifts(true);
    for (what, result) in give(&host.runtime, "pod-1").await {
        let err = result.expect_err(what).to_string();
        assert!(err.contains("does not take this"), "{what}: {err}");
    }
    assert_eq!(gifts(&host), 3);
    for (what, result) in give(&host.runtime, "pod-2").await {
        let err = result.expect_err(what);
        assert!(matches!(err, FabricError::NotFound(_)), "{what}: {err}");
    }
    assert_eq!(gifts(&host), 3);
}

/// `fabricd` replaces the whole set, so a second secret must not take the first away.
#[tokio::test]
async fn a_buildkit_secret_is_added_to_those_before_it() {
    let host = host(Guest::Echo { exit_code: 0 }).await;
    let runtime = Arc::new(host.runtime);
    let shim = ContainerdShimFabricV2::new(Arc::clone(&runtime));
    let secret = |id: &str| BuildkitSecretSpec {
        id: id.into(),
        target_path: format!("/run/secrets/{id}"),
        nlink: 1,
        nosuid: true,
        nodev: true,
        noexec: true,
        tmpfs_unshared: true,
        excluded_from_layer2: true,
    };
    let request = DockerRunRequest {
        container_id: "build".into(),
        image_ref: "app:v1".into(),
        bind_mounts: Vec::new(),
        published_ports: Vec::new(),
        secrets: vec![secret("a"), secret("b")],
        loopback_scope: None,
    };
    shim.create_and_start(request.clone()).await.expect("start");
    let sent = || -> Vec<Vec<(Value, Value)>> {
        let requests = host.fabricd.requests(VM_REPLACE_SECRETS);
        let sets = requests.iter().map(|request| match request.field(1) {
            Value::Array(files) => files
                .iter()
                .map(|file| match file {
                    Value::Map(fields) => (fields[0].1.clone(), fields[1].1.clone()),
                    other => panic!("the secret {other:?}"),
                })
                .collect(),
            other => panic!("the secrets {other:?}"),
        });
        sets.collect()
    };
    // The request has no values, so there is nothing to give yet.
    assert!(sent().is_empty());

    for (id, value) in [("a", b"1"), ("b", b"2"), ("a", b"3")] {
        shim.mount_buildkit_secret("build", secret(id), value.to_vec())
            .await
            .expect("secret");
    }
    let file = |id: &str, value: &[u8]| (text(id), Value::Bytes(value.to_vec()));
    let expected = [
        vec![file("a", b"1")],
        vec![file("a", b"1"), file("b", b"2")],
        vec![file("a", b"3"), file("b", b"2")],
    ];
    assert_eq!(sent(), expected);
    assert!(!format!("{shim:?}").contains("[51]"), "a value is in Debug");

    // A new container with the same id does not get those of the old one.
    runtime.stop_container_vm("build").await.expect("stop");
    shim.create_and_start(request).await.expect("start again");
    shim.mount_buildkit_secret("build", secret("b"), b"4".to_vec())
        .await
        .expect("secret");
    assert_eq!(sent()[3], [file("b", b"4")]);
}

/// The console `fabric-guest-init` writes: framed lines, with kernel messages between them.
const SERIAL: &str = "booting\r\nFABRIC_GUEST_INIT_READY\r\nFABRIC_STDOUT:68656c6c6f0a\r\n[0.1] FABRIC_STDERR:6f6f70730a\r\nFABRIC_EXIT:7\r\n";

fn run(timeout: Duration) -> RunCommandSpec {
    RunCommandSpec {
        container_id: "run-1".into(),
        image_ref: "app:v1".into(),
        entrypoint_override: Some(vec!["/bin/app".into()]),
        cmd_override: Some(vec!["serve".into(), "--now".into()]),
        env_override: vec![("MODE".into(), "test".into())],
        cwd_override: Some("/srv".into()),
        target_arch: None,
        timeout,
    }
}

/// `docker run` boots with `VmBoot`, waits with `VmWait` and then stops the microVM.
#[tokio::test]
async fn a_container_command_runs_through_vm_boot_and_vm_wait() {
    let host = host(Guest::Echo { exit_code: 0 }).await;
    host.fabricd.set_wait(Wait::Exited(SERIAL.into()));

    let out = host
        .runtime
        .run_container_command(run(Duration::from_millis(1500)))
        .await
        .expect("run");
    assert_eq!(out.stdout, b"hello\n");
    assert_eq!(out.stderr, b"oops\n");
    assert_eq!(out.exit_code, Some(7));

    assert!(host.fabricd.requests(VM_BOOT_INTERACTIVE).is_empty());
    let [boot] = host.fabricd.requests(VM_BOOT).try_into().expect("one boot");
    assert_eq!(boot.fields.len(), 6, "VmBoot has six fields");
    assert_eq!(
        boot.field(0),
        &text(&host.dir.path().join("vmlinux").display().to_string())
    );
    let Value::Text(initrd_path) = boot.field(1) else {
        panic!("no initrd in {boot:?}");
    };
    assert!(initrd_path.starts_with(&host.dir.path().join("work").display().to_string()));
    assert_eq!(
        boot.field(2),
        &text("console=ttyS0 panic=-1 fabric.run=/fabric/run.json")
    );
    assert_eq!(boot.field(3), &Value::Int(3), "vcpus");
    assert_eq!(
        boot.field(4),
        &Value::Int(128 << 20),
        "memory in bytes, with nothing added for unpacking"
    );
    assert_eq!(boot.field(5), &text("core.kvm"), "runtime id");

    let [initrd] = host.fabricd.boot_initrds().try_into().expect("one initrd");
    assert!(contains(&initrd, b"fabric/run.json"));
    assert!(contains(&initrd, br#""argv":["/bin/app","serve","--now"]"#));
    assert!(contains(&initrd, br#"["MODE","test"]"#));
    assert!(contains(&initrd, br#""cwd":"/srv""#));

    let [wait] = host.fabricd.requests(VM_WAIT).try_into().expect("one wait");
    assert_eq!(wait.fields, [text(VM_ID), Value::Int(1500)]);

    let [stop] = host.fabricd.requests(VM_STOP).try_into().expect("one stop");
    assert_eq!(stop.fields, [text(VM_ID)]);
    assert!(!host.fabricd.is_running());
    assert_eq!(work_files(&host), 0, "the initrd goes with the run");
}

#[tokio::test]
async fn a_container_command_that_outlives_its_time_is_stopped() {
    let host = host(Guest::Echo { exit_code: 0 }).await;
    host.fabricd
        .set_wait(Wait::TimedOut("FABRIC_GUEST_INIT_READY\r\n".into()));

    let err = host
        .runtime
        .run_container_command(run(Duration::from_millis(250)))
        .await
        .expect_err("no exit before the time ran out");
    assert!(
        matches!(&err, FabricError::Transport(m) if m.contains("timed out after 250 ms")),
        "{err}"
    );
    let [wait] = host.fabricd.requests(VM_WAIT).try_into().expect("one wait");
    assert_eq!(wait.fields, [text(VM_ID), Value::Int(250)]);
    assert_eq!(host.fabricd.requests(VM_STOP).len(), 1);
    assert!(!host.fabricd.is_running());
    assert_eq!(work_files(&host), 0);
}

#[tokio::test]
async fn a_microvm_that_powers_off_without_an_exit_status_is_an_error() {
    let host = host(Guest::Echo { exit_code: 0 }).await;
    host.fabricd
        .set_wait(Wait::Exited("FABRIC_STDOUT:6869\r\n".into()));
    let err = host
        .runtime
        .run_container_command(run(Duration::from_secs(1)))
        .await
        .expect_err("the status is missing");
    assert!(
        matches!(&err, FabricError::Transport(m) if m.contains("FABRIC_EXIT")),
        "{err}"
    );
    assert!(!host.fabricd.is_running());
    assert_eq!(work_files(&host), 0);
}

#[tokio::test]
async fn a_refusal_to_wait_reaches_the_caller_and_the_microvm_is_stopped() {
    let host = host(Guest::Echo { exit_code: 0 }).await;
    host.fabricd.set_wait(Wait::Refuse("no such microVM"));
    let err = host
        .runtime
        .run_container_command(run(Duration::from_secs(1)))
        .await
        .expect_err("refused");
    assert!(
        matches!(&err, FabricError::Transport(m) if m.contains("VmWait") && m.contains("no such microVM")),
        "{err}"
    );
    assert_eq!(host.fabricd.requests(VM_STOP).len(), 1);
    assert_eq!(work_files(&host), 0);
}

/// `docker commit` is `VmSnapshot`, and each commit of a pod has a name of its own.
#[tokio::test]
async fn a_commit_snapshots_the_microvm() {
    let host = host_with_pod(Guest::Echo { exit_code: 0 }).await;

    let root = host.runtime.commit_merkle("pod-1").await.expect("commit");
    assert_eq!(root.0, SNAPSHOT_ROOT);
    host.runtime.commit_merkle("pod-1").await.expect("commit");

    let snapshots = host.fabricd.requests(VM_SNAPSHOT);
    let fields: Vec<_> = snapshots.iter().map(|s| s.fields.clone()).collect();
    assert_eq!(
        fields,
        [
            [text(VM_ID), text("commit-1")],
            [text(VM_ID), text("commit-2")]
        ]
    );
}

#[tokio::test]
async fn a_commit_needs_a_pod() {
    let host = host(Guest::Echo { exit_code: 0 }).await;
    let err = host
        .runtime
        .commit_merkle("pod-1")
        .await
        .expect_err("no microVM");
    assert!(matches!(err, FabricError::NotFound(_)), "{err}");
    assert!(host.fabricd.requests(VM_SNAPSHOT).is_empty());
}
