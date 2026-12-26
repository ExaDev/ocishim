#![forbid(unsafe_code)]
#![cfg(unix)]
//! The containerd task service, driven by containerd's own generated client over a real socket, with a stand-in for `fabricd` behind it.

mod common;

use std::time::Duration;

use common::task::{
    exec_spec, open_stdin, soon, Bundle, EventServer, OutputFifo, ShimServer, PATIENCE,
};
use common::{
    attributes, ints, numbered, text, texts, variables, FakeFabricd, Guest, Value, REFUSED_TARGET,
    VM_ATTACH_BIND, VM_BOOT_INTERACTIVE, VM_ID, VM_SHELL, VM_STOP,
};
use containerd_shim_protos::api;
use containerd_shim_protos::protobuf::{Message, MessageField};
use containerd_shim_protos::shim_async::TaskClient;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use ttrpc::context::{with_duration, Context};
use ttrpc::Code;

struct Shim {
    fabricd: FakeFabricd,
    events: EventServer,
    bundle: Bundle,
    client: TaskClient,
    address: String,
    server: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

fn ctx() -> Context {
    with_duration(PATIENCE)
}

async fn shim(guest: Guest) -> Shim {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = Bundle::new(dir.path());
    let ShimServer {
        fabricd,
        events,
        client,
        address,
        server,
    } = ShimServer::start(dir.path(), &bundle.path, guest).await;
    Shim {
        fabricd,
        events,
        bundle,
        client,
        address,
        server,
        _dir: dir,
    }
}

impl Shim {
    fn create_request(&self) -> api::CreateTaskRequest {
        api::CreateTaskRequest {
            id: "box".into(),
            bundle: self.bundle.path.display().to_string(),
            ..Default::default()
        }
    }

    async fn create(&mut self, request: api::CreateTaskRequest) {
        let stdout = request.stdout.clone();
        self.client
            .create(ctx(), &request)
            .await
            .expect("create the task");
        assert_eq!(
            self.events.next().await,
            format!("/tasks/create box {stdout}")
        );
    }

    async fn start(&mut self) {
        self.client
            .start(ctx(), &process("box", ""))
            .await
            .expect("start the task");
        assert_eq!(self.events.next().await, "/tasks/start box");
    }

    /// Create and start a task without streams.
    async fn run(guest: Guest) -> Self {
        let mut shim = shim(guest).await;
        shim.create(shim.create_request()).await;
        shim.start().await;
        shim
    }

    /// Add an exec without streams, and start it.
    async fn exec(&mut self, exec_id: &str, args: &[&str]) {
        self.client
            .exec(ctx(), &exec_request(exec_id, args))
            .await
            .expect("add the exec");
        assert_eq!(
            self.events.next().await,
            format!("/tasks/exec-added box {exec_id}")
        );
        self.client
            .start(ctx(), &process("box", exec_id))
            .await
            .expect("start the exec");
        assert_eq!(
            self.events.next().await,
            format!("/tasks/exec-started box {exec_id}")
        );
    }

    async fn wait(&self, exec_id: &str) -> u32 {
        let request = api::WaitRequest {
            id: "box".into(),
            exec_id: exec_id.into(),
            ..Default::default()
        };
        let response = self.client.wait(ctx(), &request).await.expect("wait");
        assert!(response.exited_at.is_some());
        response.exit_status
    }

    async fn state(&self, exec_id: &str) -> api::StateResponse {
        let request = api::StateRequest {
            id: "box".into(),
            exec_id: exec_id.into(),
            ..Default::default()
        };
        self.client.state(ctx(), &request).await.expect("state")
    }

    async fn kill(&self, exec_id: &str, signal: u32) -> ttrpc::Result<()> {
        self.signal(exec_id, signal, false).await
    }

    async fn signal(&self, exec_id: &str, signal: u32, all: bool) -> ttrpc::Result<()> {
        let request = api::KillRequest {
            id: "box".into(),
            exec_id: exec_id.into(),
            signal,
            all,
            ..Default::default()
        };
        self.client.kill(ctx(), &request).await.map(drop)
    }

    /// The id the guest knows each process by, in the order they were started.
    fn guest_ids(&self) -> Vec<Value> {
        let shells = self.fabricd.requests(VM_SHELL);
        shells.iter().map(|shell| shell.field(7).clone()).collect()
    }

    async fn delete(&self, exec_id: &str) -> ttrpc::Result<api::DeleteResponse> {
        let request = api::DeleteRequest {
            id: "box".into(),
            exec_id: exec_id.into(),
            ..Default::default()
        };
        self.client.delete(ctx(), &request).await
    }

    async fn shut_down(&self) {
        let request = api::ShutdownRequest {
            id: "box".into(),
            ..Default::default()
        };
        self.client
            .shutdown(ctx(), &request)
            .await
            .expect("shut down");
    }
}

fn process(id: &str, exec_id: &str) -> api::StartRequest {
    api::StartRequest {
        id: id.into(),
        exec_id: exec_id.into(),
        ..Default::default()
    }
}

fn exec_request(exec_id: &str, args: &[&str]) -> api::ExecProcessRequest {
    api::ExecProcessRequest {
        id: "box".into(),
        exec_id: exec_id.into(),
        spec: MessageField::some(exec_spec(args)),
        ..Default::default()
    }
}

#[track_caller]
fn refused<T: std::fmt::Debug>(result: ttrpc::Result<T>, code: Code) {
    match result {
        Err(ttrpc::Error::RpcStatus(status)) if status.code() == code => {}
        other => panic!("not refused with {code:?}: {other:?}"),
    }
}

/// `print` says what it was called with, `trap` survives signals, and anything else stays until it is ended.
fn guests(args: &[String]) -> Guest {
    match args.first().map(String::as_str) {
        Some("print") => Guest::Print {
            stdout: args[1..].join(" ").into_bytes(),
            stderr: b"warning".to_vec(),
            exit_code: 7,
        },
        Some("trap") => Guest::Trap,
        // More than a pipe holds.
        Some("flood") => Guest::Print {
            stdout: vec![b'x'; 4 << 20],
            stderr: Vec::new(),
            exit_code: 0,
        },
        _ => Guest::Stay,
    }
}

/// The life of a container with every stream, in the order `ctr run -i` goes through it.
#[tokio::test]
async fn a_container_runs_from_create_to_shutdown() {
    let mut shim = shim(Guest::Echo { exit_code: 3 }).await;
    let mut stdout = OutputFifo::new(&shim.bundle, "out");
    let stdin = shim.bundle.fifo("in");
    let request = api::CreateTaskRequest {
        stdin: stdin.clone(),
        stdout: stdout.path.clone(),
        ..shim.create_request()
    };
    shim.create(request).await;

    // The microVM boots on the bundle's own files, and the bundle says which one it is.
    let [boot] = shim
        .fabricd
        .requests(VM_BOOT_INTERACTIVE)
        .try_into()
        .expect("one boot");
    let Value::Text(initrd) = boot.field(1) else {
        panic!("no initramfs in {boot:?}");
    };
    let initramfs = std::fs::read(initrd).expect("initramfs");
    for expected in [&b"bin/app\0"[..], b"app-binary", b"guest-init"] {
        assert!(initramfs.windows(expected.len()).any(|w| w == expected));
    }
    let vm_file = shim.bundle.path.join("fabric-vm");
    assert_eq!(std::fs::read_to_string(&vm_file).expect("fabric-vm"), VM_ID);
    let state = shim.state("").await;
    assert_eq!(state.status.enum_value(), Ok(api::Status::CREATED));
    assert_eq!(state.bundle, shim.bundle.path.display().to_string());
    assert_eq!((&state.stdin, &state.stdout), (&stdin, &stdout.path));
    assert_ne!(state.pid, 0);
    assert!(shim.fabricd.requests(VM_SHELL).is_empty());

    shim.start().await;
    let [shell] = shim.fabricd.requests(VM_SHELL).try_into().expect("shell");
    assert_eq!(
        shell.fields[..4],
        [
            text(VM_ID),
            texts(&["/bin/app", "serve"]),
            text("/srv"),
            Value::Bool(false),
        ]
    );
    assert_eq!(shell.field(6), &variables(&[("LANG", "C")]));
    // It is the first process of a PID namespace.
    assert_eq!(shell.field(10), &Value::Bool(true));
    assert_eq!(
        shim.state("").await.status.enum_value(),
        Ok(api::Status::RUNNING)
    );

    let mut writer = open_stdin(&stdin);
    writer.write_all(b"hello").await.expect("write");
    stdout.expect(b"hello").await;
    // A client that lets go of the FIFO has not ended the input: only CloseIO has.
    drop(writer);
    let mut writer = open_stdin(&stdin);
    writer.write_all(b"again").await.expect("write again");
    stdout.expect(b"again").await;
    drop(writer);
    let close = api::CloseIORequest {
        id: "box".into(),
        stdin: true,
        ..Default::default()
    };
    shim.client.close_io(ctx(), &close).await.expect("close");
    assert_eq!(shim.wait("").await, 3);
    assert_eq!(shim.events.next().await, "/tasks/exit box box 3");
    assert!(!shim.fabricd.is_running());
    let state = shim.state("").await;
    assert_eq!(state.status.enum_value(), Ok(api::Status::STOPPED));
    assert_eq!(state.exit_status, 3);
    assert!(state.exited_at.is_some());

    // It has a task still, so it does not go away.
    shim.shut_down().await;
    let deleted = shim.delete("").await.expect("delete");
    assert_eq!(deleted.exit_status, 3);
    assert!(deleted.exited_at.is_some());
    assert_eq!(shim.events.next().await, "/tasks/delete box 3");
    assert!(!vm_file.exists());
    assert!(!std::path::Path::new(initrd).exists());
    refused(shim.delete("").await, Code::NOT_FOUND);

    shim.shut_down().await;
    soon(shim.server).await.expect("the server returns");
    shim.events.expect_no_more().await;
}

#[tokio::test]
async fn an_exec_has_its_own_streams_status_and_events() {
    let mut shim = Shim::run(Guest::Choose(guests)).await;
    let mut stdout = OutputFifo::new(&shim.bundle, "out");
    let mut stderr = OutputFifo::new(&shim.bundle, "err");
    let request = api::ExecProcessRequest {
        stdout: stdout.path.clone(),
        stderr: stderr.path.clone(),
        ..exec_request("side", &["print", "a", "b"])
    };
    shim.client.exec(ctx(), &request).await.expect("exec");
    assert_eq!(shim.events.next().await, "/tasks/exec-added box side");
    refused(
        shim.client.exec(ctx(), &request).await,
        Code::ALREADY_EXISTS,
    );
    assert_eq!(
        shim.state("side").await.status.enum_value(),
        Ok(api::Status::CREATED)
    );
    shim.client
        .start(ctx(), &process("box", "side"))
        .await
        .expect("start");
    assert_eq!(shim.events.next().await, "/tasks/exec-started box side");
    stdout.expect(b"a b").await;
    stderr.expect(b"warning").await;
    // It is among the processes of the container.
    let [container, exec] = shim.fabricd.requests(VM_SHELL).try_into().expect("shells");
    assert_eq!(
        (exec.field(10), exec.field(11)),
        (&Value::Null, container.field(7))
    );
    assert_eq!(shim.wait("side").await, 7);
    assert_eq!(shim.events.next().await, "/tasks/exit box side 7");
    assert_eq!(shim.delete("side").await.expect("delete").exit_status, 7);
    refused(shim.delete("side").await, Code::NOT_FOUND);

    // The container is none the worse for it.
    assert_eq!(
        shim.state("").await.status.enum_value(),
        Ok(api::Status::RUNNING)
    );
    assert!(shim.fabricd.is_running());
    shim.events.expect_no_more().await;
}

#[tokio::test]
async fn ending_the_container_ends_its_execs_first() {
    let mut shim = Shim::run(Guest::Choose(guests)).await;
    shim.exec("side", &["sleep"]).await;
    shim.kill("", 15).await.expect("kill");
    assert_eq!(shim.events.next().await, "/tasks/exit box side 137");
    assert_eq!(shim.events.next().await, "/tasks/exit box box 143");
    assert_eq!((shim.wait("side").await, shim.wait("").await), (137, 143));
    assert_eq!(shim.fabricd.requests(VM_STOP).len(), 1);
    refused(shim.kill("", 9).await, Code::NOT_FOUND);
    let [signal] = shim.fabricd.signals().try_into().expect("one signal");
    assert_eq!(
        signal.fields,
        [
            text(VM_ID),
            shim.guest_ids()[0].clone(),
            Value::Int(15),
            Value::Bool(false),
        ]
    );
    shim.events.expect_no_more().await;
}

#[tokio::test]
async fn a_signal_reaches_the_process_it_is_for_and_no_other() {
    let mut shim = shim(Guest::Choose(guests)).await;
    shim.bundle
        .configure(|config| config["process"]["args"] = json!(["trap"]));
    let mut stdout = OutputFifo::new(&shim.bundle, "out");
    let request = api::CreateTaskRequest {
        stdout: stdout.path.clone(),
        ..shim.create_request()
    };
    shim.create(request).await;
    shim.start().await;
    shim.exec("side", &["sleep"]).await;

    // Even one whose default is to end the process does not end one that handles it.
    shim.kill("", 10).await.expect("SIGUSR1");
    stdout.expect(b"signal 10\n").await;
    shim.kill("", 15).await.expect("SIGTERM");
    stdout.expect(b"signal 15\n").await;
    shim.signal("side", 12, true).await.expect("SIGUSR2");
    assert_eq!(shim.events.next().await, "/tasks/exit box side 140");
    assert_eq!(
        shim.state("").await.status.enum_value(),
        Ok(api::Status::RUNNING)
    );
    assert!(shim.fabricd.is_running());

    let ids = shim.guest_ids();
    assert_ne!(ids[0], ids[1]);
    let sent: Vec<_> = shim
        .fabricd
        .signals()
        .into_iter()
        .map(|signal| signal.fields[1..].to_vec())
        .collect();
    let signal = |id: &Value, number, all| vec![id.clone(), Value::Int(number), Value::Bool(all)];
    assert_eq!(
        sent,
        [
            signal(&ids[0], 10, false),
            signal(&ids[0], 15, false),
            signal(&ids[1], 12, true),
        ]
    );
    refused(shim.kill("side", 12).await, Code::NOT_FOUND);
    for number in [0, 65] {
        refused(shim.kill("", number).await, Code::INVALID_ARGUMENT);
    }
    shim.events.expect_no_more().await;
}

/// The guest refuses a signal for a command it has not started yet.
#[tokio::test]
async fn a_signal_sent_straight_after_the_start_is_not_lost() {
    let mut shim = Shim::run(Guest::Stay).await;
    shim.fabricd.refuse_signals(2);
    shim.kill("", 15).await.expect("kill");
    assert_eq!(shim.wait("").await, 143);
    assert_eq!(shim.fabricd.signals().len(), 3);
    assert_eq!(shim.events.next().await, "/tasks/exit box box 143");
}

/// The guest reports the end of a process only after the last of its output, which here no one reads.
#[tokio::test]
async fn an_exec_can_be_killed_while_its_output_is_stuck() {
    let mut shim = Shim::run(Guest::Choose(guests)).await;
    let stdout = OutputFifo::new(&shim.bundle, "out");
    let request = api::ExecProcessRequest {
        stdout: stdout.path.clone(),
        ..exec_request("side", &["flood"])
    };
    shim.client.exec(ctx(), &request).await.expect("exec");
    shim.client
        .start(ctx(), &process("box", "side"))
        .await
        .expect("start");
    shim.kill("side", 9).await.expect("kill");
    assert_eq!(shim.wait("side").await, 137);
    assert!(shim.fabricd.is_running());
    shim.events.next().await;
}

#[tokio::test]
async fn a_signal_for_a_process_that_was_not_started_is_refused() {
    let mut shim = shim(Guest::Stay).await;
    shim.create(shim.create_request()).await;
    refused(shim.kill("", 10).await, Code::FAILED_PRECONDITION);
    shim.start().await;
    let request = exec_request("side", &["sleep"]);
    shim.client.exec(ctx(), &request).await.expect("exec");
    assert_eq!(shim.events.next().await, "/tasks/exec-added box side");
    refused(shim.kill("side", 9).await, Code::FAILED_PRECONDITION);
    assert!(shim.fabricd.signals().is_empty());
    assert!(shim.fabricd.is_running());
    shim.events.expect_no_more().await;
}

/// Numbers of limits and capabilities are those of Linux.
#[tokio::test]
async fn a_process_starts_with_the_state_its_configuration_asks_for() {
    let mut shim = shim(Guest::Stay).await;
    shim.bundle.configure(|config| {
        let process = &mut config["process"];
        process["user"] = json!({"uid": 1000, "gid": 1001, "umask": 63, "additionalGids": [27]});
        process["rlimits"] = json!([{"type": "RLIMIT_NOFILE", "soft": 1024, "hard": u64::MAX}]);
        process["capabilities"] = json!({"bounding": ["CAP_CHOWN", "CAP_KILL"]});
    });
    shim.create(shim.create_request()).await;
    shim.start().await;
    // An exec without capabilities of its own has those of the container.
    shim.exec("side", &["sleep"]).await;

    let state = |uid, gid, groups: &[i128], umask, limits| {
        numbered(vec![
            Value::Int(uid),
            Value::Int(gid),
            ints(groups),
            Value::Int(umask),
            numbered(vec![Value::Int(0), Value::Int(0)]),
            Value::Array(limits),
            numbered(vec![
                Value::Int((!0b10_0001_u64).into()),
                Value::Int(u64::MAX.into()),
                Value::Int(u64::MAX.into()),
            ]),
        ])
    };
    let open_files = numbered(vec![
        Value::Int(7),
        Value::Int(1024),
        Value::Int(u64::MAX.into()),
    ]);
    let shells = shim.fabricd.requests(VM_SHELL);
    let sent: Vec<_> = shells.iter().map(|shell| shell.field(8)).collect();
    assert_eq!(
        sent,
        [
            &state(1000, 1001, &[27], 0o077, vec![open_files]),
            &state(0, 0, &[], 0o022, Vec::new()),
        ]
    );
    assert_ne!(sent[1], &attributes(0, 0, &[], 0o022));
}

/// It would run every process as root without saying so.
#[tokio::test]
async fn a_daemon_that_ignores_process_state_gets_no_container() {
    let shim = shim(Guest::Stay).await;
    shim.fabricd.report(None);
    refused(
        shim.client.create(ctx(), &shim.create_request()).await,
        Code::UNIMPLEMENTED,
    );
    assert!(shim.fabricd.requests(VM_BOOT_INTERACTIVE).is_empty());
}

#[tokio::test]
async fn a_container_that_was_never_started_can_be_killed_or_deleted() {
    let mut shim = shim(Guest::Stay).await;
    shim.create(shim.create_request()).await;
    shim.kill("", 9).await.expect("kill");
    assert_eq!(shim.events.next().await, "/tasks/exit box box 137");
    assert!(!shim.fabricd.is_running());
    refused(
        shim.client.start(ctx(), &process("box", "")).await,
        Code::FAILED_PRECONDITION,
    );
    assert_eq!(shim.delete("").await.expect("delete").exit_status, 137);
    assert_eq!(shim.events.next().await, "/tasks/delete box 137");

    // Deleting the task also ends a wait that began before it started.
    shim.create(shim.create_request()).await;
    let waiting = shim.wait("");
    let deleting = async {
        tokio::task::yield_now().await;
        shim.delete("").await.expect("delete")
    };
    let (status, deleted) = tokio::join!(waiting, deleting);
    assert_eq!((status, deleted.exit_status), (137, 137));
    assert!(!shim.fabricd.is_running());
}

#[tokio::test]
async fn a_guest_that_vanishes_leaves_an_unknown_status_not_a_hang() {
    let mut shim = Shim::run(Guest::Vanish).await;
    assert_eq!(shim.wait("").await, 255);
    assert_eq!(shim.events.next().await, "/tasks/exit box box 255");
    assert!(!shim.fabricd.is_running());
}

/// A microVM `fabricd` could not stop is not forgotten: containerd sees the failure, and the task is there to try again.
#[tokio::test]
async fn a_microvm_that_does_not_stop_is_reported_and_can_be_stopped_later() {
    let mut shim = Shim::run(Guest::Stay).await;
    shim.fabricd.refuse_stop(true);
    refused(shim.kill("", 9).await, Code::UNAVAILABLE);
    assert_eq!(
        shim.state("").await.status.enum_value(),
        Ok(api::Status::RUNNING)
    );
    shim.fabricd.refuse_stop(false);
    shim.kill("", 9).await.expect("kill");
    assert_eq!(shim.wait("").await, 137);
    assert_eq!(shim.events.next().await, "/tasks/exit box box 137");

    let mut shim = self::shim(Guest::Choose(|_| guests(&["print".into()]))).await;
    shim.create(shim.create_request()).await;
    shim.fabricd.refuse_stop(true);
    shim.start().await;
    shim.wait("").await;
    shim.events.next().await;
    refused(shim.delete("").await, Code::UNAVAILABLE);
    shim.fabricd.refuse_stop(false);
    shim.delete("").await.expect("delete");
    assert!(!shim.fabricd.is_running());
}

#[tokio::test]
async fn a_terminal_is_sized_and_everything_it_shows_is_standard_output() {
    let mut shim = shim(Guest::Echo { exit_code: 0 }).await;
    shim.bundle.configure(|config| {
        config["process"]["terminal"] = json!(true);
        config["process"]["consoleSize"] = json!({"height": 50, "width": 120});
    });
    let mut stdout = OutputFifo::new(&shim.bundle, "out");
    // The stand-in guest reports sizes on standard error, which a real terminal does not have.
    let mut sizes = OutputFifo::new(&shim.bundle, "err");
    let request = api::CreateTaskRequest {
        stdin: shim.bundle.fifo("in"),
        stdout: stdout.path.clone(),
        stderr: sizes.path.clone(),
        terminal: true,
        ..shim.create_request()
    };
    let stdin = request.stdin.clone();
    shim.create(request).await;
    let resize = |width, height| api::ResizePtyRequest {
        id: "box".into(),
        width,
        height,
        ..Default::default()
    };
    refused(
        shim.client.resize_pty(ctx(), &resize(80, 24)).await,
        Code::FAILED_PRECONDITION,
    );
    shim.start().await;
    let [shell] = shim.fabricd.requests(VM_SHELL).try_into().expect("shell");
    assert_eq!(
        shell.fields[3..6],
        [Value::Bool(true), Value::Int(50), Value::Int(120)]
    );
    shim.client
        .resize_pty(ctx(), &resize(132, 43))
        .await
        .expect("resize");
    sizes.expect(b"43x132").await;
    refused(
        shim.client.resize_pty(ctx(), &resize(70_000, 43)).await,
        Code::INVALID_ARGUMENT,
    );
    let mut stdin = open_stdin(&stdin);
    stdin.write_all(b"ls\n").await.expect("type");
    stdout.expect(b"ls\n").await;
}

#[tokio::test]
async fn output_goes_to_a_file_or_is_refused_before_anything_runs() {
    let shim = Shim::run(Guest::Choose(guests)).await;
    let log = shim.bundle.path.join("exec.log");
    for (exec_id, target) in [
        ("path", log.display().to_string()),
        ("uri", format!("file://{}", log.display())),
    ] {
        let request = api::ExecProcessRequest {
            stdout: target,
            ..exec_request(exec_id, &["print", exec_id])
        };
        shim.client.exec(ctx(), &request).await.expect("exec");
        shim.client
            .start(ctx(), &process("box", exec_id))
            .await
            .expect("start");
        assert_eq!(shim.wait(exec_id).await, 7);
    }
    assert_eq!(std::fs::read(&log).expect("log"), b"pathuri");

    let shells = shim.fabricd.requests(VM_SHELL).len();
    let request = api::ExecProcessRequest {
        stdout: "binary:///usr/bin/logger".into(),
        ..exec_request("binary", &["print"])
    };
    shim.client.exec(ctx(), &request).await.expect("exec");
    refused(
        shim.client.start(ctx(), &process("box", "binary")).await,
        Code::UNIMPLEMENTED,
    );
    assert_eq!(shim.fabricd.requests(VM_SHELL).len(), shells);
}

/// A reader that has stopped reading holds the process back, but not the end of the container.
#[tokio::test]
async fn a_container_can_be_killed_while_its_output_is_stuck() {
    let mut shim = shim(Guest::Choose(|_| Guest::Print {
        // More than a pipe holds.
        stdout: vec![b'x'; 4 << 20],
        stderr: Vec::new(),
        exit_code: 0,
    }))
    .await;
    let stdout = OutputFifo::new(&shim.bundle, "out");
    let request = api::CreateTaskRequest {
        stdout: stdout.path.clone(),
        ..shim.create_request()
    };
    shim.create(request).await;
    shim.start().await;
    shim.kill("", 9).await.expect("kill");
    assert_eq!(shim.wait("").await, 137);
}

#[tokio::test]
async fn what_does_not_fit_the_state_of_a_task_is_refused_by_its_code() {
    let mut shim = Shim::run(Guest::Stay).await;
    let client = &shim.client;
    refused(
        client.create(ctx(), &shim.create_request()).await,
        Code::ALREADY_EXISTS,
    );
    refused(
        client.start(ctx(), &process("box", "")).await,
        Code::FAILED_PRECONDITION,
    );
    refused(shim.delete("").await, Code::FAILED_PRECONDITION);
    refused(
        client.start(ctx(), &process("other", "")).await,
        Code::NOT_FOUND,
    );
    refused(
        client.start(ctx(), &process("box", "other")).await,
        Code::NOT_FOUND,
    );
    let no_spec = api::ExecProcessRequest {
        spec: MessageField::none(),
        ..exec_request("side", &[])
    };
    refused(client.exec(ctx(), &no_spec).await, Code::INVALID_ARGUMENT);
    let checkpoint = api::CreateTaskRequest {
        id: "restored".into(),
        checkpoint: "/somewhere".into(),
        ..shim.create_request()
    };
    refused(client.create(ctx(), &checkpoint).await, Code::UNIMPLEMENTED);
    refused(
        client.pause(ctx(), &api::PauseRequest::new()).await,
        Code::UNIMPLEMENTED,
    );
    refused(
        client.stats(ctx(), &api::StatsRequest::new()).await,
        Code::UNIMPLEMENTED,
    );
    assert_eq!(shim.fabricd.requests(VM_BOOT_INTERACTIVE).len(), 1);
    shim.kill("", 9).await.expect("kill");
    assert_eq!(shim.events.next().await, "/tasks/exit box box 137");
    shim.events.expect_no_more().await;
}

/// Nothing is booted for a container that would not run as configured, and its id stays free.
#[tokio::test]
async fn a_container_the_microvm_cannot_honour_is_refused_before_boot() {
    let mut shim = shim(Guest::Stay).await;
    shim.bundle.configure(|config| {
        config["mounts"] = json!([{"destination": "/data", "type": "bind", "source": "/srv", "options": ["rshared"]}]);
    });
    refused(
        shim.client.create(ctx(), &shim.create_request()).await,
        Code::UNIMPLEMENTED,
    );
    assert!(shim.fabricd.requests(VM_BOOT_INTERACTIVE).is_empty());
    shim.bundle.configure(|_| {});
    shim.create(shim.create_request()).await;
}

#[tokio::test]
async fn a_container_has_the_files_of_the_host_that_it_mounts_or_does_not_run() {
    let holds = Guest::Holds {
        path: "/data/conf".into(),
        content: "of the host".into(),
    };
    let mut shim = shim(holds).await;
    let host = shim.bundle.path.join("host");
    std::fs::create_dir(&host).expect("directory");
    std::fs::write(host.join("conf"), "of the host").expect("write");
    let mount = |target: &str| json!([{"destination": target, "type": "bind", "source": "host", "options": ["bind"]}]);

    shim.bundle.change(|c| c["mounts"] = mount(REFUSED_TARGET));
    let request = shim.create_request();
    let created = shim.client.create(ctx(), &request).await;
    assert!(created.is_err());
    assert_eq!(shim.fabricd.requests(VM_BOOT_INTERACTIVE).len(), 1);
    assert!(!shim.fabricd.is_running());

    shim.bundle.change(|c| c["mounts"] = mount("/data"));
    shim.create(request).await;
    let [_, attached] = &shim.fabricd.requests(VM_ATTACH_BIND)[..] else {
        panic!("not one request for each container");
    };
    // It has the files of the guest, so no root of its own.
    let source = text(host.to_str().expect("text"));
    assert_eq!(
        attached.fields[1..4],
        [source, text("/data"), Value::Bool(false)]
    );
    assert_eq!(attached.field(4), &Value::Null);
    shim.start().await;
    assert_eq!(shim.events.next().await, "/tasks/exit box box 0");
}

#[tokio::test]
async fn a_process_of_the_host_stands_for_the_container_until_it_ends() {
    let mut shim = Shim::run(Guest::Stay).await;
    let request = api::PidsRequest {
        id: "box".into(),
        ..Default::default()
    };
    let pids = shim.client.pids(ctx(), &request).await.expect("pids");
    let connect = |id: &str| api::ConnectRequest {
        id: id.into(),
        ..Default::default()
    };
    let known = shim.client.connect(ctx(), &connect("box")).await;
    let known = known.expect("connect");
    assert_eq!(known.shim_pid, std::process::id());
    assert_ne!(known.task_pid, known.shim_pid);
    assert_eq!(shim.state("").await.pid, known.task_pid);
    assert_eq!(
        pids.processes.iter().map(|p| p.pid).collect::<Vec<_>>(),
        [known.task_pid]
    );
    let unknown = shim.client.connect(ctx(), &connect("other")).await;
    assert_eq!(unknown.expect("connect").task_pid, 0);

    // One that has ended stays in the table of processes until the task is deleted, so that no other gets its pid.
    let status_of = |pid: u32| {
        let ps = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .expect("ps");
        String::from_utf8(ps.stdout).expect("text")
    };
    let stands = |pid| !matches!(status_of(pid).trim_start().chars().next(), None | Some('Z'));
    assert!(stands(known.task_pid));
    shim.kill("", 9).await.expect("kill");
    assert_eq!(shim.events.next().await, "/tasks/exit box box 137");
    soon(async {
        while stands(known.task_pid) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(status_of(known.task_pid).trim_start().starts_with('Z'));
    shim.delete("").await.expect("delete");
    soon(async {
        while !status_of(known.task_pid).is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Older versions of containerd call the same methods under the name of version 2.
#[tokio::test]
async fn the_service_also_answers_as_version_2() {
    let shim = Shim::run(Guest::Stay).await;
    let client = ttrpc::asynchronous::Client::connect(&shim.address)
        .await
        .expect("connect");
    let call = |service: &str| ttrpc::Request {
        service: service.into(),
        method: "State".into(),
        payload: api::StateRequest {
            id: "box".into(),
            ..Default::default()
        }
        .write_to_bytes()
        .expect("encode"),
        timeout_nano: i64::try_from(PATIENCE.as_nanos()).expect("nanoseconds"),
        ..Default::default()
    };
    let response = client
        .request(call("containerd.task.v2.Task"))
        .await
        .expect("state");
    let state = api::StateResponse::parse_from_bytes(&response.payload).expect("decode");
    assert_eq!(state.status.enum_value(), Ok(api::Status::RUNNING));
    refused(
        client.request(call("containerd.task.v1.Task")).await,
        Code::UNIMPLEMENTED,
    );
}
