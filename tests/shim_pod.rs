#![forbid(unsafe_code)]
#![cfg(unix)]
//! The containers of a pod, in one microVM, driven by containerd's own generated client with a stand-in for `fabricd` behind the shim.

mod common;

use std::path::{Path, PathBuf};

use common::task::{exec_spec, soon, Bundle, ShimServer, PATIENCE};
use common::{
    text, texts, variables, Guest, Request, Value, CAPABILITIES, GIVING, NETWORK, REFUSED_TARGET,
    VM_ATTACH_BIND, VM_BOOT_INTERACTIVE, VM_DETACH_BIND, VM_ID, VM_SHELL, VM_SIGNAL, VM_STOP,
};
use containerd_shim_protos::api;
use containerd_shim_protos::protobuf::MessageField;
use serde_json::json;
use ttrpc::context::{with_duration, Context};
use ttrpc::Code;

fn ctx() -> Context {
    with_duration(PATIENCE)
}

/// `print` writes its arguments and ends, `holds` compares a file it sees with its arguments, `ps` prints the processes it sees, `signal` sends one to a process it sees, `trap` survives signals, and anything else stays until it is ended.
fn guests(args: &[String]) -> Guest {
    match args.first().map(String::as_str) {
        Some("print") => Guest::Print {
            stdout: args[1..].join(" ").into_bytes(),
            stderr: Vec::new(),
            exit_code: 7,
        },
        Some("trap") => Guest::Trap,
        Some("ps") => Guest::Processes,
        Some("signal") => Guest::Signal {
            number: args[1].parse().expect("a signal"),
            command: args[2].clone(),
        },
        Some("holds") => Guest::Holds {
            path: args[1].clone(),
            content: args[2].clone(),
        },
        _ => Guest::Stay,
    }
}

struct Pod {
    shim: ShimServer,
    dir: tempfile::TempDir,
}

impl Pod {
    /// A shim without any task.
    async fn none() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let work_dir = dir.path().join("vms");
        std::fs::create_dir(&work_dir).expect("work directory");
        let shim = ShimServer::start(dir.path(), &work_dir, Guest::Choose(guests)).await;
        Self { shim, dir }
    }

    /// A pod whose sandbox, called `pod`, runs.
    async fn running() -> Self {
        let mut pod = Self::none().await;
        pod.run("pod", &["pause"]).await;
        pod
    }

    fn bundle(&self, id: &str, args: &[&str]) -> Bundle {
        let bundle = Bundle::named(self.dir.path(), id);
        for name in ["own".to_string(), format!("only-{id}")] {
            std::fs::write(bundle.path.join("rootfs").join(name), id).expect("a file of its own");
        }
        bundle.join_pod("pod", args);
        bundle
    }

    /// As [`Self::bundle`], for a container that has `mounts`, each a source, a target and `ro` or `rw`.
    fn bundle_with(&self, id: &str, args: &[&str], mounts: &[(&Path, &str, &str)]) -> Bundle {
        let bundle = self.bundle(id, args);
        bundle.change(|config| {
            let mounts = mounts.iter().map(|(source, target, access)| {
                json!({"destination": target, "type": "bind", "source": source, "options": ["rbind", access]})
            });
            config["mounts"] = mounts.collect();
        });
        bundle
    }

    async fn try_create(&self, id: &str, args: &[&str]) -> ttrpc::Result<()> {
        self.create_in(&self.bundle(id, args), id).await
    }

    async fn create_in(&self, bundle: &Bundle, id: &str) -> ttrpc::Result<()> {
        let request = api::CreateTaskRequest {
            id: id.into(),
            bundle: bundle.path.display().to_string(),
            ..Default::default()
        };
        self.shim.client.create(ctx(), &request).await.map(drop)
    }

    async fn create(&mut self, id: &str, args: &[&str]) {
        self.try_create(id, args).await.expect("create");
        assert_eq!(self.event().await, format!("/tasks/create {id} "));
    }

    async fn try_start(&self, id: &str, exec_id: &str) -> ttrpc::Result<()> {
        let request = api::StartRequest {
            id: id.into(),
            exec_id: exec_id.into(),
            ..Default::default()
        };
        self.shim.client.start(ctx(), &request).await.map(drop)
    }

    async fn run(&mut self, id: &str, args: &[&str]) {
        self.create(id, args).await;
        self.try_start(id, "").await.expect("start");
        assert_eq!(self.event().await, format!("/tasks/start {id}"));
    }

    /// Run the container `id`, whose configuration lists `namespaces`.
    async fn run_in(&mut self, id: &str, args: &[&str], namespaces: serde_json::Value) {
        let bundle = Bundle::named(self.dir.path(), id);
        bundle.configure(|config| {
            config["process"]["args"] = json!(args);
            config["annotations"] = json!({"io.kubernetes.cri.sandbox-id": "pod"});
            config["linux"]["namespaces"] = namespaces;
        });
        self.create_in(&bundle, id).await.expect("create");
        assert_eq!(self.event().await, format!("/tasks/create {id} "));
        self.try_start(id, "").await.expect("start");
        assert_eq!(self.event().await, format!("/tasks/start {id}"));
    }

    /// The configuration of a container that is to have the PID namespace of the container `id`.
    async fn pids_of(&self, id: &str) -> serde_json::Value {
        let request = api::StateRequest {
            id: id.into(),
            ..Default::default()
        };
        let state = self
            .shim
            .client
            .state(ctx(), &request)
            .await
            .expect("state");
        json!([{"type": "pid", "path": format!("/proc/{}/ns/pid", state.pid)}])
    }

    /// What an exec in the container `id` sees of the processes in the guest, itself left out.
    async fn processes(&mut self, id: &str) -> Vec<String> {
        let exec_id = format!("ps-{}", self.shells().len());
        let log = self.dir.path().join(&exec_id);
        self.exec_to(id, &exec_id, &["ps"], log.display().to_string())
            .await;
        assert_eq!(self.event().await, format!("/tasks/exit {id} {exec_id} 0"));
        let seen = std::fs::read_to_string(log).expect("output");
        let others = seen.lines().filter(|line| *line != "ps");
        others.map(str::to_string).collect()
    }

    async fn exec(&mut self, id: &str, exec_id: &str, args: &[&str]) {
        self.exec_to(id, exec_id, args, String::new()).await;
    }

    async fn exec_to(&mut self, id: &str, exec_id: &str, args: &[&str], stdout: String) {
        let request = api::ExecProcessRequest {
            id: id.into(),
            exec_id: exec_id.into(),
            spec: MessageField::some(exec_spec(args)),
            stdout,
            ..Default::default()
        };
        self.shim.client.exec(ctx(), &request).await.expect("exec");
        assert_eq!(
            self.event().await,
            format!("/tasks/exec-added {id} {exec_id}")
        );
        self.try_start(id, exec_id).await.expect("start the exec");
        assert_eq!(
            self.event().await,
            format!("/tasks/exec-started {id} {exec_id}")
        );
    }

    async fn event(&mut self) -> String {
        self.shim.events.next().await
    }

    async fn kill(&self, id: &str, signal: u32) -> ttrpc::Result<()> {
        let request = api::KillRequest {
            id: id.into(),
            signal,
            ..Default::default()
        };
        self.shim.client.kill(ctx(), &request).await.map(drop)
    }

    async fn try_delete(&self, id: &str) -> ttrpc::Result<u32> {
        let request = api::DeleteRequest {
            id: id.into(),
            ..Default::default()
        };
        let deleted = self.shim.client.delete(ctx(), &request).await?;
        Ok(deleted.exit_status)
    }

    async fn delete(&self, id: &str) -> u32 {
        self.try_delete(id).await.expect("delete")
    }

    /// The requests of the kind `op`, each without the microVM it names.
    fn changes(&self, op: u32) -> Vec<Vec<Value>> {
        let requests = self.shim.fabricd.requests(op).into_iter();
        let fields = requests.map(|request| {
            assert_eq!(request.field(0), &text(VM_ID));
            request.fields[1..].to_vec()
        });
        fields.collect()
    }

    async fn is_task_running(&self, id: &str) -> bool {
        let request = api::StateRequest {
            id: id.into(),
            ..Default::default()
        };
        let state = self.shim.client.state(ctx(), &request).await;
        state.expect("state").status.enum_value() == Ok(api::Status::RUNNING)
    }

    async fn shut_down(&self) {
        let request = api::ShutdownRequest::new();
        let done = self.shim.client.shutdown(ctx(), &request).await;
        done.expect("shut down");
    }

    fn shells(&self) -> Vec<Request> {
        self.shim.fabricd.requests(VM_SHELL)
    }

    /// The directory of the host that the microVM has as `/workspace`.
    fn share(&self) -> PathBuf {
        let [boot] = self
            .shim
            .fabricd
            .requests(VM_BOOT_INTERACTIVE)
            .try_into()
            .expect("one microVM");
        match boot.field(6) {
            Value::Text(dir) => dir.into(),
            other => panic!("the microVM shares {other:?}"),
        }
    }
}

/// A `VmSignal` that sends `SIGKILL` to the process group of what `shell` started, or to that alone.
fn sigkill(shell: &Request, all: bool) -> Vec<Value> {
    vec![
        text(VM_ID),
        shell.field(7).clone(),
        Value::Int(9),
        Value::Bool(all),
    ]
}

#[tokio::test]
async fn the_containers_of_a_pod_share_its_microvm() {
    let mut pod = Pod::running().await;
    pod.run("web", &["serve", "web"]).await;
    pod.run("db", &["serve", "db"]).await;

    // Fails unless exactly one microVM was booted.
    let share = pod.share();
    let shells = pod.shells();
    let commands: Vec<Value> = shells.iter().map(|shell| shell.field(1).clone()).collect();
    assert_eq!(
        commands,
        [
            texts(&["pause"]),
            texts(&["serve", "web"]),
            texts(&["serve", "db"])
        ]
    );
    for shell in &shells {
        assert_eq!(shell.field(0), &text(VM_ID));
    }
    // Each container's files reach the running microVM, apart from those of the other.
    for id in ["web", "db"] {
        let root = share.join(id);
        assert_eq!(std::fs::read_to_string(root.join("own")).expect("own"), id);
        assert_eq!(
            std::fs::read(root.join("bin/app")).expect("app"),
            b"app-binary"
        );
    }
    // What a container writes there does not reach the snapshot.
    std::fs::write(share.join("web/own"), "changed").expect("write");
    let snapshot = pod.dir.path().join("web/rootfs/own");
    assert_eq!(std::fs::read_to_string(snapshot).expect("snapshot"), "web");
}

/// The exit codes are those of [`Guest::Holds`]. The sandbox sees its own image, which shows that what the container does not see is there.
#[tokio::test]
async fn a_container_of_a_pod_runs_in_its_own_image() {
    let mut pod = Pod::running().await;
    pod.run("web", &["serve"]).await;
    let [sandbox, web] = pod.shells().try_into().expect("two processes");
    assert_eq!(sandbox.field(9), &Value::Null);
    assert_eq!(web.field(9), &text("/workspace/web"));

    let seen = [
        ("pod", "/own", "pod", 0),
        ("pod", "/only-pod", "pod", 0),
        ("pod", "/only-web", "web", 2),
        ("web", "/own", "web", 0),
        ("web", "/only-web", "web", 0),
        ("web", "/only-pod", "pod", 2),
    ];
    for (number, (id, path, content, code)) in seen.into_iter().enumerate() {
        let exec_id = format!("exec-{number}");
        pod.exec(id, &exec_id, &["holds", path, content]).await;
        let expected = format!("/tasks/exit {id} {exec_id} {code}");
        assert_eq!(pod.event().await, expected, "{path} in {id}");
    }
    // The first process of a container too, and not only its execs.
    pod.run("job", &["holds", "/only-job", "job"]).await;
    assert_eq!(pod.event().await, "/tasks/exit job job 0");
}

/// The files of the host that a container has are there before its first process, only for it, and only until it is deleted.
#[tokio::test]
async fn a_container_of_a_pod_has_the_files_of_the_host_that_it_mounts() {
    let mut pod = Pod::running().await;
    let host = pod.dir.path().join("host");
    std::fs::create_dir(&host).expect("directory");
    std::fs::write(host.join("conf"), "of the host").expect("write");
    let hosts = pod.dir.path().join("hosts");
    std::fs::write(&hosts, "127.0.0.1 localhost").expect("write");
    let mounts = [
        (host.as_path(), "/data", "rw"),
        (hosts.as_path(), "/etc/hosts", "ro"),
    ];

    for round in 1..=2 {
        let bundle = pod.bundle_with("job", &["holds", "/data/conf", "of the host"], &mounts);
        pod.create_in(&bundle, "job").await.expect("create");
        assert_eq!(pod.event().await, "/tasks/create job ");
        assert_eq!(pod.shim.fabricd.bound(), ["/data", "/etc/hosts"]);
        pod.try_start("job", "").await.expect("start");
        assert_eq!(pod.event().await, "/tasks/start job");
        assert_eq!(pod.event().await, "/tasks/exit job job 0");
        let seen = ["holds", "/etc/hosts", "127.0.0.1 localhost"];
        pod.exec("pod", &format!("look-{round}"), &seen).await;
        assert_eq!(pod.event().await, format!("/tasks/exit pod look-{round} 2"));

        assert_eq!(pod.delete("job").await, 0);
        assert_eq!(pod.event().await, "/tasks/delete job 0");
        assert_eq!(pod.shim.fabricd.bound(), Vec::<String>::new());
        std::fs::remove_dir_all(&bundle.path).expect("remove the bundle");
        std::fs::remove_dir_all(pod.dir.path().join("job-work")).expect("remove its work");
    }
    let root = text("/workspace/job");
    let path = |path: &Path| text(path.to_str().expect("text"));
    let attached = [
        vec![path(&host), text("/data"), Value::Bool(false), root.clone()],
        vec![
            path(&hosts),
            text("/etc/hosts"),
            Value::Bool(true),
            root.clone(),
        ],
    ];
    assert_eq!(pod.changes(VM_ATTACH_BIND)[..2], attached);
    // One can be mounted on another, so the last goes first.
    let detached = [
        vec![text("/etc/hosts"), root.clone()],
        vec![text("/data"), root],
    ];
    assert_eq!(pod.changes(VM_DETACH_BIND)[..2], detached);
    assert_eq!(std::fs::read_dir(&host).expect("host").count(), 1);
}

#[tokio::test]
async fn the_microvm_of_a_sandbox_takes_the_place_of_its_network_namespace() {
    let mut pod = Pod::running().await;
    let boot = pod.shim.fabricd.requests(VM_BOOT_INTERACTIVE).remove(0);
    assert_eq!(boot.field(13), &text("/proc/1/ns/net"));
    pod.run("web", &["serve"]).await;
    assert_eq!(pod.shim.fabricd.requests(VM_BOOT_INTERACTIVE).len(), 1);

    // One in the network of the host has no namespace to name, and needs no more than others.
    let pod = Pod::none().await;
    pod.shim.fabricd.report(Some(CAPABILITIES.to_vec()));
    let refused = pod.try_create("pod", &["pause"]).await.expect_err("create");
    assert!(refused.to_string().contains(NETWORK), "{refused}");
    let mut pod = Pod::none().await;
    pod.shim.fabricd.report(Some(CAPABILITIES.to_vec()));
    pod.run_in("pod", &["pause"], json!([{"type": "pid"}]))
        .await;
    let boot = pod.shim.fabricd.requests(VM_BOOT_INTERACTIVE).remove(0);
    assert_eq!(boot.field(13), &Value::Null);
}

#[tokio::test]
async fn a_container_of_a_pod_that_lacks_a_file_of_the_host_leaves_nothing_behind() {
    let pod = Pod::running().await;
    let host = pod.dir.path();
    let mounts = [
        (host, "/a", "rw"),
        (host, "/b", "rw"),
        (host, REFUSED_TARGET, "rw"),
    ];
    let bundle = pod.bundle_with("web", &["serve"], &mounts);
    let refused = pod.create_in(&bundle, "web").await.expect_err("create");
    assert!(
        refused.to_string().contains("cannot mount this"),
        "{refused}"
    );
    assert_eq!(pod.changes(VM_ATTACH_BIND).len(), 3);
    assert_eq!(pod.shim.fabricd.bound(), Vec::<String>::new());
    assert_eq!(std::fs::read_dir(pod.share()).expect("share").count(), 0);

    // One that could not be taken away again is not mounted, and others still run.
    let known = [&CAPABILITIES[..], &GIVING, &[NETWORK]].concat();
    pod.shim.fabricd.report(Some(known));
    let refused = pod.create_in(&bundle, "web").await.expect_err("create");
    assert!(refused.to_string().contains("vm_unbind"), "{refused}");
    assert_eq!(pod.changes(VM_ATTACH_BIND).len(), 3);
    pod.try_create("db", &["serve"]).await.expect("create");
}

#[tokio::test]
async fn deleting_a_container_goes_on_with_the_mounts_that_are_left() {
    let mut pod = Pod::running().await;
    let host = pod.dir.path().to_path_buf();
    for id in ["web", "db"] {
        let mounts = [(host.as_path(), "/a", "rw"), (host.as_path(), "/b", "rw")];
        let bundle = pod.bundle_with(id, &["holds", "/none", ""], &mounts);
        pod.create_in(&bundle, id).await.expect("create");
        pod.event().await;
        pod.try_start(id, "").await.expect("start");
        pod.event().await;
        assert_eq!(pod.event().await, format!("/tasks/exit {id} {id} 2"));
    }
    pod.shim.fabricd.refuse_gifts(true);
    pod.try_delete("web").await.expect_err("delete");
    assert!(pod.share().join("web").is_dir(), "its files are in use");
    pod.shim.fabricd.refuse_gifts(false);
    pod.delete("web").await;
    assert_eq!(pod.event().await, "/tasks/delete web 2");
    assert_eq!(pod.changes(VM_DETACH_BIND).len(), 3);
    assert_eq!(pod.shim.fabricd.bound(), ["/a", "/b"]);

    // What a microVM had is gone with it.
    pod.kill("pod", 9).await.expect("kill");
    assert_eq!(pod.event().await, "/tasks/exit pod pod 137");
    pod.delete("db").await;
    assert_eq!(pod.changes(VM_DETACH_BIND).len(), 3);
}

/// The PID namespace that `shell` asks for: whether it is one of its own, and the command whose namespace it is otherwise.
fn pids(shell: &Request) -> (&Value, &Value) {
    (shell.field(10), shell.field(11))
}

const OWN: (&Value, &Value) = (&Value::Bool(true), &Value::Null);
/// That of the guest agent.
const GUEST: (&Value, &Value) = (&Value::Null, &Value::Null);

#[tokio::test]
async fn each_container_of_a_pod_sees_its_own_processes() {
    let mut pod = Pod::running().await;
    pod.run("web", &["serve", "web"]).await;
    pod.run("db", &["serve", "db"]).await;
    for shell in pod.shells() {
        assert_eq!(pids(&shell), OWN);
    }
    for (id, process) in [("pod", "pause"), ("web", "serve web"), ("db", "serve db")] {
        assert_eq!(pod.processes(id).await, [process], "in {id}");
    }
}

/// As `kubectl exec` does with `kill`.
#[tokio::test]
async fn an_exec_signals_the_processes_of_its_container_and_no_other() {
    let mut pod = Pod::running().await;
    pod.run("web", &["serve", "web"]).await;
    pod.run("db", &["serve", "db"]).await;
    pod.exec("db", "miss", &["signal", "15", "serve web"]).await;
    assert_eq!(pod.event().await, "/tasks/exit db miss 1");
    pod.exec("web", "hit", &["signal", "15", "serve web"]).await;
    assert_eq!(pod.event().await, "/tasks/exit web hit 0");
    assert_eq!(pod.event().await, "/tasks/exit web web 143");
    assert!(pod.is_task_running("db").await);
}

/// What the CRI plugin of containerd writes for `shareProcessNamespace`.
#[tokio::test]
async fn containers_that_share_the_process_namespace_of_their_pod_see_each_other() {
    let mut pod = Pod::running().await;
    let shared = pod.pids_of("pod").await;
    pod.run_in("web", &["serve", "web"], shared.clone()).await;
    pod.run_in("db", &["serve", "db"], shared).await;
    pod.run("apart", &["serve", "apart"]).await;

    let [sandbox, web, db, apart] = pod.shells().try_into().expect("four processes");
    let joined = (&Value::Null, sandbox.field(7));
    assert_eq!(
        [&sandbox, &web, &db, &apart].map(pids),
        [OWN, joined, joined, OWN]
    );
    for id in ["pod", "web", "db"] {
        let seen = pod.processes(id).await;
        assert_eq!(seen, ["pause", "serve db", "serve web"], "in {id}");
    }
    assert_eq!(pod.processes("apart").await, ["serve apart"]);
    let exec = pod.shells().into_iter().nth(5).expect("an exec in web");
    assert_eq!(pids(&exec), (&Value::Null, web.field(7)));
}

/// What the CRI plugin of containerd writes for an ephemeral container with a target.
#[tokio::test]
async fn a_container_joins_the_process_namespace_of_the_one_it_names() {
    let mut pod = Pod::running().await;
    pod.run("web", &["serve", "web"]).await;
    pod.run("db", &["serve", "db"]).await;
    let target = pod.pids_of("web").await;
    pod.run_in("debug", &["look"], target).await;
    assert_eq!(pod.processes("debug").await, ["look", "serve web"]);
    assert_eq!(pod.processes("db").await, ["serve db"]);

    // This process stands for no container.
    let path = format!("/proc/{}/ns/pid", std::process::id());
    let bundle = pod.bundle("lost", &["look"]);
    bundle.change(|config| {
        config["linux"]["namespaces"] = json!([{"type": "pid", "path": path}]);
    });
    pod.create_in(&bundle, "lost").await.expect("create");
    assert_eq!(pod.event().await, "/tasks/create lost ");
    match pod.try_start("lost", "").await {
        Err(ttrpc::Error::RpcStatus(status)) => {
            assert_eq!(status.code(), Code::FAILED_PRECONDITION);
        }
        other => panic!("not refused: {other:?}"),
    }
}

/// What the CRI plugin of containerd writes for `hostPID`, whose host is the microVM.
#[tokio::test]
async fn a_pod_in_the_process_namespace_of_its_host_has_that_of_the_microvm() {
    let mut pod = Pod::none().await;
    pod.run_in("pod", &["pause"], json!([])).await;
    let joined = pod.pids_of("pod").await;
    pod.run_in("web", &["serve", "web"], joined).await;
    pod.run_in("db", &["serve", "db"], json!([])).await;
    let [sandbox, _, db] = pod.shells().try_into().expect("three processes");
    assert_eq!([&sandbox, &db].map(pids), [GUEST, GUEST]);
    let seen = pod.processes("web").await;
    assert_eq!(seen, ["pause", "serve db", "serve web"]);
}

/// A container can leave a set-user-ID program of root in its files.
#[tokio::test]
async fn other_users_of_the_host_cannot_reach_the_files_of_a_pod() {
    use std::os::unix::fs::PermissionsExt;

    let pod = Pod::running().await;
    let share = pod.share();
    let around = std::fs::metadata(share.parent().expect("parent")).expect("metadata");
    assert_eq!(around.permissions().mode() & 0o077, 0);
}

#[tokio::test]
async fn each_container_of_a_pod_has_its_own_process_state() {
    let pod = Pod::running().await;
    for (id, uid) in [("web", 1000_i64), ("db", 2000)] {
        let bundle = Bundle::named(pod.dir.path(), id);
        bundle.configure(|config| {
            config["annotations"] = json!({"io.kubernetes.cri.sandbox-id": "pod"});
            config["process"]["user"] = json!({"uid": uid, "gid": uid + 1, "umask": 7});
            config["process"]["env"] = json!([format!("NAME={id}")]);
        });
        pod.create_in(&bundle, id).await.expect("create");
        pod.try_start(id, "").await.expect("start");
        let shell = pod.shells().pop().expect("a shell");
        assert_eq!(shell.field(6), &variables(&[("NAME", id)]));
        let Value::Map(state) = shell.field(8) else {
            panic!("no process state in {shell:?}");
        };
        let int = |value: i128| Value::Int(value);
        assert_eq!(
            state[..4],
            [
                (int(1), int(uid.into())),
                (int(2), int((uid + 1).into())),
                (int(3), Value::Array(Vec::new())),
                (int(4), int(7))
            ]
        );
    }
}

#[tokio::test]
async fn a_killed_container_leaves_its_pod_running() {
    let mut pod = Pod::running().await;
    pod.run("web", &["trap"]).await;
    pod.run("db", &["serve"]).await;
    pod.exec("web", "side", &["serve"]).await;
    pod.kill("web", 9).await.expect("kill");
    assert_eq!(pod.event().await, "/tasks/exit web side 137");
    assert_eq!(pod.event().await, "/tasks/exit web web 137");

    let [_, web, _, side] = pod.shells().try_into().expect("four processes");
    let signals = pod.shim.fabricd.signals();
    assert_eq!(signals.len(), 2);
    for expected in [sigkill(&web, true), sigkill(&side, true)] {
        assert!(signals.iter().any(|s| s.fields == expected), "{signals:?}");
    }
    assert!(pod.is_task_running("db").await);
    assert!(pod.is_task_running("pod").await);

    assert_eq!(pod.delete("web").await, 137);
    assert_eq!(pod.event().await, "/tasks/delete web 137");
    assert!(!pod.share().join("web").exists());
    assert!(pod.share().join("db").exists());
    assert!(pod.shim.fabricd.requests(VM_STOP).is_empty());
    assert!(pod.shim.fabricd.is_running());
}

#[tokio::test]
async fn a_container_that_ends_by_itself_leaves_its_pod_running() {
    let mut pod = Pod::running().await;
    pod.run("job", &["print", "done"]).await;
    assert_eq!(pod.event().await, "/tasks/exit job job 7");
    assert!(pod.is_task_running("pod").await);
    assert!(pod.shim.fabricd.requests(VM_STOP).is_empty());
    // Its name is free again, as when a container is restarted.
    assert_eq!(pod.delete("job").await, 7);
    assert_eq!(pod.event().await, "/tasks/delete job 7");
    std::fs::remove_dir_all(pod.dir.path().join("job")).expect("remove the bundle");
    std::fs::remove_dir_all(pod.dir.path().join("job-work")).expect("remove the bundle");
    pod.run("job", &["serve"]).await;
}

#[tokio::test]
async fn a_container_that_was_not_started_ends_without_the_guest() {
    let mut pod = Pod::running().await;
    pod.create("web", &["serve"]).await;
    pod.kill("web", 15).await.expect("kill");
    assert_eq!(pod.event().await, "/tasks/exit web web 143");
    assert_eq!(pod.delete("web").await, 143);
    assert_eq!(pod.event().await, "/tasks/delete web 143");
    pod.create("db", &["serve"]).await;
    assert_eq!(pod.delete("db").await, 137);
    assert_eq!(pod.event().await, "/tasks/exit db db 137");
    assert_eq!(pod.event().await, "/tasks/delete db 137");
    assert_eq!(pod.shim.fabricd.signals(), []);
    assert!(pod.shim.fabricd.is_running());
}

#[tokio::test]
async fn stopping_the_sandbox_stops_every_container() {
    let mut pod = Pod::running().await;
    pod.run("web", &["serve"]).await;
    pod.run("db", &["trap"]).await;
    pod.create("late", &["serve"]).await;
    pod.kill("pod", 9).await.expect("kill");

    let mut ended = vec![pod.event().await, pod.event().await, pod.event().await];
    ended.sort();
    assert_eq!(
        ended,
        [
            "/tasks/exit db db 137",
            "/tasks/exit late late 137",
            "/tasks/exit web web 137"
        ]
    );
    assert_eq!(pod.event().await, "/tasks/exit pod pod 137");
    let [_, web, db] = pod.shells().try_into().expect("three processes");
    let signals = pod.shim.fabricd.signals();
    assert_eq!(signals.len(), 2);
    for expected in [sigkill(&web, true), sigkill(&db, true)] {
        assert!(signals.iter().any(|s| s.fields == expected), "{signals:?}");
    }
    // The containers end first, so that what they wrote is not lost with the microVM.
    let mut operations = pod.shim.fabricd.operations();
    operations.retain(|op| [VM_SIGNAL, VM_STOP].contains(op));
    assert_eq!(operations.last(), Some(&VM_STOP));
    assert_eq!(pod.shim.fabricd.requests(VM_STOP).len(), 1);

    let refused = [
        pod.try_start("late", "").await,
        pod.try_create("next", &["serve"]).await,
    ];
    for result in refused {
        match result {
            Err(ttrpc::Error::RpcStatus(status)) => {
                assert_eq!(status.code(), Code::FAILED_PRECONDITION);
            }
            other => panic!("not refused: {other:?}"),
        }
    }

    for id in ["pod", "web", "db", "late"] {
        assert_eq!(pod.delete(id).await, 137);
        assert_eq!(pod.event().await, format!("/tasks/delete {id} 137"));
    }
    pod.shut_down().await;
    soon(pod.shim.server).await.expect("the server returns");
    pod.shim.events.expect_no_more().await;
}

#[tokio::test]
async fn a_sandbox_that_ends_by_itself_takes_its_containers_with_it() {
    let mut pod = Pod::running().await;
    pod.run("web", &["trap"]).await;
    pod.kill("pod", 15).await.expect("kill");
    assert_eq!(pod.event().await, "/tasks/exit web web 137");
    assert_eq!(pod.event().await, "/tasks/exit pod pod 143");
    assert!(!pod.shim.fabricd.is_running());
}

#[tokio::test]
async fn a_sandbox_whose_microvm_does_not_stop_is_stopped_again() {
    let mut pod = Pod::running().await;
    pod.run("web", &["serve"]).await;
    pod.shim.fabricd.refuse_stop(true);
    pod.kill("pod", 9).await.expect_err("the microVM runs");
    assert_eq!(pod.event().await, "/tasks/exit web web 137");
    assert!(pod.is_task_running("pod").await);
    pod.shim.fabricd.refuse_stop(false);
    pod.kill("pod", 9).await.expect("kill");
    assert_eq!(pod.event().await, "/tasks/exit pod pod 137");
}

#[tokio::test]
async fn a_container_needs_its_sandbox() {
    let pod = Pod::none().await;
    match pod.try_create("web", &["serve"]).await {
        Err(ttrpc::Error::RpcStatus(status)) => {
            assert_eq!(status.code(), Code::FAILED_PRECONDITION);
            assert!(status.message().contains("pod"), "{status:?}");
        }
        other => panic!("not refused: {other:?}"),
    }
    assert!(pod.shim.fabricd.requests(VM_BOOT_INTERACTIVE).is_empty());
}
