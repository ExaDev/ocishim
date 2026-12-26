#![forbid(unsafe_code)]
#![cfg(unix)]
//! The shim program as containerd runs it: `start`, a server left behind, `delete`, and what each prints.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use common::task::{connect, soon, Bundle, EventServer, PATIENCE};
use common::{FakeFabricd, Guest, VM_STOP};
use containerd_shim_protos::api;
use containerd_shim_protos::bootstrap_api::{BootstrapParams, BootstrapResult};
use containerd_shim_protos::protobuf::Message;
use containerd_shim_protos::shim_async::TaskClient;
use containerd_shim_protos::types::introspection::RuntimeInfo;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use ttrpc::context::with_duration;

const SHIM: &str = env!("CARGO_BIN_EXE_containerd-shim-fabric-v2");

struct Host {
    fabricd: FakeFabricd,
    events: EventServer,
    bundle: Bundle,
    // In `/tmp`, since a socket path with a hash in it does not fit under the longer temporary directory of macOS.
    dir: tempfile::TempDir,
    servers: Vec<u32>,
}

/// The program leaves its server running, so a test that ends early would too.
impl Drop for Host {
    fn drop(&mut self) {
        for pid in &self.servers {
            let pid = pid.to_string();
            let command = std::process::Command::new("ps")
                .args(["-o", "command=", "-p", &pid])
                .output()
                .expect("ps");
            // One that has ended may have left its number to another program.
            if String::from_utf8_lossy(&command.stdout).starts_with(SHIM) {
                std::process::Command::new("kill")
                    .args(["-9", &pid])
                    .status()
                    .expect("kill");
            }
        }
    }
}

async fn host() -> Host {
    let dir = tempfile::tempdir_in("/tmp").expect("tempdir");
    std::fs::write(dir.path().join("vmlinux"), b"kernel").expect("kernel");
    std::fs::write(dir.path().join("init"), b"guest-init").expect("init");
    Host {
        fabricd: FakeFabricd::start(dir.path(), Guest::Stay),
        events: EventServer::start(&dir.path().join("events.sock")).await,
        bundle: Bundle::new(dir.path()),
        dir,
        servers: Vec::new(),
    }
}

impl Host {
    fn command(&self) -> Command {
        self.command_in(&self.bundle)
    }

    fn command_in(&self, bundle: &Bundle) -> Command {
        let mut command = Command::new(SHIM);
        command
            .current_dir(&bundle.path)
            .env("FABRIC_DAEMON_SOCK", &self.fabricd.socket)
            .env("FABRIC_KERNEL_PATH", self.dir.path().join("vmlinux"))
            .env("FABRIC_GUEST_INIT_BIN", self.dir.path().join("init"))
            .env("MAX_SHIM_VERSION", "5")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Run the shim as containerd does and return what it printed, which is only on standard output.
    async fn run(&self, id: &str, action: &[&str], stdin: &[u8]) -> Vec<u8> {
        let output = self.output(&self.bundle, id, action, stdin).await;
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{errors}");
        assert_eq!(errors, "");
        output.stdout
    }

    async fn output(&self, bundle: &Bundle, id: &str, action: &[&str], stdin: &[u8]) -> Output {
        let mut command = self.command_in(bundle);
        command
            .args(["-namespace", "test-ns"])
            .args(["-address", "/run/containerd/containerd.sock"])
            .args(["-publish-binary", "/usr/bin/containerd"])
            .args(["-id", id])
            .args(action);
        let mut child = command.spawn().expect("run the shim");
        let mut input = child.stdin.take().expect("stdin");
        input.write_all(stdin).await.expect("write stdin");
        drop(input);
        // The server it leaves behind must not hold the output open, or this never returns.
        soon(child.wait_with_output()).await.expect("output")
    }

    fn params(&self, id: &str) -> Vec<u8> {
        BootstrapParams {
            instance_id: id.into(),
            namespace: "test-ns".into(),
            containerd_ttrpc_address: self.dir.path().join("events.sock").display().to_string(),
            socket_dir: Some(self.dir.path().join("s").display().to_string()),
            ..Default::default()
        }
        .write_to_bytes()
        .expect("encode")
    }

    async fn start(&mut self) -> String {
        let printed = self.run("box", &["start"], &self.params("box")).await;
        let result = BootstrapResult::parse_from_bytes(&printed).expect("decode");
        assert_eq!((result.version, result.protocol.as_str()), (3, "ttrpc"));
        let connected = connect(&result.address)
            .await
            .connect(with_duration(PATIENCE), &api::ConnectRequest::new())
            .await
            .expect("connect");
        self.servers.push(connected.shim_pid);
        result.address
    }

    /// Run the task `box` and return the pid of what stands for it.
    async fn run_task(&mut self, client: &TaskClient) -> u32 {
        let create = api::CreateTaskRequest {
            id: "box".into(),
            bundle: self.bundle.path.display().to_string(),
            ..Default::default()
        };
        client
            .create(with_duration(PATIENCE), &create)
            .await
            .expect("create");
        assert_eq!(self.events.next().await, "/tasks/create box ");
        let start = api::StartRequest {
            id: "box".into(),
            ..Default::default()
        };
        let started = client
            .start(with_duration(PATIENCE), &start)
            .await
            .expect("start");
        assert_eq!(self.events.next().await, "/tasks/start box");
        let command = command_of(started.pid).await;
        assert!(command.ends_with(" stand-in"), "{command:?}");
        started.pid
    }
}

/// The command line of a process, which is empty for one that is not there.
async fn command_of(pid: u32) -> String {
    let ps = Command::new("ps")
        .args(["-ww", "-o", "command=", "-p", &pid.to_string()])
        .output()
        .await
        .expect("ps");
    String::from_utf8_lossy(&ps.stdout).trim().to_string()
}

async fn delete_and_shut_down(client: &TaskClient) {
    let delete = api::DeleteRequest {
        id: "box".into(),
        ..Default::default()
    };
    client
        .delete(with_duration(PATIENCE), &delete)
        .await
        .expect("delete");
    let shutdown = api::ShutdownRequest {
        id: "box".into(),
        ..Default::default()
    };
    client
        .shutdown(with_duration(PATIENCE), &shutdown)
        .await
        .expect("shut down");
}

fn socket_of(address: &str) -> PathBuf {
    PathBuf::from(address.strip_prefix("unix://").expect("a unix address"))
}

async fn until_gone(path: &Path) {
    soon(async {
        while path.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[tokio::test]
async fn a_started_shim_serves_a_task_until_it_is_shut_down() {
    let mut host = host().await;
    let address = host.start().await;
    let socket = socket_of(&address);
    assert_eq!(
        std::fs::read_to_string(host.bundle.path.join("address")).expect("address"),
        address
    );
    assert_eq!(mode(&socket), 0o600);
    assert_eq!(mode(&host.dir.path().join("s")), 0o700);
    // Asked again for the same task, it answers with the shim that is there.
    assert_eq!(host.start().await, address);

    let client = connect(&address).await;
    host.run_task(&client).await;
    let kill = api::KillRequest {
        id: "box".into(),
        signal: 9,
        ..Default::default()
    };
    client
        .kill(with_duration(PATIENCE), &kill)
        .await
        .expect("kill");
    assert_eq!(host.events.next().await, "/tasks/exit box box 137");
    delete_and_shut_down(&client).await;
    assert_eq!(host.events.next().await, "/tasks/delete box 137");
    until_gone(&socket).await;
}

/// The last events of a task are published just before the program ends, and containerd may be restarting then.
#[tokio::test]
async fn the_program_stays_until_its_events_are_delivered() {
    let mut host = host().await;
    let address = host.start().await;
    let client = connect(&address).await;
    host.run_task(&client).await;
    let socket = host.dir.path().join("events.sock");
    let placeholder = EventServer::start(&host.dir.path().join("other.sock")).await;
    std::mem::replace(&mut host.events, placeholder)
        .stop()
        .await;
    if socket.exists() {
        std::fs::remove_file(&socket).expect("remove the socket");
    }
    let kill = api::KillRequest {
        id: "box".into(),
        signal: 9,
        ..Default::default()
    };
    client
        .kill(with_duration(PATIENCE), &kill)
        .await
        .expect("kill");
    let wait = api::WaitRequest {
        id: "box".into(),
        ..Default::default()
    };
    client
        .wait(with_duration(PATIENCE), &wait)
        .await
        .expect("wait");
    delete_and_shut_down(&client).await;
    host.events = EventServer::start(&socket).await;
    assert_eq!(host.events.next().await, "/tasks/exit box box 137");
    assert_eq!(host.events.next().await, "/tasks/delete box 137");
}

/// containerd runs `delete` when it has lost a shim, which here was killed and could clean up nothing itself.
#[tokio::test]
async fn delete_cleans_up_after_a_shim_that_was_killed() {
    let mut host = host().await;
    let address = host.start().await;
    let client = connect(&address).await;
    let stand_in = host.run_task(&client).await;
    let killed = Command::new("kill")
        .args(["-9", &host.servers[0].to_string()])
        .status()
        .await
        .expect("kill");
    assert!(killed.success());
    // Nothing stands for a container that no shim has.
    soon(async {
        while command_of(stand_in).await.ends_with(" stand-in") {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(host.fabricd.is_running());
    assert!(socket_of(&address).exists());

    let bundle = host.bundle.path.display().to_string();
    for _ in 0..2 {
        let printed = host.run("box", &["-bundle", &bundle, "delete"], b"").await;
        let deleted = api::DeleteResponse::parse_from_bytes(&printed).expect("decode");
        assert_eq!(deleted.exit_status, 137);
        assert!(deleted.exited_at.is_some());
        assert!(!host.fabricd.is_running());
        assert!(!socket_of(&address).exists());
    }
    assert_eq!(host.fabricd.requests(VM_STOP).len(), 1);
}

/// Older versions of containerd run `start` for each container of a pod, and `delete` when one has failed.
#[tokio::test]
async fn the_containers_of_a_pod_have_one_shim() {
    let mut host = host().await;
    host.bundle.join_pod("box", &["pause"]);
    let address = host.start().await;
    let client = connect(&address).await;
    host.run_task(&client).await;

    let member = Bundle::named(host.dir.path(), "member");
    member.join_pod("box", &["serve"]);
    let started = host
        .output(&member, "member", &["start"], &host.params("member"))
        .await;
    assert!(started.status.success());
    let result = BootstrapResult::parse_from_bytes(&started.stdout).expect("decode");
    assert_eq!(result.address, address);

    // The socket and the microVM belong to the pod.
    let bundle = member.path.display().to_string();
    let deleted = host
        .output(&member, "member", &["-bundle", &bundle, "delete"], b"")
        .await;
    assert!(deleted.status.success());
    assert!(host.fabricd.is_running());
    assert!(socket_of(&address).exists());
    connect(&address)
        .await
        .connect(with_duration(PATIENCE), &api::ConnectRequest::new())
        .await
        .expect("the shim still answers");
}

#[tokio::test]
async fn a_container_whose_pod_has_no_shim_gets_none() {
    let host = host().await;
    host.bundle.join_pod("gone", &["serve"]);
    let output = host
        .output(&host.bundle, "box", &["start"], &host.params("box"))
        .await;
    assert!(!output.status.success());
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(errors.contains("the sandbox 'gone'"), "{errors}");
    assert!(!host.bundle.path.join("address").exists());
}

#[tokio::test]
async fn delete_fails_while_the_microvm_cannot_be_stopped() {
    let mut host = host().await;
    let address = host.start().await;
    host.run_task(&connect(&address).await).await;
    host.fabricd.refuse_stop(true);
    let mut command = host.command();
    command.args(["-namespace", "test-ns", "-id", "box", "delete"]);
    let output = soon(command.output()).await.expect("output");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("the microVM does not stop"));

    host.fabricd.refuse_stop(false);
    let bundle = host.bundle.path.display().to_string();
    host.run("box", &["-bundle", &bundle, "delete"], b"").await;
    assert!(!host.fabricd.is_running());
}

#[tokio::test]
async fn the_program_describes_itself() {
    let host = host().await;
    let output = host.command().arg("-info").output().await.expect("info");
    let info = RuntimeInfo::parse_from_bytes(&output.stdout).expect("decode");
    assert_eq!(info.name, "io.containerd.fabric.v2");
    assert_eq!(info.version.version, env!("CARGO_PKG_VERSION"));
    let output = host.command().arg("-v").output().await.expect("version");
    assert!(String::from_utf8_lossy(&output.stdout).contains(env!("CARGO_PKG_VERSION")));
    let output = host.command().arg("start").output().await.expect("start");
    assert!(!output.status.success());
}
