#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! A containerd of its own runs the containers of a pod through the shim, in one real microVM.
//!
//! The test needs what `live_pod_requests` needs except for a registry, and root, `containerd` and `ctr` on the `PATH`, and in `FABRIC_TEST_BUSYBOX` the path of a static `busybox`, which is all the images have.

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::containerd::{Containerd, Entry, Host};
use common::live::{host, path_from, Network};
use common::task::soon;

const RUNTIME: &str = "--runtime=io.containerd.fabric.v2";
const IN_POD: &str = "--annotation=io.kubernetes.cri.sandbox-id=pod";
/// The images of the containers with their own files, each named after its container.
const SANDBOX: &str = "example.com/pod:v1";
const WEB: &str = "example.com/web:v1";
const DB: &str = "example.com/db:v1";

/// An image whose `/srv/name` has `name` and belongs to `owner`.
fn image(name: &str, owner: (u64, u64)) -> Vec<Entry> {
    let busybox = std::fs::read(path_from("FABRIC_TEST_BUSYBOX")).expect("busybox");
    let applets = [
        "cat", "date", "httpd", "kill", "ls", "setsid", "sh", "sleep", "stat", "tr", "wget",
    ];
    let mut entries = vec![Entry::file("bin/busybox", busybox)];
    entries.extend(applets.map(|applet| Entry::link(&format!("bin/{applet}"), "busybox")));
    entries.push(Entry {
        owner,
        ..Entry::file("srv/name", name)
    });
    entries
}

struct Pod(Containerd);

impl Pod {
    /// Run the container `id` in the background.
    async fn run(&self, id: &str, image: &str, options: &[&str], command: &[&str]) {
        let run = ["run", "-d", RUNTIME, IN_POD];
        let args = [&run[..], options, &[image, id], command].concat();
        self.0.ctr(&args).await;
    }

    /// What a shell script prints that runs in the container `id`.
    async fn sh(&self, id: &str, script: &str) -> String {
        let exec = ["tasks", "exec", "--exec-id", "test", id];
        let script = ["/bin/sh", "-ec", script];
        self.0.ctr(&[&exec[..], &script].concat()).await
    }

    /// Run a script in the container `id` until what it prints contains `expected`.
    async fn sees(&self, id: &str, script: &str, expected: &str) {
        soon(async {
            while !self.sh(id, script).await.contains(expected) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
    }

    /// The process of the container `id` on the host, and whether it runs, as `ctr tasks ls` shows them.
    async fn task(&self, id: &str) -> (String, String) {
        let tasks = self.0.ctr(&["tasks", "ls"]).await;
        let fields = tasks
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|fields| fields.first() == Some(&id))
            .unwrap_or_else(|| panic!("no task '{id}' in {tasks}"));
        (fields[1].into(), fields[2].into())
    }

    async fn stopped(&self, id: &str) {
        soon(async {
            while self.task(id).await.1 != "STOPPED" {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
    }

    /// Delete the container `id`, whose process has ended with `code`.
    async fn delete(&self, id: &str, code: u8) {
        let deleted = self.0.command(&["tasks", "delete", id]).await;
        let errors = String::from_utf8_lossy(&deleted.stderr);
        assert!(errors.contains(&format!("exit code {code}")), "{errors}");
        self.0.ctr(&["containers", "delete", id]).await;
    }
}

/// The command lines of all processes a container sees.
const PROCESSES: &str = "cat /proc/[0-9]*/cmdline | tr '\\0' ' '";

#[tokio::test]
#[ignore = "requires root, /dev/kvm, cloud-hypervisor, virtiofsd, containerd, FABRIC_TEST_FABRICD, FABRIC_TEST_KERNEL, FABRIC_TEST_GUEST_INIT and FABRIC_TEST_BUSYBOX"]
async fn containerd_runs_a_pod_in_one_microvm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_fabricd, runtime) = host(dir.path()).await;
    let network = Network::new();
    let socket = dir.path().join("fabricd.sock");
    let (kernel, guest_init) = (
        path_from("FABRIC_TEST_KERNEL"),
        path_from("FABRIC_TEST_GUEST_INIT"),
    );
    let host = Host {
        fabricd: &socket,
        kernel: &kernel,
        guest_init: &guest_init,
    };
    let (sandbox, web, db) = (
        image("pod", (0, 0)),
        image("web", (1000, 1001)),
        image("db", (2000, 2001)),
    );
    let images = [(SANDBOX, &sandbox[..]), (WEB, &web[..]), (DB, &db[..])];
    let mut pod = Pod(Containerd::start(host, &images).await);

    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).expect("directory");
    let ticks = || std::fs::read(shared.join("ticks")).map_or(0, |ticks| ticks.len());
    let mount = format!(
        "--mount=type=bind,src={},dst=/data,options=rbind:rw",
        shared.display()
    );
    let namespace = format!("--with-ns=network:{}", network.path().display());
    let forever = ["/bin/sleep", "4321"];
    pod.run("pod", SANDBOX, &[&namespace], &forever).await;
    // It leaves a process in a session of its own behind, which writes to the host for as long as it lives.
    let serve = "trap 'exit 5' TERM
        setsid sh -c 'while :; do date >> /data/ticks; sleep 1; done' &
        httpd -f -p 8080 -h /srv & wait";
    pod.run("web", WEB, &[&mount], &["/bin/sh", "-c", serve])
        .await;
    let wait = "trap 'exit 6' TERM; sleep 8765 & wait";
    pod.run("db", DB, &[], &["/bin/sh", "-c", wait]).await;
    assert_eq!(runtime.list_vms().await.expect("list").len(), 1);

    // Each has the files of its own image, with their owners.
    let file = "cat /srv/name; stat -c ' %u:%g' /srv/name";
    assert_eq!(pod.sh("pod", file).await, "pod 0:0\n");
    assert_eq!(pod.sh("web", file).await, "web 1000:1001\n");
    assert_eq!(pod.sh("db", file).await, "db 2000:2001\n");

    // One network for all of them, which the host reaches on the address of the namespace.
    let get = "wget -q -O - http://127.0.0.1:8080/name || :";
    pod.sees("db", get, "web").await;
    let answer = soon(reqwest::get("http://10.78.0.2:8080/name"))
        .await
        .expect("connect");
    assert_eq!(answer.text().await.expect("text"), "web");

    // The user, groups, umask and limits of the configuration.
    let state = ["/bin/cat", "/proc/self/status", "/proc/self/limits"];
    let run = ["run", "--rm", RUNTIME, IN_POD, "--user=1000:1001"];
    let state = pod.0.ctr(&[&run[..], &[DB, "user"], &state].concat()).await;
    let state: Vec<String> = state
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    for expected in [
        "Uid: 1000 1000 1000 1000",
        "Gid: 1001 1001 1001 1001",
        "Umask: 0022",
        "Max open files 1024 1024 files",
    ] {
        assert!(state.iter().any(|line| line == expected), "{state:?}");
    }

    // Each sees its own processes and no others, except for one that was told to join.
    let seen = pod.sh("web", PROCESSES).await;
    assert!(seen.contains("httpd") && !seen.contains("8765"), "{seen}");
    let seen = pod.sh("db", PROCESSES).await;
    assert!(seen.contains("8765") && !seen.contains("httpd"), "{seen}");
    let join = format!("--with-ns=pid:/proc/{}/ns/pid", pod.task("pod").await.0);
    pod.run("join", DB, &[&join], &["/bin/sleep", "2468"]).await;
    for id in ["pod", "join"] {
        let seen = pod.sh(id, PROCESSES).await;
        assert!(seen.contains("4321") && seen.contains("2468"), "{seen}");
        assert!(!seen.contains("httpd"), "{seen}");
    }

    // The first process of a container gets the signals it handles, from an exec and from containerd.
    soon(async {
        let before = ticks();
        while ticks() == before {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    // The exec may end with the container it is in, so what it returns says nothing.
    let kill = ["tasks", "exec", "--exec-id", "kill", "web", "/bin/kill"];
    pod.0.command(&[&kill[..], &["-TERM", "1"]].concat()).await;
    pod.stopped("web").await;
    // What it left behind has ended with it, in a session of its own or not.
    let before = ticks();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(ticks(), before);
    pod.delete("web", 5).await;
    pod.0.ctr(&["tasks", "kill", "-s", "SIGTERM", "db"]).await;
    pod.stopped("db").await;
    pod.delete("db", 6).await;

    // It does not get one that it does not handle, and goes on.
    pod.0.ctr(&["tasks", "kill", "-s", "SIGTERM", "pod"]).await;
    assert_eq!(pod.sh("pod", "cat /srv/name").await, "pod");
    assert_eq!(pod.task("pod").await.1, "RUNNING");

    // The end of the sandbox is the end of the pod.
    pod.0.ctr(&["tasks", "kill", "-s", "SIGKILL", "pod"]).await;
    for id in ["join", "pod"] {
        pod.stopped(id).await;
        pod.delete(id, 137).await;
    }
    assert!(runtime.list_vms().await.expect("list").is_empty());
    assert!(!network.links().contains("fbtap"), "{}", network.links());
    assert_eq!(pod.0.bundles(), Vec::<PathBuf>::new());
    pod.0.process.kill().await.expect("stop containerd");
}
