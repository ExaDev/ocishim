//! A real `fabricd` for the tests that boot microVMs.
//!
//! `FABRIC_TEST_FABRICD`, `FABRIC_TEST_KERNEL` and `FABRIC_TEST_GUEST_INIT` have the paths of `fabricd`, of a kernel and of the matching `fabric-guest-init`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fabric_schema::runtime::RuntimeId;
use ocishim::{FabricDaemonConfig, FabricDaemonRuntime};

pub struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

pub fn path_from(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

/// A `fabricd` with its state in `dir` and its socket in `dir/fabricd.sock`, and a runtime for its microVMs.
pub async fn host(dir: &Path) -> (KillOnDrop, FabricDaemonRuntime) {
    let socket = dir.join("fabricd.sock");
    let fabricd = KillOnDrop(
        Command::new(path_from("FABRIC_TEST_FABRICD"))
            .arg("--state-dir")
            .arg(dir.join("state"))
            .arg("--socket")
            .arg(&socket)
            .args(["--listen", "127.0.0.1:0", "--node-name", "live-pod-host"])
            .stdout(Stdio::null())
            .spawn()
            .expect("start fabricd"),
    );
    let mut config = FabricDaemonConfig::host_default(socket);
    config.kernel_path = Some(path_from("FABRIC_TEST_KERNEL"));
    config.guest_init_path = Some(path_from("FABRIC_TEST_GUEST_INIT"));
    config.runtime_id = RuntimeId::CORE_KVM.into();
    config.work_dir = dir.join("work");
    let runtime = FabricDaemonRuntime::new(config);
    for _ in 0..150 {
        if runtime.list_vms().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (fabricd, runtime)
}

/// The network namespace of a pod, as a CNI plugin makes it: with the address 10.78.0.2, which this host reaches.
pub struct Network(String);

impl Network {
    pub fn new() -> Self {
        let name = format!("live-pod-{}", std::process::id());
        let script = format!(
            "ip netns add {name}
             ip link add live-pod type veth peer name eth0 netns {name}
             ip address add 10.78.0.1/24 dev live-pod
             ip link set live-pod up
             ip -n {name} address add 10.78.0.2/24 dev eth0
             ip -n {name} link set eth0 up
             ip -n {name} route add default via 10.78.0.1"
        );
        let made = Command::new("sh").args(["-ec", &script]).status();
        assert!(made.expect("sh").success());
        Self(name)
    }

    pub fn path(&self) -> PathBuf {
        Path::new("/run/netns").join(&self.0)
    }

    /// The interfaces in the namespace.
    pub fn links(&self) -> String {
        let links = Command::new("ip")
            .args(["-n", &self.0, "link", "show"])
            .output()
            .expect("ip");
        String::from_utf8_lossy(&links.stdout).into_owned()
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        drop(
            Command::new("ip")
                .args(["link", "delete", "live-pod"])
                .status(),
        );
        drop(
            Command::new("ip")
                .args(["netns", "delete", &self.0])
                .status(),
        );
    }
}
