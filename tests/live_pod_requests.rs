#![forbid(unsafe_code)]
#![cfg(unix)]
//! What a pod is given, in a real microVM: the network of a namespace, secrets, bind mounts and published ports.
//!
//! The tests need a Linux host with `/dev/kvm`, `cloud-hypervisor`, `virtiofsd` and access to the registry of `alpine`, and in `FABRIC_TEST_FABRICD`, `FABRIC_TEST_KERNEL` and `FABRIC_TEST_GUEST_INIT` the paths of a `fabricd` that reports `vm_network_namespace`, `vm_secrets`, `vm_binds` and `vm_publish`, of a kernel and of the matching `fabric-guest-init`.

mod common;

use std::time::Duration;

use common::live::{host, Network};
use fabric_traits::{ContainerRuntime, ExecSpec, LoopbackScope};
use ocishim::{captured_process_state, ExecProcess, FabricDaemonRuntime, Rootfs, EMPTY_DIR_SOURCE};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

const POD: &str = "live-pod";
const PORT: u16 = 18080;

/// What a shell script of the pod prints. It has to succeed.
async fn sh(runtime: &FabricDaemonRuntime, script: &str) -> String {
    let spec = ExecSpec {
        argv: vec!["/bin/sh".into(), "-ec".into(), script.into()],
        env: vec![("PATH".into(), "/usr/sbin:/usr/bin:/sbin:/bin".into())],
        cwd: "/".into(),
        uid: 0,
        gid: 0,
        pty: false,
        memoize_hermetic: false,
        trace: None,
        state: captured_process_state(),
    };
    let exec_id = runtime.exec(POD, spec).await.expect("exec").exec_id;
    let Some(ExecProcess::Finished(out)) = runtime.take_exec(exec_id).await else {
        panic!("'{script}' has not ended");
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.exit_code, 0, "{script}: {stderr}");
    String::from_utf8(out.stdout).expect("text")
}

/// What the pod sends to a client of `PORT` at `address`, once a program in it listens.
async fn greeting(address: &str) -> String {
    for _ in 0..100 {
        let mut said = String::new();
        if let Ok(mut client) = TcpStream::connect((address, PORT)).await {
            // A connection that the guest does not take ends without a word.
            if client.read_to_string(&mut said).await.is_ok() && !said.is_empty() {
                return said;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("nothing answers on port {PORT}");
}

#[tokio::test]
#[ignore = "requires root, /dev/kvm, cloud-hypervisor, network access, FABRIC_TEST_FABRICD, FABRIC_TEST_KERNEL and FABRIC_TEST_GUEST_INIT"]
async fn a_pod_is_reached_on_the_address_of_its_network_namespace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_fabricd, runtime) = host(dir.path()).await;
    let network = Network::new();
    let image = runtime
        .pull_and_cache("docker.io/library/alpine:latest", None)
        .await
        .expect("pull");
    let rootfs = Rootfs::from_layers(&image.layer_blobs).expect("unpack");
    runtime
        .create_pod_from_rootfs(POD, rootfs, None, Some(&network.path()))
        .await
        .expect("create pod");

    let routes = sh(&runtime, "ip route; ping -c 1 -W 5 10.78.0.1 >&2").await;
    assert!(
        routes.contains("default via 10.78.0.1 dev eth0"),
        "{routes}"
    );
    let serve = format!("nc -l -p {PORT} -e echo hello");
    let (_, said) = tokio::join!(sh(&runtime, &serve), greeting("10.78.0.2"));
    assert_eq!(said, "hello\n");

    runtime.stop_container_vm(POD).await.expect("stop");
    let left = network.links();
    assert!(left.contains("eth0") && !left.contains("fbtap"), "{left}");
}

#[tokio::test]
#[ignore = "requires /dev/kvm, cloud-hypervisor, virtiofsd, network access, FABRIC_TEST_FABRICD, FABRIC_TEST_KERNEL and FABRIC_TEST_GUEST_INIT"]
async fn a_running_pod_gets_secrets_bind_mounts_and_published_ports() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_fabricd, runtime) = host(dir.path()).await;
    let image = runtime
        .resolve_oci("docker.io/library/alpine:latest")
        .await
        .expect("pull");
    let pod = runtime
        .create_pod_microvm(POD, &image)
        .await
        .expect("create pod");
    let vms = runtime.list_vms().await.expect("list");
    assert_eq!(vms[0].wg_vip, Some(pod.wg_vip.to_string()));

    let secrets = |value: &str, name: &str| [(name.to_string(), value.as_bytes().to_vec())].into();
    let list = "cd /run/fabric/secrets && for f in *; do echo $f $(cat $f); done";
    runtime
        .update_pod_secrets(POD, secrets("first", "token"))
        .await
        .expect("secrets");
    assert_eq!(sh(&runtime, list).await, "token first\n");
    runtime
        .update_pod_secrets(POD, secrets("second", "key"))
        .await
        .expect("other secrets");
    assert_eq!(sh(&runtime, list).await, "key second\n");

    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).expect("directory");
    std::fs::write(shared.join("from-host"), "host").expect("write");
    runtime
        .attach_bind_mount(POD, &shared.display().to_string(), "/data")
        .await
        .expect("bind mount");
    let seen = sh(&runtime, "cat /data/from-host; echo pod > /data/from-pod").await;
    assert_eq!(seen, "host");
    let written = std::fs::read_to_string(shared.join("from-pod")).expect("read");
    assert_eq!(written, "pod\n");

    runtime
        .attach_bind_mount(POD, EMPTY_DIR_SOURCE, "/emptydir")
        .await
        .expect("emptyDir");
    let state =
        "stat -c %a /emptydir; ls -A /emptydir; [ $(stat -c %d /) != $(stat -c %d /emptydir) ]";
    assert_eq!(sh(&runtime, state).await, "777\n");

    runtime
        .publish_port(POD, PORT, LoopbackScope::Isolated)
        .await
        .expect("publish");
    let serve = format!("nc -l -p {PORT} -e echo hello");
    let (_, said) = tokio::join!(sh(&runtime, &serve), greeting("127.0.0.1"));
    assert_eq!(said, "hello\n");

    runtime.stop_container_vm(POD).await.expect("stop");
    assert!(TcpStream::connect(("127.0.0.1", PORT)).await.is_err());
}
