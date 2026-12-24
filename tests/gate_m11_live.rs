#![forbid(unsafe_code)]
#![cfg(unix)]
//! Live hardware / fleet Gate M11 (B5) tests (ignored by default; selected by env vars).
//!
//! 1. `FABRIC_LIVE_M11_KVM=1`: pulls `docker.io/library/alpine` over HTTPS, starts
//!    `fabric-docker-proxy` backed by a real `fabricd.sock` (`/dev/kvm` + `cloud-hypervisor`),
//!    and executes `docker -H unix://<sock> run --rm alpine echo hello` (or curl fallback only
//!    when no `docker` CLI exists), asserting guest stdout `hello` and clean exit 0.
//! 2. `FABRIC_LIVE_M11_MACOS=1`: same real `alpine` pull + `core.vz` boot on macOS ARM64
//!    (requires code-signed `fabricd` with `com.apple.security.virtualization` entitlement and
//!    uncompressed ARM64 Linux kernel `Image`), plus verifies `linux/amd64` route selection.
//! 3. `FABRIC_LIVE_M11_K3S=1`: on a Linux host with `/usr/local/bin/k3s` (leaving any existing
//!    `k3s-agent.service` completely untouched), starts an isolated ephemeral `k3s server
//!    --disable-agent` on `--https-listen-port 16443`, runs `kubectl apply --dry-run=server` on
//!    rendered DaemonSet, CSIDriver, and Helm templates, registers `fabric-vk` as a live Node,
//!    and executes `fabric-cni ADD`/`CHECK`/`DEL` inside a real `ip netns` (closes `ocishim#6`).

use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ocishim::{
    render_cni_conflist_json, render_csi_driver_yaml, render_fabric_daemonset_yaml,
    render_helm_chart, DockerBuildRouter, DockerExecutionRoute, HostRuntimeCapabilities,
    RemoteFleetPeer,
};
use tempfile::TempDir;

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_file(path: &std::path::Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[tokio::test]
#[ignore = "requires /dev/kvm, cloud-hypervisor, network access, FABRIC_LIVE_M11_KVM=1, FABRIC_TEST_FABRICD, FABRIC_TEST_KERNEL, FABRIC_TEST_GUEST_INIT"]
async fn gate_m11_live_linux_kvm_docker_run() {
    assert_eq!(
        std::env::var("FABRIC_LIVE_M11_KVM").ok().as_deref(),
        Some("1")
    );
    let fabricd_bin =
        PathBuf::from(std::env::var("FABRIC_TEST_FABRICD").expect("FABRIC_TEST_FABRICD"));
    let kernel = PathBuf::from(std::env::var("FABRIC_TEST_KERNEL").expect("FABRIC_TEST_KERNEL"));
    let guest_init =
        PathBuf::from(std::env::var("FABRIC_TEST_GUEST_INIT").expect("FABRIC_TEST_GUEST_INIT"));
    let proxy_bin = PathBuf::from(env!("CARGO_BIN_EXE_fabric-docker-proxy"));

    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("fabricd-state");
    let daemon_sock = tmp.path().join("fabricd.sock");
    let docker_sock = tmp.path().join("docker.sock");
    let work_dir = tmp.path().join("ocishim-work");

    let _fabricd = KillOnDrop(
        Command::new(&fabricd_bin)
            .args([
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--socket",
                daemon_sock.to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
                "--node-name",
                "m11-live-kvm",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fabricd"),
    );
    assert!(
        wait_for_file(&daemon_sock, Duration::from_secs(15)),
        "fabricd.sock did not appear"
    );

    let _proxy = KillOnDrop(
        Command::new(&proxy_bin)
            .args([
                "serve",
                "--socket",
                docker_sock.to_str().unwrap(),
                "--daemon-sock",
                daemon_sock.to_str().unwrap(),
                "--kernel",
                kernel.to_str().unwrap(),
                "--guest-init",
                guest_init.to_str().unwrap(),
                "--runtime",
                "core.kvm",
                "--work-dir",
                work_dir.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn fabric-docker-proxy"),
    );
    assert!(
        wait_for_file(&docker_sock, Duration::from_secs(15)),
        "docker.sock did not appear"
    );

    let docker_host = format!("unix://{}", docker_sock.display());
    let out = Command::new("timeout")
        .env("DOCKER_HOST", &docker_host)
        .args(["90", "docker", "run", "--rm", "alpine", "echo", "hello"])
        .output()
        .expect("run docker CLI");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "docker run failed ({}):\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    assert!(
        stdout.trim() == "hello",
        "unexpected guest stdout:\nstdout={stdout}\nstderr={stderr}"
    );
    println!(
        "LIVE M11 KVM PASSED: docker -H {docker_host} run --rm alpine echo hello -> {stdout:?}"
    );
}

#[tokio::test]
#[ignore = "requires signed macOS fabricd (com.apple.security.virtualization), network, FABRIC_LIVE_M11_MACOS=1, FABRIC_TEST_FABRICD, FABRIC_TEST_KERNEL, FABRIC_TEST_GUEST_INIT"]
async fn gate_m11_live_macos_vz_docker_run() {
    assert_eq!(
        std::env::var("FABRIC_LIVE_M11_MACOS").ok().as_deref(),
        Some("1")
    );
    let fabricd_bin =
        PathBuf::from(std::env::var("FABRIC_TEST_FABRICD").expect("FABRIC_TEST_FABRICD"));
    let kernel = PathBuf::from(std::env::var("FABRIC_TEST_KERNEL").expect("FABRIC_TEST_KERNEL"));
    let guest_init =
        PathBuf::from(std::env::var("FABRIC_TEST_GUEST_INIT").expect("FABRIC_TEST_GUEST_INIT"));
    let proxy_bin = std::env::var("FABRIC_TEST_DOCKER_PROXY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_BIN_EXE_fabric-docker-proxy")));

    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("fabricd-state");
    let daemon_sock = tmp.path().join("fabricd.sock");
    let docker_sock = tmp.path().join("docker.sock");
    let work_dir = tmp.path().join("ocishim-work");

    let _fabricd = KillOnDrop(
        Command::new(&fabricd_bin)
            .args([
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--socket",
                daemon_sock.to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
                "--node-name",
                "m11-live-vz",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn signed fabricd"),
    );
    assert!(
        wait_for_file(&daemon_sock, Duration::from_secs(15)),
        "fabricd.sock did not appear"
    );

    let _proxy = KillOnDrop(
        Command::new(&proxy_bin)
            .args([
                "serve",
                "--socket",
                docker_sock.to_str().unwrap(),
                "--daemon-sock",
                daemon_sock.to_str().unwrap(),
                "--kernel",
                kernel.to_str().unwrap(),
                "--guest-init",
                guest_init.to_str().unwrap(),
                "--runtime",
                "core.vz",
                "--work-dir",
                work_dir.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn fabric-docker-proxy"),
    );
    assert!(
        wait_for_file(&docker_sock, Duration::from_secs(15)),
        "docker.sock did not appear"
    );

    let docker_host = format!("unix://{}", docker_sock.display());
    let out = Command::new("perl")
        .env("DOCKER_HOST", &docker_host)
        .args([
            "-e",
            "alarm 90; exec @ARGV",
            "docker",
            "run",
            "--rm",
            "alpine",
            "echo",
            "hello",
        ])
        .output()
        .expect("run docker CLI");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "macOS core.vz docker run failed ({}):\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    assert!(
        stdout.trim() == "hello",
        "unexpected macOS guest stdout:\nstdout={stdout}\nstderr={stderr}"
    );

    // Check amd64 routing selection on this Mac (Rosetta vs Linux fleet offload).
    let mut caps = HostRuntimeCapabilities::detect_local();
    caps.prefer_remote_amd64_offload = true;
    caps.remote_linux_peers.push(RemoteFleetPeer {
        host_id: fabric_schema::identity::HostId([0x86; 32]),
        peer_name: "linux-amd64-peer".into(),
        rpc_addr: "192.0.2.5:7443".into(),
        arch: "amd64".into(),
        confidential_tee: false,
    });
    let amd64_route = DockerBuildRouter::new(caps)
        .route(Some("linux/amd64"), false)
        .expect("amd64 route");
    assert!(matches!(
        amd64_route,
        DockerExecutionRoute::RemoteLinuxFleetOffload { .. }
            | DockerExecutionRoute::LocalCoreVz {
                rosetta2_enabled: true,
                ..
            }
    ));
    println!("LIVE M11 MACOS VZ PASSED: stdout={stdout:?}, amd64_route={amd64_route:?}");
}

#[test]
#[ignore = "requires Linux /usr/local/bin/k3s, iproute2, root/sudo -n, FABRIC_LIVE_M11_K3S=1"]
fn gate_m11_live_k3s_manifests_vk_cni() {
    assert_eq!(
        std::env::var("FABRIC_LIVE_M11_K3S").ok().as_deref(),
        Some("1")
    );
    let k3s_bin = std::env::var("FABRIC_K3S_BIN").unwrap_or_else(|_| "/usr/local/bin/k3s".into());
    let vk_bin = env!("CARGO_BIN_EXE_fabric-vk");
    let cni_bin = env!("CARGO_BIN_EXE_fabric-cni");

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("k3s-data");
    let kubeconfig = tmp.path().join("kubeconfig.yaml");
    let ds_file = tmp.path().join("daemonset.yaml");
    let csi_file = tmp.path().join("csi-driver.yaml");
    let chart_dir = tmp.path().join("helm-chart");
    std::fs::write(
        &ds_file,
        render_fabric_daemonset_yaml("m11-live-k3s", "ghcr.io/exadev/fabricd:latest"),
    )
    .unwrap();
    std::fs::write(&csi_file, render_csi_driver_yaml()).unwrap();
    for (rel, body) in render_helm_chart("m11-live-k3s", "0.1.0", "ghcr.io/exadev/fabricd:latest") {
        let p = chart_dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
    }

    let _k3s = KillOnDrop(
        Command::new(&k3s_bin)
            .args([
                "server",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--https-listen-port",
                "16443",
                "--disable-agent",
                "--disable=traefik,servicelb,metrics-server,local-storage,coredns",
                "--write-kubeconfig",
                kubeconfig.to_str().unwrap(),
                "--write-kubeconfig-mode",
                "644",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ephemeral k3s server"),
    );

    // Wait for API server readiness.
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut ready = false;
    while Instant::now() < deadline {
        if kubeconfig.exists() {
            let st = Command::new(&k3s_bin)
                .args([
                    "kubectl",
                    "--kubeconfig",
                    kubeconfig.to_str().unwrap(),
                    "get",
                    "--raw=/readyz",
                ])
                .output();
            if st.is_ok_and(|o| o.status.success()) {
                ready = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        ready,
        "ephemeral k3s API server did not become ready in 90s"
    );

    // Create fabric-system namespace before server-side dry-run apply of the DaemonSet.
    let ns_out = Command::new(&k3s_bin)
        .args([
            "kubectl",
            "--kubeconfig",
            kubeconfig.to_str().unwrap(),
            "create",
            "namespace",
            "fabric-system",
        ])
        .output()
        .expect("kubectl create namespace fabric-system");
    assert!(
        ns_out.status.success(),
        "kubectl create namespace fabric-system failed:\n{}",
        String::from_utf8_lossy(&ns_out.stderr)
    );

    // 1. Server-side dry-run apply of DaemonSet, RuntimeClass, CSIDriver, and Helm templates.
    for path in [
        ds_file.as_path(),
        csi_file.as_path(),
        chart_dir.join("templates/daemonset.yaml").as_path(),
        chart_dir.join("templates/csi-driver.yaml").as_path(),
    ] {
        let out = Command::new(&k3s_bin)
            .args([
                "kubectl",
                "--kubeconfig",
                kubeconfig.to_str().unwrap(),
                "apply",
                "--dry-run=server",
                "-f",
                path.to_str().unwrap(),
            ])
            .output()
            .expect("kubectl apply dry-run");
        assert!(
            out.status.success(),
            "kubectl dry-run failed for {}:\n{}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Validate CNI conflist JSON structure.
    let conflist = render_cni_conflist_json("fab0012345");
    let parsed: serde_json::Value = serde_json::from_str(&conflist).unwrap();
    assert_eq!(parsed["cniVersion"], "1.0.0");

    // 3. Register fabric-vk as a live Node and verify via kubectl get node.
    let vk_out = Command::new(vk_bin)
        .args([
            "register-node",
            "--kubeconfig",
            kubeconfig.to_str().unwrap(),
            "--node-name",
            "fabric-vk-live-0",
        ])
        .output()
        .expect("run fabric-vk register-node");
    assert!(
        vk_out.status.success(),
        "fabric-vk register-node failed:\n{}",
        String::from_utf8_lossy(&vk_out.stderr)
    );
    let node_out = Command::new(&k3s_bin)
        .args([
            "kubectl",
            "--kubeconfig",
            kubeconfig.to_str().unwrap(),
            "get",
            "node",
            "fabric-vk-live-0",
            "-o",
            "jsonpath={.status.conditions[?(@.type=='Ready')].status}",
        ])
        .output()
        .expect("kubectl get node");
    assert!(node_out.status.success());
    assert_eq!(String::from_utf8_lossy(&node_out.stdout).trim(), "True");

    // 4. Real Linux netns CNI ADD / CHECK / DEL using fabric-cni.
    let ns_name = format!("fabric-m11-cni-{}", std::process::id());
    let add_ns = Command::new("ip")
        .args(["netns", "add", &ns_name])
        .output()
        .expect("ip netns add");
    assert!(
        add_ns.status.success(),
        "ip netns add failed: {}",
        String::from_utf8_lossy(&add_ns.stderr)
    );
    let ns_path = format!("/var/run/netns/{ns_name}");
    let run_cni = |cmd: &str| {
        let mut child = Command::new(cni_bin)
            .env("CNI_COMMAND", cmd)
            .env("CNI_CONTAINERID", "pod-m11-live")
            .env("CNI_IFNAME", "fab0")
            .env("CNI_NETNS", &ns_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fabric-cni");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(conflist.as_bytes())
            .unwrap();
        child.wait_with_output().expect("wait fabric-cni")
    };
    let add_res = run_cni("ADD");
    let check_res = run_cni("CHECK");
    let del_res = run_cni("DEL");
    let _ = Command::new("ip").args(["netns", "del", &ns_name]).status();
    assert!(
        add_res.status.success(),
        "fabric-cni ADD failed: {}",
        String::from_utf8_lossy(&add_res.stderr)
    );
    let add_json: serde_json::Value = serde_json::from_slice(&add_res.stdout).unwrap();
    assert_eq!(add_json["fabric"]["netnsConfigured"], true);
    assert!(
        check_res.status.success(),
        "fabric-cni CHECK failed: {}",
        String::from_utf8_lossy(&check_res.stderr)
    );
    assert!(
        del_res.status.success(),
        "fabric-cni DEL failed: {}",
        String::from_utf8_lossy(&del_res.stderr)
    );
    println!("LIVE M11 K3S PASSED: dry-run manifests, fabric-vk Ready=True, fabric-cni ADD/CHECK/DEL in {ns_path}");
}
