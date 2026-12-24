#![forbid(unsafe_code)]
//! Contract tests for the Kubernetes side of M11: the `fabric-cni`, `fabric-csi` and `fabric-vk` binaries, and Pod migration against `InMemoryContainerRuntime`.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

use fabric_schema::identity::{FabricId, HostId};
use ocishim::{FabricCniPlugin, FabricCsiPlugin, InMemoryContainerRuntime, K8sPodMicroVmBridge};
use tempfile::TempDir;

#[tokio::test]
async fn gate_m11_3_k8s_binaries_cni_csi_vk_helm_and_pod_wan_migration() {
    // 1. Live execution of fabric-cni binary using CNI 1.0 stdin/stdout protocol
    let cni_bin = env!("CARGO_BIN_EXE_fabric-cni");
    let mut child = Command::new(cni_bin)
        .env("CNI_COMMAND", "ADD")
        .env("CNI_CONTAINERID", "pod-k8s-wan-01")
        .env("CNI_IFNAME", "eth0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn fabric-cni");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"cniVersion":"1.0.0","fabricId":"fab0012345"}"#)
        .unwrap();
    let out = child.wait_with_output().expect("wait fabric-cni");
    assert!(out.status.success(), "fabric-cni failed: {:?}", out);
    let cni_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse CNI JSON");
    assert_eq!(cni_json["cniVersion"], "1.0.0");
    assert_eq!(cni_json["fabric"]["loopbackScope"], "Isolated");
    assert_eq!(cni_json["ips"].as_array().unwrap().len(), 2);

    // 2. Live execution of fabric-csi binary (publish + WAN migrate)
    let csi_bin = env!("CARGO_BIN_EXE_fabric-csi");
    let csi_out = Command::new(csi_bin)
        .args([
            "publish-and-migrate",
            "--replica-id",
            "pg-0",
            "--pod-id",
            "pod-k8s-wan-01",
            "--src-host",
            "example-host-a",
            "--dst-host",
            "example-host-b",
        ])
        .output()
        .expect("run fabric-csi");
    assert!(csi_out.status.success());
    let csi_json: serde_json::Value = serde_json::from_slice(&csi_out.stdout).unwrap();
    assert_eq!(csi_json["volume_id"], "vol/k8s/pg-0");
    assert_eq!(csi_json["published_pod_id"], "pod-k8s-wan-01");

    // 3. Live execution of fabric-vk binary (Helm chart emission + kubectl drain + burst DNS)
    let vk_bin = env!("CARGO_BIN_EXE_fabric-vk");
    let tmp = TempDir::new().expect("tempdir");
    let chart_dir = tmp.path().join("fabric-k8s-chart");
    let vk_helm = Command::new(vk_bin)
        .args([
            "emit-helm-chart",
            "--out-dir",
            chart_dir.to_str().unwrap(),
            "--cluster",
            "prod-eu",
        ])
        .output()
        .expect("run fabric-vk emit-helm-chart");
    assert!(vk_helm.status.success());
    assert!(chart_dir.join("Chart.yaml").exists());
    assert!(chart_dir.join("values.yaml").exists());
    let ds_yaml = std::fs::read_to_string(chart_dir.join("templates/daemonset.yaml")).unwrap();
    assert!(ds_yaml.contains("/dev/tpmrm0"));
    assert!(ds_yaml.contains("fabric-microvm"));
    assert!(ds_yaml.contains("fabric\", \"drain\""));

    let vk_drain = Command::new(vk_bin)
        .args([
            "translate-drain",
            "--node",
            "k8s-worker-01",
            "--cluster",
            "prod-eu",
            "--borrow",
        ])
        .output()
        .expect("run fabric-vk translate-drain");
    assert!(vk_drain.status.success());
    let drain_json: serde_json::Value = serde_json::from_slice(&vk_drain.stdout).unwrap();
    assert_eq!(drain_json["pool_name"], "pool/k8s/prod-eu");
    assert_eq!(drain_json["borrow_mode"], true);

    // 4. 1 Pod = 1 microVM WAN migration preserving identical wg_vip + -EXDEV emptyDir + live Secret rotation
    let host_a = HostId([0xA1; 32]);
    let host_b = HostId([0xB2; 32]);
    let rt = Arc::new(InMemoryContainerRuntime::new(
        host_a,
        FabricId([0xfa, 0xb0, 0x01, 0x23, 0x45]),
    ));
    rt.insert_image("ghcr.io/exadev/app:v1", [0x77; 32]);
    let csi = Arc::new(FabricCsiPlugin::default());
    let cni = Arc::new(FabricCniPlugin::new(FabricId([
        0xfa, 0xb0, 0x01, 0x23, 0x45,
    ])));
    let bridge = K8sPodMicroVmBridge::new(Arc::clone(&rt), Arc::clone(&csi), Arc::clone(&cni));

    let (_handle, net_a, vol_a) = bridge
        .create_pod("pod-live-1", "ghcr.io/exadev/app:v1", Some("db-0"), host_a)
        .await
        .expect("create pod microVM");
    let vol_id = vol_a.expect("csi vol").volume_id;

    // emptyDir cross-superblock rename returns -EXDEV
    let exdev = K8sPodMicroVmBridge::<InMemoryContainerRuntime>::check_emptydir_rename(
        "/emptydir/scratch",
        "/var/data/file",
    )
    .expect_err("must reject cross-sb rename");
    assert!(exdev.to_string().contains("-EXDEV"));

    // Live Secret rotation without Pod restart
    bridge
        .rotate_configmap_and_secrets(
            "pod-live-1",
            BTreeMap::from([("tls.key".into(), b"rotated-v2".to_vec())]),
        )
        .await
        .expect("rotate secrets");
    assert_eq!(rt.pod_secret_gen("pod-live-1"), Some(1));

    // WAN Pod migration preserves identical wg_vip & moves CSI volume cleanly
    let (net_b, vol_b) = bridge
        .migrate_pod_wan("pod-live-1", Some(&vol_id), host_b)
        .expect("migrate pod across WAN");
    assert_eq!(net_a.wg_vip, net_b.wg_vip);
    assert_eq!(net_b.host_id, host_b);
    assert_eq!(vol_b.unwrap().attached_host, host_b);
}
