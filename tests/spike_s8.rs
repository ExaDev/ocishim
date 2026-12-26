//! Spike S8 & Gate I5 verification suite for `ocishim`.

use std::collections::BTreeMap;
use std::sync::Arc;

use fabric_schema::identity::{FabricId, HostId};
use fabric_schema::lease::{
    SecretHandlingPolicy, StackEdgeSpec, StackNodeSpec, StackReleaseSpec, VolumeRollbackPolicy,
};
use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};
use fabric_traits::{ExecSpec, FabricError, LoopbackScope};
use ocishim::{
    captured_process_state, BuildkitSecretSpec, ContainerdShimFabricV2, DockerRunRequest,
    FabricCniPlugin, FabricCsiPlugin, FabricDaemonSetAdapter, FabricVirtualKubelet,
    InMemoryContainerRuntime, K8sNodeTopologyLabels, K8sPodMicroVmBridge,
};

fn host(b: u8) -> HostId {
    HostId([b; 32])
}

#[tokio::test]
async fn spike_s8_docker_sock_buildkit_tmpfs_merkle_commit_and_stack_bundle() {
    let h1 = host(1);
    let fab = FabricId([0xfa, 0xb5, 0, 0, 1]);
    let rt = Arc::new(InMemoryContainerRuntime::new(h1, fab));
    rt.insert_image("ghcr.io/exadev/builder:latest", [0x11; 32]);

    let shim = ContainerdShimFabricV2::new(Arc::clone(&rt));

    // 1. Unsafe BuildKit secret (nlink > 1 or missing noexec) fails closed!
    assert!(matches!(
        shim.create_and_start(DockerRunRequest {
            container_id: "bad-build".into(),
            image_ref: "ghcr.io/exadev/builder:latest".into(),
            bind_mounts: vec![],
            published_ports: vec![],
            secrets: vec![BuildkitSecretSpec {
                id: "aws".into(),
                target_path: "/run/secrets/aws".into(),
                nlink: 2,
                nosuid: true,
                nodev: true,
                noexec: false,
                tmpfs_unshared: true,
                excluded_from_layer2: true,
            }],
            loopback_scope: None,
        })
        .await,
        Err(FabricError::Denied(_))
    ));

    // 2. Valid `docker build` / `docker run` mounts secret in `nlink==1` `nosuid,nodev,noexec` tmpfs,
    //    defaults to LoopbackScope::Isolated, runs with zero nested dockerd, and commits in O(1)!
    let rec = shim
        .create_and_start(DockerRunRequest {
            container_id: "clean-build".into(),
            image_ref: "ghcr.io/exadev/builder:latest".into(),
            bind_mounts: vec![("/host/src".into(), "/workspace".into())],
            published_ports: vec![8080],
            secrets: vec![BuildkitSecretSpec {
                id: "npmrc".into(),
                target_path: "/run/secrets/npmrc".into(),
                nlink: 1,
                nosuid: true,
                nodev: true,
                noexec: true,
                tmpfs_unshared: true,
                excluded_from_layer2: true,
            }],
            loopback_scope: None,
        })
        .await
        .unwrap();
    assert!(!rec.nested_dockerd_present);
    assert_eq!(rec.effective_loopback_scope, LoopbackScope::Isolated);
    // The request only declares the secret. Nothing is given to the guest before there is a value.
    assert_eq!(rt.pod_secret_gen("clean-build"), Some(0));

    let exec_h = shim
        .exec_in_container(
            "clean-build",
            ExecSpec {
                argv: vec!["cargo".into(), "test".into()],
                env: vec![],
                cwd: "/workspace".into(),
                uid: 1000,
                gid: 1000,
                pty: false,
                memoize_hermetic: false,
                trace: None,
                state: captured_process_state(),
            },
        )
        .await
        .unwrap();
    assert_ne!(exec_h.exec_id, [0u8; 16]);

    let dig0 = shim.docker_commit_merkle("clean-build").await.unwrap();
    rt.mark_pod_dirty("clean-build", "/workspace/target/app");
    let dig1 = shim.docker_commit_merkle("clean-build").await.unwrap();
    assert_ne!(dig0, dig1);

    // Disconnected registry surfaces `-EIO` (`Transport`).
    rt.set_online(false);
    assert!(matches!(
        shim.create_and_start(DockerRunRequest {
            container_id: "offline".into(),
            image_ref: "ghcr.io/exadev/builder:latest".into(),
            bind_mounts: vec![],
            published_ports: vec![],
            secrets: vec![],
            loopback_scope: None,
        })
        .await,
        Err(FabricError::Transport(_))
    ));
    rt.set_online(true);

    // 3. OCI StackRelease bundle translation preserves arbitrary runtimes & `vault_secret_ref*` strip!
    let mut sec_extra = BTreeMap::new();
    sec_extra.insert("vault_secret_ref.db".into(), b"secret://k8s/db".to_vec());
    let art = ArtifactRoot {
        root_hash: [0x55; 32],
        media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
        size_bytes: 1024,
        manifest_cbor: vec![0xA0],
        boot_payload: None,
        extra: BTreeMap::new(),
    };
    rt.insert_stack_bundle(
        "oci://ghcr.io/exadev/stack:v1",
        StackReleaseSpec {
            stack_id: "shop".into(),
            release_epoch: 1,
            membership_epoch: 2,
            nodes: vec![
                StackNodeSpec {
                    node_id: "db".into(),
                    runtime_id: RuntimeId::new("core.kvm").unwrap(),
                    artifact_root: art.clone(),
                    replicas: 1,
                    volume_rollback: VolumeRollbackPolicy::RetainAcrossRollout,
                    secret_policy: SecretHandlingPolicy::ForkStrip,
                    extra: sec_extra,
                },
                StackNodeSpec {
                    node_id: "api".into(),
                    runtime_id: RuntimeId::new("ext.myorg/wasm").unwrap(),
                    artifact_root: art,
                    replicas: 2,
                    volume_rollback: VolumeRollbackPolicy::RollbackWithStack,
                    secret_policy: SecretHandlingPolicy::ForkStrip,
                    extra: BTreeMap::new(),
                },
            ],
            edges: vec![StackEdgeSpec {
                from_node: "db".into(),
                to_node: "api".into(),
                ready_condition: "ready".into(),
            }],
        },
    );
    let spec = shim
        .import_compose_or_oci_stack_bundle("oci://ghcr.io/exadev/stack:v1")
        .await
        .unwrap();
    let forked = spec.cloned_with_fork_strip();
    assert!(!forked.nodes[0].extra.contains_key("vault_secret_ref.db"));
}

#[tokio::test]
async fn spike_s8_bidirectional_k8s_daemonset_vk_csi_cni_and_1_pod_1_microvm() {
    let h1 = host(1);
    let h2 = host(2);
    let fab = FabricId([0xfa, 0xb6, 0, 0, 1]);

    // 1. Fabric-on-K8s: DaemonSet TPM anchor, topology mapping, k8s.* -> fabric.* OTel, & kubectl drain -> fabric drain!
    let ds = FabricDaemonSetAdapter::default();
    let (fd, pool, _anchor_id) = ds
        .anchor_k8s_node(K8sNodeTopologyLabels {
            node_name: "k8s-worker-01".into(),
            cluster_name: "prod-eu".into(),
            region: "eu-west".into(),
            zone: "eu-west-1a".into(),
            rack_or_switch: Some("rack-7".into()),
            tpm_hw_pubkey: b"tpm-ek-pub-worker-01".to_vec(),
        })
        .unwrap();
    assert_eq!(pool, "pool/k8s/prod-eu");
    assert_eq!(fd.site, "eu-west-1a");

    let mut k8s_attrs = BTreeMap::new();
    k8s_attrs.insert("k8s.cluster.name".into(), "prod-eu".into());
    k8s_attrs.insert("k8s.pod.name".into(), "payments-0".into());
    let fabric_attrs = FabricDaemonSetAdapter::map_k8s_otel_to_fabric(&k8s_attrs);
    assert_eq!(
        fabric_attrs.get("fabric.cluster_id").map(String::as_str),
        Some("prod-eu")
    );
    assert_eq!(
        fabric_attrs.get("fabric.workload_id").map(String::as_str),
        Some("payments-0")
    );

    let drain = ds.translate_kubectl_drain("k8s-worker-01", true).unwrap();
    assert_eq!(drain.pool_name, "pool/k8s/prod-eu");
    assert!(drain.borrow_mode);

    // Virtual Kubelet (`fabric-vk`) burst + CoreDNS <-> `.fabric.internal` bridge!
    let vk = FabricVirtualKubelet::default();
    vk.register_cluster_service_alias("llm.ai.svc.cluster.local", "llm.ai.fabric.internal");
    assert_eq!(
        vk.resolve_service_bridge("llm.ai.svc.cluster.local")
            .as_deref(),
        Some("llm.ai.fabric.internal")
    );
    vk.burst_schedule_pod("vk-fabric-eu", "pod-uid-99").unwrap();
    assert_eq!(
        vk.scheduled_pods("vk-fabric-eu"),
        vec!["pod-uid-99".to_string()]
    );

    // 2. K8s-on-Fabric: `1 Pod = 1 microVM`, `-EXDEV` emptyDir, live ConfigMap/Secret swap, CSI/CNI WAN move!
    let rt = Arc::new(InMemoryContainerRuntime::new(h1, fab));
    rt.insert_image("registry.k8s.io/pause-app:v1", [0xAA; 32]);
    let csi = Arc::new(FabricCsiPlugin::default());
    let cni = Arc::new(FabricCniPlugin::new(fab));
    let bridge = K8sPodMicroVmBridge::new(Arc::clone(&rt), Arc::clone(&csi), Arc::clone(&cni));

    let (_handle, net1, vol1) = bridge
        .create_pod(
            "pod-uid-42",
            "registry.k8s.io/pause-app:v1",
            Some("pvc-99"),
            h1,
        )
        .await
        .unwrap();
    assert!(!net1.l4_cross_host_offload);
    assert_eq!(net1.loopback_scope, LoopbackScope::Isolated);
    let vol1 = vol1.unwrap();
    assert_eq!(vol1.volume_id, "vol/k8s/pvc-99");

    // `-EXDEV` across separate `emptyDir` superblock!
    assert!(matches!(
        K8sPodMicroVmBridge::<InMemoryContainerRuntime>::check_emptydir_rename(
            "/emptydir/scratch.tmp",
            "/app/state.tmp"
        ),
        Err(FabricError::CrossDevice(_))
    ));

    // Live ConfigMap/Secret swap updates running pod without restart!
    let mut cfg = BTreeMap::new();
    cfg.insert("CONFIG_MODE".into(), b"canary".to_vec());
    bridge
        .rotate_configmap_and_secrets("pod-uid-42", cfg)
        .await
        .unwrap();
    assert_eq!(rt.pod_secret_gen("pod-uid-42"), Some(1));

    // WAN Pod migration preserves exact `wg_vip` and moves CSI `vol/k8s/pvc-99` cleanly to `h2`!
    let (net2, vol2) = bridge
        .migrate_pod_wan("pod-uid-42", Some("vol/k8s/pvc-99"), h2)
        .unwrap();
    assert_eq!(net2.host_id, h2);
    assert_eq!(net2.wg_vip, net1.wg_vip);
    assert_eq!(vol2.unwrap().attached_host, h2);
}
