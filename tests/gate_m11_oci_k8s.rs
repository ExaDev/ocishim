#![forbid(unsafe_code)]
//! Contract tests for M11 (B5): mock HTTP OCI Registry (cosign + EROFS/eStargz), AF_UNIX
//! docker.sock HTTP against `InMemoryContainerRuntime`, AF_UNIX ttrpc containerd-shim-fabric-v2,
//! macOS DOCKER_HOST routing, and K8s CLI/manifest/migration contracts.
//!
//! Real live microVM (`/dev/kvm`, `core.vz`), real network Docker Hub pull, and live `k3s`
//! server checks live in `tests/gate_m11_live.rs` (ignored by default, gated by env vars).

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use fabric_schema::identity::{FabricId, HostId};
use ocishim::{
    default_docker_socket_for_os, docker_host_env_value, BuildkitSecretSpec,
    ContainerdShimFabricV2, DockerBuildBody, DockerBuildResponse, DockerBuildRouter,
    DockerCommitResponse, DockerCreateBody, DockerCreateResponse, DockerExecutionRoute,
    DockerSockServer, DockerUnixClient, FabricCniPlugin, FabricCsiPlugin, HostRuntimeCapabilities,
    InMemoryContainerRuntime, K8sPodMicroVmBridge, MockOciRegistryServer, OciPullPolicy,
    OciRegistryClient, RemoteFleetPeer, TtrpcTaskClient, TtrpcTaskRequest, TtrpcTaskServer,
};
use tempfile::TempDir;

#[tokio::test]
async fn gate_m11_1_live_oci_registry_cosign_estargz_docker_sock_and_ttrpc() {
    // 1. Live HTTP/1.1 OCI Distribution v2 pull + Ed25519 cosign verification + EROFS/eStargz TOC
    let registry = MockOciRegistryServer::start()
        .await
        .expect("start registry");
    let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let verifying_key = signing_key.verifying_key();

    let layer_bytes = vec![0xABu8; 10_000];
    let _digest = registry
        .publish_image(
            "exadev/alpine",
            "3.20",
            vec![(
                "application/vnd.oci.image.layer.v1.tar+gzip+estargz".into(),
                layer_bytes,
                true,
            )],
            Some(&signing_key),
        )
        .expect("publish signed image");
    registry
        .publish_image(
            "exadev/unsigned",
            "latest",
            vec![(
                "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                b"unsigned-layer".to_vec(),
                false,
            )],
            None,
        )
        .expect("publish unsigned image");

    let client = OciRegistryClient::new(registry.endpoint(), OciPullPolicy::SignedDigestOnly)
        .with_trusted_cosign_key(verifying_key);

    let pulled = client
        .pull_image("exadev/alpine", "3.20")
        .await
        .expect("signed OCI pull succeeds");
    assert!(pulled.signature_verified);
    assert_eq!(pulled.toc.len(), 1);
    assert!(pulled.toc[0].estargz_lazy);
    assert!(pulled.toc[0].erofs_ro_dax);
    assert_eq!(pulled.toc[0].chunk_blake3_digests.len(), 3); // ceil(10_000 / 4096) == 3

    // Unsigned image must be rejected under SignedDigestOnly
    assert!(client
        .pull_image("exadev/unsigned", "latest")
        .await
        .is_err());

    // Offline registry must surface -EIO transport error
    registry.set_online(false);
    let err = client
        .pull_image("exadev/alpine", "3.20")
        .await
        .expect_err("offline registry must fail");
    assert!(err.to_string().contains("-EIO"));

    // 2. Live AF_UNIX /var/run/docker.sock HTTP/1.1 API (no nested dockerd, O(1) Merkle commit, BuildKit secrets)
    let tmp = TempDir::new().expect("tempdir");
    let sock = tmp.path().join("docker.sock");
    let rt = Arc::new(InMemoryContainerRuntime::new(
        HostId([0x11; 32]),
        FabricId([0xfa, 0xb0, 0x01, 0x23, 0x45]),
    ));
    rt.insert_image("exadev/alpine:3.20", pulled.artifact_root.root_hash);
    let shim = Arc::new(ContainerdShimFabricV2::new(Arc::clone(&rt)));
    let router = DockerBuildRouter::new(HostRuntimeCapabilities {
        host_os: "linux".into(),
        host_arch: "arm64".into(),
        has_core_vz: false,
        has_rosetta2: false,
        has_linux_kvm: true,
        local_confidential_tee: false,
        prefer_remote_amd64_offload: false,
        remote_linux_peers: Vec::new(),
    });
    let _server = DockerSockServer::bind(&sock, Arc::clone(&shim), router)
        .await
        .expect("bind docker.sock");
    let dcli = DockerUnixClient::new(&sock);

    let (st, body) = dcli.request("GET", "/_ping", None).await.expect("ping");
    assert_eq!(st, 200);
    assert_eq!(body, b"OK");

    let create_payload = serde_json::to_vec(&DockerCreateBody {
        image: "exadev/alpine:3.20".into(),
        binds: vec!["/cas/vol/app:/workspace".into()],
        exposed_ports: Some(serde_json::json!([8080])),
        entrypoint: None,
        cmd: None,
        env: None,
        working_dir: None,
        tty: false,
        host_config: None,
        confidential: false,
        secrets: Vec::new(),
    })
    .unwrap();
    let (st, body) = dcli
        .request(
            "POST",
            "/v1.45/containers/create?name=web-1&platform=linux/arm64",
            Some(&create_payload),
        )
        .await
        .expect("create");
    assert_eq!(st, 201);
    let created: DockerCreateResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(created.id, "web-1");
    assert!(!created.nested_dockerd);

    let (st, _) = dcli
        .request("POST", "/containers/web-1/start", None)
        .await
        .expect("start");
    assert_eq!(st, 204);

    rt.mark_pod_dirty("web-1", "/workspace/out.bin");
    let (st, body) = dcli
        .request("POST", "/commit?container=web-1", None)
        .await
        .expect("commit");
    assert_eq!(st, 201);
    let commit: DockerCommitResponse = serde_json::from_slice(&body).unwrap();
    assert!(commit.merkle_o1);
    assert!(commit.id.starts_with("blake3:"));

    // BuildKit secret invariant enforcement over HTTP /build
    let bad_build = serde_json::to_vec(&DockerBuildBody {
        tag: "exadev/app:bad".into(),
        base_image: "exadev/alpine:3.20".into(),
        confidential: false,
        secrets: vec![BuildkitSecretSpec {
            id: "npm_token".into(),
            target_path: "/run/secrets/npm".into(),
            nlink: 2, // VIOLATION!
            nosuid: true,
            nodev: true,
            noexec: true,
            tmpfs_unshared: true,
            excluded_from_layer2: true,
        }],
    })
    .unwrap();
    let (st, _) = dcli
        .request("POST", "/build?platform=linux/arm64", Some(&bad_build))
        .await
        .expect("bad build");
    assert_eq!(st, 403);

    let good_build = serde_json::to_vec(&DockerBuildBody {
        tag: "exadev/app:good".into(),
        base_image: "exadev/alpine:3.20".into(),
        confidential: false,
        secrets: vec![BuildkitSecretSpec {
            id: "npm_token".into(),
            target_path: "/run/secrets/npm".into(),
            nlink: 1,
            nosuid: true,
            nodev: true,
            noexec: true,
            tmpfs_unshared: true,
            excluded_from_layer2: true,
        }],
    })
    .unwrap();
    let (st, body) = dcli
        .request("POST", "/build?platform=linux/arm64", Some(&good_build))
        .await
        .expect("good build");
    assert_eq!(st, 200);
    let built: DockerBuildResponse = serde_json::from_slice(&body).unwrap();
    assert!(built.secrets_isolated_tmpfs);

    // 3. Live AF_UNIX framed binary ttrpc containerd-shim-fabric-v2 round-trip
    let ttrpc_sock = tmp.path().join("shim.ttrpc.sock");
    let _ttrpc = TtrpcTaskServer::bind(&ttrpc_sock, Arc::clone(&shim))
        .await
        .expect("bind ttrpc");
    let tcli = TtrpcTaskClient::new(&ttrpc_sock);

    let r1 = tcli
        .call(
            1,
            &TtrpcTaskRequest {
                method: "Create".into(),
                container_id: "shim-task-1".into(),
                image_ref: Some("exadev/alpine:3.20".into()),
                argv: Vec::new(),
                signal: None,
            },
        )
        .await
        .expect("ttrpc Create");
    assert!(r1.ok);
    assert_eq!(r1.status, "CREATED");
    assert!(r1.wg_vip.is_some());

    let r2 = tcli
        .call(
            2,
            &TtrpcTaskRequest {
                method: "Start".into(),
                container_id: "shim-task-1".into(),
                image_ref: None,
                argv: Vec::new(),
                signal: None,
            },
        )
        .await
        .expect("ttrpc Start");
    assert!(r2.ok);
    assert_eq!(r2.status, "RUNNING");

    let r3 = tcli
        .call(
            3,
            &TtrpcTaskRequest {
                method: "Exec".into(),
                container_id: "shim-task-1".into(),
                image_ref: None,
                argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
                signal: None,
            },
        )
        .await
        .expect("ttrpc Exec");
    assert!(r3.ok);

    let r4 = tcli
        .call(
            4,
            &TtrpcTaskRequest {
                method: "Delete".into(),
                container_id: "shim-task-1".into(),
                image_ref: None,
                argv: Vec::new(),
                signal: None,
            },
        )
        .await
        .expect("ttrpc Delete");
    assert!(r4.ok);
    assert_eq!(r4.status, "DELETED");
}

#[tokio::test]
async fn gate_m11_2_macos_docker_host_core_vz_rosetta_and_linux_offload() {
    let mac_sock = default_docker_socket_for_os("macos", Some("/Users/dev".into()));
    assert_eq!(mac_sock.to_string_lossy(), "/Users/dev/.fabric/docker.sock");
    assert_eq!(
        docker_host_env_value(&mac_sock),
        "unix:///Users/dev/.fabric/docker.sock"
    );

    let linux_sock = default_docker_socket_for_os("linux", Some("/home/dev".into()));
    assert_eq!(linux_sock.to_string_lossy(), "/var/run/docker.sock");

    let linux_x86_peer = RemoteFleetPeer {
        host_id: HostId([0x86; 32]),
        peer_name: "linux-amd64-peer".into(),
        rpc_addr: "192.0.2.5:7443".into(),
        arch: "amd64".into(),
        confidential_tee: true,
    };

    // Case A: macOS arm64 with Rosetta 2 enabled
    let router_rosetta = DockerBuildRouter::new(HostRuntimeCapabilities {
        host_os: "macos".into(),
        host_arch: "arm64".into(),
        has_core_vz: true,
        has_rosetta2: true,
        has_linux_kvm: false,
        local_confidential_tee: false,
        prefer_remote_amd64_offload: false,
        remote_linux_peers: vec![linux_x86_peer.clone()],
    });

    assert_eq!(
        router_rosetta.route(Some("linux/arm64"), false).unwrap(),
        DockerExecutionRoute::LocalCoreVz {
            runtime_id: "core.vz".into(),
            target_arch: "arm64".into(),
            rosetta2_enabled: false,
        }
    );
    assert_eq!(
        router_rosetta.route(Some("linux/amd64"), false).unwrap(),
        DockerExecutionRoute::LocalCoreVz {
            runtime_id: "core.vz".into(),
            target_arch: "amd64".into(),
            rosetta2_enabled: true,
        }
    );
    // Confidential workloads MUST offload off macOS to a Linux TEE peer!
    match router_rosetta.route(Some("linux/amd64"), true).unwrap() {
        DockerExecutionRoute::RemoteLinuxFleetOffload {
            peer_name,
            confidential_tee,
            ..
        } => {
            assert_eq!(peer_name, "linux-amd64-peer");
            assert!(confidential_tee);
        }
        other => panic!("expected confidential offload to Linux TEE, got {other:?}"),
    }

    // Case B: macOS arm64 preferring transparent remote Linux x86_64 fleet offload over socket
    let tmp = TempDir::new().expect("tempdir");
    let sock = tmp.path().join("macos-docker.sock");
    let rt = Arc::new(InMemoryContainerRuntime::new(
        HostId([0x22; 32]),
        FabricId([0xfa, 0xb0, 0x01, 0x23, 0x45]),
    ));
    let shim = Arc::new(ContainerdShimFabricV2::new(rt));
    let router_offload = DockerBuildRouter::new(HostRuntimeCapabilities {
        host_os: "macos".into(),
        host_arch: "arm64".into(),
        has_core_vz: true,
        has_rosetta2: false,
        has_linux_kvm: false,
        local_confidential_tee: false,
        prefer_remote_amd64_offload: true,
        remote_linux_peers: vec![linux_x86_peer],
    });
    let _srv = DockerSockServer::bind(&sock, shim, router_offload)
        .await
        .expect("bind macOS docker.sock");
    let cli = DockerUnixClient::new(&sock);
    let build_body = serde_json::to_vec(&DockerBuildBody {
        tag: "exadev/x86-svc:v1".into(),
        base_image: "exadev/alpine:3.20".into(),
        confidential: false,
        secrets: Vec::new(),
    })
    .unwrap();
    let (st, body) = cli
        .request("POST", "/build?platform=linux/amd64", Some(&build_body))
        .await
        .expect("macOS offload build");
    assert_eq!(st, 200);
    let resp: DockerBuildResponse = serde_json::from_slice(&body).unwrap();
    assert!(matches!(
        resp.route,
        DockerExecutionRoute::RemoteLinuxFleetOffload {
            ref peer_name,
            ..
        } if peer_name == "linux-amd64-peer"
    ));
}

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

#[tokio::test]
async fn gate_m11_4_docker_head_ping_and_streaming_wait_headers() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    let tmp = TempDir::new().expect("tempdir");
    let sock = tmp.path().join("docker-wait.sock");
    let rt = Arc::new(InMemoryContainerRuntime::new(
        HostId([0x44; 32]),
        FabricId([0xfa, 0xb0, 0x01, 0x23, 0x45]),
    ));
    rt.insert_image("exadev/alpine:3.20", [0x55; 32]);
    let shim = Arc::new(ContainerdShimFabricV2::new(rt));
    let router = DockerBuildRouter::new(HostRuntimeCapabilities {
        host_os: "linux".into(),
        host_arch: "arm64".into(),
        has_core_vz: false,
        has_rosetta2: false,
        has_linux_kvm: true,
        local_confidential_tee: false,
        prefer_remote_amd64_offload: false,
        remote_linux_peers: Vec::new(),
    });
    let _srv = DockerSockServer::bind(&sock, shim, router)
        .await
        .expect("bind docker-wait.sock");

    // 1. HEAD /_ping returns 200 with API-Version header and empty body.
    let mut ping = UnixStream::connect(&sock).await.expect("connect ping");
    ping.write_all(b"HEAD /_ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    ping.flush().await.unwrap();
    let mut ping_resp = Vec::new();
    ping.read_to_end(&mut ping_resp).await.unwrap();
    let ping_str = String::from_utf8_lossy(&ping_resp);
    let (ping_head, ping_body) = ping_str.split_once("\r\n\r\n").expect("split HEAD headers");
    assert!(
        ping_head.starts_with("HTTP/1.1 200 OK"),
        "bad HEAD status: {ping_head}"
    );
    assert!(
        ping_head.contains("API-Version: 1.45"),
        "missing API-Version header: {ping_head}"
    );
    assert!(
        ping_body.is_empty(),
        "HEAD /_ping must have empty body, got {ping_body:?}"
    );

    // 2. Create container, call POST /wait?condition=removed BEFORE stopping/killing,
    //    and verify 200 OK chunked headers arrive immediately prior to exit.
    let dcli = DockerUnixClient::new(&sock);
    let create_payload = serde_json::to_vec(&DockerCreateBody {
        image: "exadev/alpine:3.20".into(),
        binds: Vec::new(),
        exposed_ports: None,
        entrypoint: None,
        cmd: None,
        env: None,
        working_dir: None,
        tty: false,
        host_config: None,
        confidential: false,
        secrets: Vec::new(),
    })
    .unwrap();
    let (st, _) = dcli
        .request(
            "POST",
            "/v1.55/containers/create?name=wait-ctr",
            Some(&create_payload),
        )
        .await
        .expect("create wait-ctr");
    assert_eq!(st, 201);

    let mut wait_stream = UnixStream::connect(&sock).await.expect("connect wait");
    wait_stream
        .write_all(
            b"POST /v1.55/containers/wait-ctr/wait?condition=removed HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    wait_stream.flush().await.unwrap();

    let mut reader = BufReader::new(wait_stream);
    let mut header_block = String::new();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "EOF before wait headers");
            header_block.push_str(&line);
            if line == "\r\n" || line == "\n" {
                break;
            }
        }
    })
    .await
    .expect("wait headers must flush before container exits");
    assert!(
        header_block.starts_with("HTTP/1.1 200 OK"),
        "bad wait status: {header_block}"
    );
    assert!(
        header_block
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "wait response must use chunked encoding: {header_block}"
    );

    // Trigger container exit via POST /containers/{id}/kill and verify chunked JSON body arrives.
    let (st, _) = dcli
        .request("POST", "/v1.55/containers/wait-ctr/kill?signal=TERM", None)
        .await
        .expect("kill wait-ctr");
    assert_eq!(st, 204);

    let mut rest = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        reader.read_to_string(&mut rest),
    )
    .await
    .expect("wait body must complete after kill")
    .unwrap();
    assert!(
        rest.contains("\"StatusCode\":137"),
        "expected StatusCode 137 in chunked wait body, got {rest:?}"
    );
    assert!(
        rest.ends_with("\r\n0\r\n\r\n"),
        "expected chunked terminator, got {rest:?}"
    );
}
