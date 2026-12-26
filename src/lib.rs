#![forbid(unsafe_code)]
//! `ocishim` — `containerd-shim-fabric-v2` Plugin & Kubernetes Adapters for Fabric
//!
//! Ships:
//! - `containerd-shim-fabric-v2` & `/var/run/docker.sock` coordinator (`BuildkitSecretSpec`, $O(1)$ Merkle
//!   `docker commit`, default `LoopbackScope::Isolated`, OCI `StackRelease` bundle delegation)
//! - Bidirectional Kubernetes/K3s integration: `FabricDaemonSetAdapter` (`kubectl drain -> fabric drain`,
//!   `k8s.* <-> fabric.*` OTel, `FaultDomainTuple`), `FabricVirtualKubelet` (`fabric-vk`),
//!   `FabricCsiPlugin` (`vol/k8s/<replica_id>`), `FabricCniPlugin`, and `K8sPodMicroVmBridge` (`1 Pod = 1 microVM`)

#[cfg(unix)]
pub mod containerd;
#[cfg(unix)]
pub mod docker_host_config;
#[cfg(unix)]
pub mod docker_sock;
#[cfg(unix)]
pub mod fabricd_runtime;
#[cfg(unix)]
pub mod guest_exec;
pub mod initramfs;
pub mod k8s_adapters;
pub mod k8s_manifests;
pub mod macos_docker;
pub mod oci_registry;
pub mod shim_v2;
pub mod stack_bundle;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use fabric_schema::identity::{derive_entity_id, derive_wg_vip, FabricId, HostId};
use fabric_schema::lease::{Digest32, StackReleaseSpec};
use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};
use fabric_traits::{
    ContainerRuntime, ExecProcessHandle, ExecSpec, FabricError, FabricResult, LoopbackScope,
    RuntimeHandle,
};

#[cfg(unix)]
pub use docker_host_config::{DockerBindOptions, DockerHostConfig, DockerMount, DockerPortBinding};
#[cfg(unix)]
pub use docker_sock::{
    DockerBuildBody, DockerBuildResponse, DockerCommitResponse, DockerContainerSummary,
    DockerCreateBody, DockerCreateResponse, DockerSockServer, DockerUnixClient,
};
#[cfg(unix)]
pub use fabricd_runtime::{
    DaemonVmInfoWire, FabricDaemonConfig, FabricDaemonRuntime, HostBind, LiveContainerRunner,
    PublishedPort, RunCommandSpec,
};
#[cfg(unix)]
pub use guest_exec::{
    ExecEvent, ExecEvents, ExecInput, ExecOutput, ExecProcess, ExecSession, GuestCommand,
    PidNamespace, TerminalSize,
};
pub use initramfs::{build_oci_initramfs, decode_guest_run_serial, GuestRunOutput, Rootfs};
pub use k8s_adapters::{
    CniPodNetwork, CsiVolumeAttachment, FabricCniPlugin, FabricCsiPlugin, FabricDaemonSetAdapter,
    FabricDrainAction, FabricVirtualKubelet, K8sNodeTopologyLabels, K8sPodMicroVmBridge,
    EMPTY_DIR_SOURCE,
};
pub use k8s_manifests::{
    render_cni_conflist_json, render_csi_driver_yaml, render_fabric_daemonset_yaml,
    render_helm_chart,
};
pub use macos_docker::{
    default_docker_socket_for_os, default_docker_socket_path, docker_host_env_value,
    DockerBuildRouter, DockerExecutionRoute, DockerTargetPlatform, HostRuntimeCapabilities,
    RemoteFleetPeer,
};
pub use oci_registry::{
    parse_image_ref, sha256_digest_string, CosignEd25519Envelope, EstargzTocEntry,
    MockOciRegistryServer, OciDescriptor, OciImageConfig, OciImageManifest, OciPullPolicy,
    OciRegistryClient, PulledOciArtifact, RealPulledOciImage, OCI_CAS_CHUNK_BYTES,
};
pub use shim_v2::{
    captured_process_state, BuildkitSecretSpec, ContainerdShimFabricV2, DockerRunRequest,
    ShimAdapterError, ShimContainerRecord,
};
pub use stack_bundle::{OciStackBundleSpec, OciStackNodeBundle, STACK_BUNDLE_MEDIA_TYPE};

/// Crate revision aligned with Milestone M11 (B5 live OCI, docker.sock, ttrpc, & K8s).
pub const CONTRACT_REVISION: &str = "m11-ocishim-b5";

#[derive(Debug, Clone)]
struct SimPod {
    root_hash: [u8; 32],
    mounts: Vec<(String, String)>,
    secrets: BTreeMap<String, Vec<u8>>,
    secret_gen: u64,
    ports: Vec<(u16, LoopbackScope)>,
    dirty: BTreeSet<String>,
}

/// Pure-Rust in-memory [`ContainerRuntime`] enabling offline testing of `ocishim` & `fabric-vk`.
#[derive(Debug)]
pub struct InMemoryContainerRuntime {
    local_host: HostId,
    fabric_id: FabricId,
    online: Mutex<bool>,
    images: Mutex<BTreeMap<String, [u8; 32]>>,
    bundles: Mutex<BTreeMap<String, StackReleaseSpec>>,
    pods: Mutex<BTreeMap<String, SimPod>>,
}

impl InMemoryContainerRuntime {
    pub fn new(local_host: HostId, fabric_id: FabricId) -> Self {
        Self {
            local_host,
            fabric_id,
            online: Mutex::new(true),
            images: Mutex::new(BTreeMap::new()),
            bundles: Mutex::new(BTreeMap::new()),
            pods: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn insert_image(&self, image_ref: &str, digest: [u8; 32]) {
        if let Ok(mut m) = self.images.lock() {
            m.insert(image_ref.to_string(), digest);
        }
    }

    pub fn set_online(&self, online: bool) {
        if let Ok(mut g) = self.online.lock() {
            *g = online;
        }
    }

    pub fn insert_stack_bundle(&self, bundle_ref: &str, spec: StackReleaseSpec) {
        if let Ok(mut b) = self.bundles.lock() {
            b.insert(bundle_ref.to_string(), spec);
        }
    }

    pub fn pod_secret_gen(&self, pod_id: &str) -> Option<u64> {
        self.pods
            .lock()
            .ok()
            .and_then(|p| p.get(pod_id).map(|x| x.secret_gen))
    }

    pub fn mark_pod_dirty(&self, pod_id: &str, path: &str) {
        if let Ok(mut p) = self.pods.lock() {
            if let Some(pod) = p.get_mut(pod_id) {
                pod.dirty.insert(path.to_string());
            }
        }
    }
}

#[async_trait]
impl ContainerRuntime for InMemoryContainerRuntime {
    async fn resolve_oci(&self, image_ref: &str) -> FabricResult<ArtifactRoot> {
        let online = *self
            .online
            .lock()
            .map_err(|_| FabricError::InvalidState("online lock poisoned".into()))?;
        if !online {
            return Err(FabricError::Transport("disconnected registry -EIO".into()));
        }
        let map = self
            .images
            .lock()
            .map_err(|_| FabricError::InvalidState("images lock poisoned".into()))?;
        let digest = map
            .get(image_ref)
            .copied()
            .ok_or_else(|| FabricError::Transport(format!("image '{image_ref}' missing (-EIO)")))?;
        Ok(ArtifactRoot {
            root_hash: digest,
            media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
            size_bytes: 4 * 1024 * 1024,
            manifest_cbor: vec![0xA0],
            boot_payload: None,
            extra: BTreeMap::new(),
        })
    }

    async fn import_oci_stack_bundle(&self, bundle_ref: &str) -> FabricResult<StackReleaseSpec> {
        let b = self
            .bundles
            .lock()
            .map_err(|_| FabricError::InvalidState("bundles lock poisoned".into()))?;
        let spec = b
            .get(bundle_ref)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("bundle '{bundle_ref}' missing")))?;
        let _ = spec.validate_acyclic()?;
        Ok(spec)
    }

    async fn create_pod_microvm(
        &self,
        pod_id: &str,
        root: &ArtifactRoot,
    ) -> FabricResult<RuntimeHandle> {
        let ent = derive_entity_id(&self.local_host.0, pod_id.as_bytes())?;
        let vip = derive_wg_vip(self.fabric_id, &ent);
        let mut pods = self
            .pods
            .lock()
            .map_err(|_| FabricError::InvalidState("pods lock poisoned".into()))?;
        pods.insert(
            pod_id.to_string(),
            SimPod {
                root_hash: root.root_hash,
                mounts: Vec::new(),
                secrets: BTreeMap::new(),
                secret_gen: 0,
                ports: Vec::new(),
                dirty: BTreeSet::new(),
            },
        );
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&ent.0[..16]);
        Ok(RuntimeHandle {
            session_id: sid,
            runtime_id: RuntimeId::new(RuntimeId::CORE_KVM)?,
            host_id: self.local_host,
            wg_vip: vip,
        })
    }

    async fn update_pod_secrets(
        &self,
        pod_id: &str,
        secrets: BTreeMap<String, Vec<u8>>,
    ) -> FabricResult<()> {
        let mut pods = self
            .pods
            .lock()
            .map_err(|_| FabricError::InvalidState("pods lock poisoned".into()))?;
        let pod = pods
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("pod '{pod_id}' missing")))?;
        pod.secrets = secrets;
        pod.secret_gen = pod.secret_gen.saturating_add(1);
        Ok(())
    }

    async fn commit_merkle(&self, pod_id: &str) -> FabricResult<Digest32> {
        let pods = self
            .pods
            .lock()
            .map_err(|_| FabricError::InvalidState("pods lock poisoned".into()))?;
        let pod = pods
            .get(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("pod '{pod_id}' missing")))?;
        let mut h = blake3::Hasher::new();
        h.update(b"ocishim/commit_merkle/v1");
        h.update(&pod.root_hash);
        for d in &pod.dirty {
            h.update(d.as_bytes());
        }
        Ok(Digest32(*h.finalize().as_bytes()))
    }

    async fn exec(&self, _pod_id: &str, _spec: ExecSpec) -> FabricResult<ExecProcessHandle> {
        Ok(ExecProcessHandle {
            exec_id: [1u8; 16],
            remote_host_id: self.local_host,
            cutthrough_upgraded: false,
        })
    }

    async fn attach_bind_mount(&self, pod_id: &str, src: &str, dst: &str) -> FabricResult<()> {
        let mut pods = self
            .pods
            .lock()
            .map_err(|_| FabricError::InvalidState("pods lock poisoned".into()))?;
        let pod = pods
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("pod '{pod_id}' missing")))?;
        pod.mounts.push((src.to_string(), dst.to_string()));
        Ok(())
    }

    async fn publish_port(
        &self,
        pod_id: &str,
        port: u16,
        scope: LoopbackScope,
    ) -> FabricResult<()> {
        let mut pods = self
            .pods
            .lock()
            .map_err(|_| FabricError::InvalidState("pods lock poisoned".into()))?;
        let pod = pods
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("pod '{pod_id}' missing")))?;
        pod.ports.push((port, scope));
        Ok(())
    }
}
