//! `containerd-shim-fabric-v2` & `/var/run/docker.sock` adapter over [`ContainerRuntime`].
//!
//! Eliminates nested `dockerd` and `/var/lib/docker`:
//! - Enforces BuildKit `--mount=type=secret`/SSH `nlink == 1` unshared guest `tmpfs` (`nosuid,nodev,noexec`, off Layer 2 CAS)
//! - Maps `-v` volumes cleanly to CAS/leasefs overlays via `attach_bind_mount`
//! - Defaults container networking to `LoopbackScope::Isolated`
//! - Executes $O(1)$ Merkle `docker commit` & OCI `StackRelease` bundle delegation

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use fabric_schema::exec::{DroppedCapabilities, SelfSyscallState, SignalState, StdioMode};
use fabric_schema::lease::{Digest32, StackReleaseSpec};
use fabric_traits::{
    ContainerRuntime, ExecProcessHandle, ExecSpec, FabricError, FabricResult, LoopbackScope,
    RuntimeHandle,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Diagnostic error type for containerd shim-v2 & Docker socket translation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ShimAdapterError {
    #[error("container '{0}' is not managed by containerd-shim-fabric-v2")]
    UnknownContainer(String),
    #[error("BuildKit secret '{0}' violates tmpfs nlink==1 / nosuid,nodev,noexec invariant")]
    UnsafeBuildkitSecret(String),
}

/// BuildKit `--mount=type=secret` / SSH agent forwarding mount invariant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildkitSecretSpec {
    pub id: String,
    pub target_path: String,
    pub nlink: u64,
    pub nosuid: bool,
    pub nodev: bool,
    pub noexec: bool,
    pub tmpfs_unshared: bool,
    pub excluded_from_layer2: bool,
}

impl BuildkitSecretSpec {
    pub fn validate(&self) -> FabricResult<()> {
        if self.nlink != 1
            || !self.nosuid
            || !self.nodev
            || !self.noexec
            || !self.tmpfs_unshared
            || !self.excluded_from_layer2
        {
            return Err(FabricError::Denied(
                ShimAdapterError::UnsafeBuildkitSecret(self.id.clone()).to_string(),
            ));
        }
        Ok(())
    }
}

/// State of a process the container API starts by itself, which has no calling process to copy from: the usual umask, no limits or signal state, closed-off input and collected output.
pub fn captured_process_state() -> SelfSyscallState {
    SelfSyscallState {
        umask: 0o022,
        groups: Vec::new(),
        signals: SignalState::default(),
        rlimits: Vec::new(),
        dropped_caps: DroppedCapabilities::default(),
        foreground_pgid: None,
        stdin: StdioMode::DevNull,
        stdout: StdioMode::Capture,
        stderr: StdioMode::Capture,
    }
}

/// `/var/run/docker.sock` container create + start request mapped directly to Fabric microVMs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerRunRequest {
    pub container_id: String,
    pub image_ref: String,
    pub bind_mounts: Vec<(String, String)>,
    pub published_ports: Vec<u16>,
    pub secrets: Vec<BuildkitSecretSpec>,
    pub loopback_scope: Option<LoopbackScope>,
}

/// Tracked container metadata maintained cleanly without `/var/lib/docker` or nested `dockerd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimContainerRecord {
    pub container_id: String,
    pub handle: RuntimeHandle,
    pub effective_loopback_scope: LoopbackScope,
    pub nested_dockerd_present: bool,
    pub buildkit_secret_paths: Vec<String>,
}

/// `containerd-shim-fabric-v2` coordinator backed by any [`ContainerRuntime`].
#[derive(Debug)]
pub struct ContainerdShimFabricV2<C: ContainerRuntime> {
    runtime: Arc<C>,
    containers: Mutex<BTreeMap<String, ShimContainerRecord>>,
    /// Held while a microVM is given secrets, so that no update is made from an older set.
    secrets: tokio::sync::Mutex<GivenSecrets>,
}

/// The secrets of each container by id. The runtime only replaces the whole set. The `Debug` form does not have the values.
#[derive(Default)]
struct GivenSecrets(BTreeMap<String, BTreeMap<String, Vec<u8>>>);

impl std::fmt::Debug for GivenSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = self.0.iter().map(|(id, set)| (id, set.keys()));
        f.debug_map().entries(names).finish()
    }
}

impl<C: ContainerRuntime> ContainerdShimFabricV2<C> {
    pub fn new(runtime: Arc<C>) -> Self {
        Self {
            runtime,
            containers: Mutex::new(BTreeMap::new()),
            secrets: tokio::sync::Mutex::default(),
        }
    }

    pub fn runtime(&self) -> &Arc<C> {
        &self.runtime
    }

    /// Resolve image, validate BuildKit secrets, spawn microVM (no nested dockerd), bind `-v` overlays,
    /// and publish ports defaulting to `LoopbackScope::Isolated`. The secrets of `req` have no values, which [`Self::mount_buildkit_secret`] gives.
    pub async fn create_and_start(
        &self,
        req: DockerRunRequest,
    ) -> FabricResult<ShimContainerRecord> {
        for sec in &req.secrets {
            sec.validate()?;
        }

        let artifact = self.runtime.resolve_oci(&req.image_ref).await?;
        let handle = self
            .runtime
            .create_pod_microvm(&req.container_id, &artifact)
            .await?;
        // An earlier container with this id can have left some.
        self.secrets.lock().await.0.remove(&req.container_id);

        for (src, dst) in &req.bind_mounts {
            self.runtime
                .attach_bind_mount(&req.container_id, src, dst)
                .await?;
        }

        let scope = req.loopback_scope.unwrap_or(LoopbackScope::Isolated);
        for &port in &req.published_ports {
            self.runtime
                .publish_port(&req.container_id, port, scope)
                .await?;
        }

        let rec = ShimContainerRecord {
            container_id: req.container_id.clone(),
            handle,
            effective_loopback_scope: scope,
            nested_dockerd_present: false,
            buildkit_secret_paths: Vec::new(),
        };
        let mut map = self
            .containers
            .lock()
            .map_err(|_| FabricError::InvalidState("shim container lock poisoned".into()))?;
        map.insert(req.container_id, rec.clone());
        Ok(rec)
    }

    /// Give a running container `value` as the secret `secret.id`, in place of an earlier one with that id. It keeps its other secrets.
    pub async fn mount_buildkit_secret(
        &self,
        container_id: &str,
        secret: BuildkitSecretSpec,
        value: Vec<u8>,
    ) -> FabricResult<()> {
        secret.validate()?;
        let mut given = self.secrets.lock().await;
        let mut set = given.0.get(container_id).cloned().unwrap_or_default();
        set.insert(secret.id, value);
        self.runtime
            .update_pod_secrets(container_id, set.clone())
            .await?;
        given.0.insert(container_id.to_string(), set);
        let mut map = self
            .containers
            .lock()
            .map_err(|_| FabricError::InvalidState("shim container lock poisoned".into()))?;
        let rec = map.get_mut(container_id).ok_or_else(|| {
            FabricError::NotFound(
                ShimAdapterError::UnknownContainer(container_id.into()).to_string(),
            )
        })?;
        if !rec.buildkit_secret_paths.contains(&secret.target_path) {
            rec.buildkit_secret_paths.push(secret.target_path);
        }
        Ok(())
    }

    pub async fn exec_in_container(
        &self,
        container_id: &str,
        spec: ExecSpec,
    ) -> FabricResult<ExecProcessHandle> {
        self.runtime.exec(container_id, spec).await
    }

    /// Execute $O(1)$ Merkle `docker commit`.
    pub async fn docker_commit_merkle(&self, container_id: &str) -> FabricResult<Digest32> {
        self.runtime.commit_merkle(container_id).await
    }

    /// Import an OCI-packaged `StackRelease` bundle into a Tier A validated DAG,
    /// supporting `fork` secret stripping (`vault_secret_ref*`).
    pub async fn import_compose_or_oci_stack_bundle(
        &self,
        bundle_ref: &str,
    ) -> FabricResult<StackReleaseSpec> {
        let spec = self.runtime.import_oci_stack_bundle(bundle_ref).await?;
        let _topo = spec.validate_acyclic()?;
        Ok(spec)
    }
}
