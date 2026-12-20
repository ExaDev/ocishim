//! Real Tier-C [`ContainerRuntime`] backed by `fabricd`'s local Unix control socket
//! (`DaemonControlReq::VmBoot`, `VmWait`, `VmList`, `VmSnapshot`, `VmStop`).
//!
//! Preserves Tier C isolation: encodes/decodes the exact `minicbor` wire contract of
//! `fabric-node::daemon` over `tokio::net::UnixStream` without depending on `fabric-node` or
//! `fabric-vmm`. Every capability not wired to a real live guest dataplane returns
//! `FabricError::Unsupported` rather than silently succeeding in memory.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use fabric_schema::identity::{derive_entity_id, derive_wg_vip, FabricId, HostId};
use fabric_schema::lease::{Digest32, StackReleaseSpec};
use fabric_schema::runtime::{ArtifactRoot, GuestRunSpec, RuntimeId};
use fabric_traits::{
    ContainerRuntime, ExecProcessHandle, ExecSpec, FabricError, FabricResult, LoopbackScope,
    RuntimeHandle,
};
use minicbor::{Decode, Encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use crate::initramfs::{build_oci_initramfs, decode_guest_run_serial, GuestRunOutput};
use crate::oci_registry::{OciPullPolicy, OciRegistryClient, RealPulledOciImage};

const MAX_DAEMON_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Subset of `fabric_node::daemon::DaemonControlReq` matching its exact CBOR variant indices.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Encode)]
enum WireReq {
    #[n(7)]
    VmBoot {
        #[n(0)]
        kernel_path: String,
        #[n(1)]
        initrd_path: Option<String>,
        #[n(2)]
        cmdline: String,
        #[n(3)]
        vcpus: u32,
        #[n(4)]
        memory_bytes: u64,
        #[n(5)]
        runtime_id: Option<String>,
    },
    #[n(8)]
    VmList,
    #[n(9)]
    VmSnapshot {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        snap_name: String,
    },
    #[n(10)]
    VmStop {
        #[n(0)]
        vm_id_hex: String,
    },
    #[n(16)]
    VmWait {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        timeout_ms: u64,
    },
}

/// Wire mirror of `fabric_node::daemon::DaemonVmInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Decode)]
#[cbor(map)]
pub struct DaemonVmInfoWire {
    #[n(1)]
    pub vm_id_hex: String,
    #[n(2)]
    pub runtime_id: String,
    #[n(3)]
    pub state: String,
    #[n(4)]
    pub vcpus: u32,
    #[n(5)]
    pub memory_bytes: u64,
    #[n(6)]
    pub started_at_boot_ms: u64,
    #[n(7)]
    pub last_snapshot_root: Option<Digest32>,
}

/// Subset of `fabric_node::daemon::DaemonControlResp` matching its exact CBOR variant indices.
#[derive(Debug, Clone, Decode)]
enum WireResp {
    #[n(6)]
    Ack,
    #[n(7)]
    Error {
        #[n(0)]
        message: String,
    },
    #[n(8)]
    VmInfo(#[n(0)] DaemonVmInfoWire),
    #[n(9)]
    VmList(#[n(0)] Vec<DaemonVmInfoWire>),
    #[n(10)]
    VmSnapshotted {
        #[n(0)]
        #[allow(dead_code)]
        vm_id_hex: String,
        #[n(1)]
        snapshot_root: Digest32,
    },
    #[n(16)]
    VmOutput {
        #[n(0)]
        exited: bool,
        #[n(1)]
        serial: String,
    },
}

/// Configuration for [`FabricDaemonRuntime`].
#[derive(Debug, Clone)]
pub struct FabricDaemonConfig {
    pub daemon_socket: PathBuf,
    pub kernel_path: Option<PathBuf>,
    pub guest_init_path: Option<PathBuf>,
    pub runtime_id: String,
    pub target_arch: String,
    pub vcpus: u32,
    pub memory_bytes: u64,
    /// Optional registry endpoint override for isolated tests; `None` resolves real registries.
    pub registry_endpoint: Option<String>,
    pub work_dir: PathBuf,
    pub local_host: HostId,
    pub fabric_id: FabricId,
}

impl FabricDaemonConfig {
    pub fn host_default(daemon_socket: PathBuf) -> Self {
        let is_macos = std::env::consts::OS == "macos";
        let target_arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => other,
        }
        .to_string();
        let runtime_id = if is_macos {
            RuntimeId::CORE_VZ.to_string()
        } else {
            RuntimeId::CORE_KVM.to_string()
        };
        let work_dir = std::env::temp_dir().join("fabric-ocishim");
        Self {
            daemon_socket,
            kernel_path: std::env::var_os("FABRIC_KERNEL_PATH").map(PathBuf::from),
            guest_init_path: std::env::var_os("FABRIC_GUEST_INIT_BIN").map(PathBuf::from),
            runtime_id,
            target_arch,
            vcpus: 1,
            memory_bytes: if is_macos {
                512 * 1024 * 1024
            } else {
                256 * 1024 * 1024
            },
            registry_endpoint: std::env::var("FABRIC_OCI_REGISTRY").ok(),
            work_dir,
            local_host: HostId([0x41; 32]),
            fabric_id: FabricId([0xfa, 0xb0, 0x01, 0x23, 0x45]),
        }
    }
}

/// Real microVM-backed [`ContainerRuntime`] communicating with `fabricd.sock`.
#[derive(Debug)]
pub struct FabricDaemonRuntime {
    cfg: FabricDaemonConfig,
    oci: OciRegistryClient,
    image_cache: Mutex<BTreeMap<String, RealPulledOciImage>>,
    live_vms: Mutex<BTreeMap<String, String>>,
    snap_seq: Mutex<u64>,
}

impl FabricDaemonRuntime {
    pub fn new(cfg: FabricDaemonConfig) -> Self {
        let endpoint = cfg
            .registry_endpoint
            .clone()
            .unwrap_or_else(|| "https://registry-1.docker.io".to_string());
        let oci = OciRegistryClient::new(endpoint, OciPullPolicy::Permissive);
        Self {
            cfg,
            oci,
            image_cache: Mutex::new(BTreeMap::new()),
            live_vms: Mutex::new(BTreeMap::new()),
            snap_seq: Mutex::new(1),
        }
    }

    pub fn config(&self) -> &FabricDaemonConfig {
        &self.cfg
    }

    async fn rpc(&self, req: &WireReq) -> FabricResult<WireResp> {
        let mut stream = UnixStream::connect(&self.cfg.daemon_socket)
            .await
            .map_err(|e| {
                FabricError::Transport(format!(
                    "connect fabricd socket '{}': {e}",
                    self.cfg.daemon_socket.display()
                ))
            })?;
        let payload = minicbor::to_vec(req)
            .map_err(|e| FabricError::InvalidState(format!("encode fabricd req: {e}")))?;
        let len_u32 = u32::try_from(payload.len())
            .map_err(|_| FabricError::InvalidState("fabricd req exceeds u32".into()))?;
        stream
            .write_all(&len_u32.to_be_bytes())
            .await
            .map_err(|e| FabricError::Transport(format!("write fabricd frame len: {e}")))?;
        stream
            .write_all(&payload)
            .await
            .map_err(|e| FabricError::Transport(format!("write fabricd frame body: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| FabricError::Transport(format!("flush fabricd stream: {e}")))?;

        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| FabricError::Transport(format!("read fabricd resp len: {e}")))?;
        let resp_len = u32::from_be_bytes(len_buf) as usize;
        if resp_len == 0 || resp_len > MAX_DAEMON_FRAME_LEN {
            return Err(FabricError::InvalidState(format!(
                "invalid fabricd frame length {resp_len}"
            )));
        }
        let mut resp_buf = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp_buf)
            .await
            .map_err(|e| FabricError::Transport(format!("read fabricd resp body: {e}")))?;
        minicbor::decode(&resp_buf)
            .map_err(|e| FabricError::InvalidState(format!("decode fabricd resp: {e}")))
    }

    /// List live microVMs currently registered with `fabricd`.
    pub async fn list_vms(&self) -> FabricResult<Vec<DaemonVmInfoWire>> {
        match self.rpc(&WireReq::VmList).await? {
            WireResp::VmList(list) => Ok(list),
            WireResp::Error { message } => Err(FabricError::Transport(message)),
            other => Err(FabricError::InvalidState(format!(
                "unexpected VmList response: {other:?}"
            ))),
        }
    }

    /// Pull and cache an OCI image for `target_arch` (defaulting to configured host arch).
    pub async fn pull_and_cache(
        &self,
        image_ref: &str,
        target_arch: Option<&str>,
    ) -> FabricResult<RealPulledOciImage> {
        let arch = target_arch.unwrap_or(&self.cfg.target_arch);
        let key = format!("{image_ref}@{arch}");
        if let Some(cached) = self.image_cache.lock().await.get(&key).cloned() {
            return Ok(cached);
        }
        let pulled = self
            .oci
            .pull_image_real(
                image_ref,
                "linux",
                arch,
                self.cfg.registry_endpoint.as_deref(),
            )
            .await?;
        self.image_cache.lock().await.insert(key, pulled.clone());
        // Also index under bare image_ref for ContainerRuntime trait lookups.
        self.image_cache
            .lock()
            .await
            .insert(image_ref.to_string(), pulled.clone());
        Ok(pulled)
    }

    /// Execute an OCI container command inside a real `core.kvm` / `core.vz` microVM managed by
    /// `fabricd`, capturing stdout, stderr, and exit code from the guest serial console.
    pub async fn run_container_command(&self, req: RunCommandSpec) -> FabricResult<GuestRunOutput> {
        let RunCommandSpec {
            container_id,
            image_ref,
            entrypoint_override,
            cmd_override,
            env_override,
            cwd_override,
            target_arch,
            timeout,
        } = req;
        let kernel = self.cfg.kernel_path.as_ref().ok_or_else(|| {
            FabricError::Unsupported(
                "kernel_path (FABRIC_KERNEL_PATH / --kernel) is required to boot microVMs".into(),
            )
        })?;
        let guest_init = self.cfg.guest_init_path.as_ref().ok_or_else(|| {
            FabricError::Unsupported(
                "guest_init_path (FABRIC_GUEST_INIT_BIN / --guest-init) is required to boot microVMs"
                    .into(),
            )
        })?;
        let guest_init_bin = std::fs::read(guest_init).map_err(|e| {
            FabricError::Transport(format!(
                "read guest init binary '{}': {e}",
                guest_init.display()
            ))
        })?;

        let pulled = self
            .pull_and_cache(&image_ref, target_arch.as_deref())
            .await?;

        let mut argv = match entrypoint_override {
            Some(ep) if !ep.is_empty() => ep,
            _ => pulled.config.entrypoint.clone(),
        };
        if let Some(cmd) = cmd_override {
            if !cmd.is_empty() {
                argv.extend(cmd);
            } else if argv.is_empty() {
                argv.extend(pulled.config.cmd.clone());
            }
        } else if argv.is_empty() {
            argv.extend(pulled.config.cmd.clone());
        }
        if argv.is_empty() {
            return Err(FabricError::InvalidState(format!(
                "image '{image_ref}' has no Entrypoint or Cmd and no command override was given"
            )));
        }

        let mut env_map = BTreeMap::new();
        for kv in &pulled.config.env {
            if let Some((k, v)) = kv.split_once('=') {
                env_map.insert(k.to_string(), v.to_string());
            }
        }
        env_map.entry("PATH".to_string()).or_insert_with(|| {
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into()
        });
        for (k, v) in env_override {
            env_map.insert(k, v);
        }
        let cwd = cwd_override
            .filter(|c| !c.is_empty())
            .or_else(|| {
                (!pulled.config.working_dir.is_empty()).then(|| pulled.config.working_dir.clone())
            })
            .unwrap_or_else(|| "/".to_string());

        let spec = GuestRunSpec {
            argv,
            env: env_map.into_iter().collect(),
            cwd,
        };
        let initrd_bytes = build_oci_initramfs(&pulled.layer_blobs, &guest_init_bin, &spec)?;

        std::fs::create_dir_all(&self.cfg.work_dir).map_err(|e| {
            FabricError::Transport(format!(
                "create work_dir '{}': {e}",
                self.cfg.work_dir.display()
            ))
        })?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let safe_id: String = container_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let initrd_path = self
            .cfg
            .work_dir
            .join(format!("initrd-{safe_id}-{nonce}.cpio"));
        std::fs::write(&initrd_path, &initrd_bytes).map_err(|e| {
            FabricError::Transport(format!("write initrd '{}': {e}", initrd_path.display()))
        })?;

        let console = if self.cfg.runtime_id == RuntimeId::CORE_VZ {
            "hvc0"
        } else if self.cfg.target_arch == "amd64" {
            "ttyS0"
        } else {
            "ttyAMA0"
        };
        let cmdline = format!("console={console} panic=-1 fabric.run=/fabric/run.json");

        let boot_resp = self
            .rpc(&WireReq::VmBoot {
                kernel_path: kernel.display().to_string(),
                initrd_path: Some(initrd_path.display().to_string()),
                cmdline,
                vcpus: self.cfg.vcpus,
                memory_bytes: self.cfg.memory_bytes,
                runtime_id: Some(self.cfg.runtime_id.clone()),
            })
            .await;

        let vm_info = match boot_resp {
            Ok(WireResp::VmInfo(info)) => info,
            Ok(WireResp::Error { message }) => {
                let _ = std::fs::remove_file(&initrd_path);
                return Err(FabricError::Transport(format!("fabricd VmBoot: {message}")));
            }
            Ok(other) => {
                let _ = std::fs::remove_file(&initrd_path);
                return Err(FabricError::InvalidState(format!(
                    "unexpected VmBoot response: {other:?}"
                )));
            }
            Err(e) => {
                let _ = std::fs::remove_file(&initrd_path);
                return Err(e);
            }
        };

        let vm_id_hex = vm_info.vm_id_hex.clone();
        self.live_vms
            .lock()
            .await
            .insert(container_id.clone(), vm_id_hex.clone());

        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let wait_res = self
            .rpc(&WireReq::VmWait {
                vm_id_hex: vm_id_hex.clone(),
                timeout_ms,
            })
            .await;

        // Always stop the VM slot and remove temporary initrd once finished.
        self.live_vms.lock().await.remove(&container_id);
        let _ = self.rpc(&WireReq::VmStop { vm_id_hex }).await;
        let _ = std::fs::remove_file(&initrd_path);

        match wait_res? {
            WireResp::VmOutput { exited, serial } => {
                if !exited {
                    return Err(FabricError::Transport(format!(
                        "microVM for container '{container_id}' timed out after {timeout_ms} ms"
                    )));
                }
                let parsed = decode_guest_run_serial(&serial);
                if parsed.exit_code.is_none() {
                    return Err(FabricError::Transport(format!(
                        "microVM exited without FABRIC_EXIT marker; serial:\n{serial}"
                    )));
                }
                Ok(parsed)
            }
            WireResp::Error { message } => {
                Err(FabricError::Transport(format!("fabricd VmWait: {message}")))
            }
            other => Err(FabricError::InvalidState(format!(
                "unexpected VmWait response: {other:?}"
            ))),
        }
    }

    pub async fn stop_container_vm(&self, container_id: &str) -> FabricResult<()> {
        let vm_id_hex = self.live_vms.lock().await.remove(container_id);
        if let Some(id) = vm_id_hex {
            match self.rpc(&WireReq::VmStop { vm_id_hex: id }).await? {
                WireResp::Ack => Ok(()),
                WireResp::Error { message } => Err(FabricError::Transport(message)),
                other => Err(FabricError::InvalidState(format!(
                    "unexpected VmStop response: {other:?}"
                ))),
            }
        } else {
            Ok(())
        }
    }
}

/// Parameters for running a container command inside a live microVM.
#[derive(Debug, Clone)]
pub struct RunCommandSpec {
    pub container_id: String,
    pub image_ref: String,
    pub entrypoint_override: Option<Vec<String>>,
    pub cmd_override: Option<Vec<String>>,
    pub env_override: Vec<(String, String)>,
    pub cwd_override: Option<String>,
    pub target_arch: Option<String>,
    pub timeout: Duration,
}

/// Optional live command runner attached to [`crate::DockerSockServer`] so real `docker run`
/// executes commands inside a microVM rather than silently returning 204.
#[async_trait]
pub trait LiveContainerRunner: Send + Sync {
    async fn pull_image(&self, image_ref: &str, arch: Option<&str>) -> FabricResult<String>;
    async fn run_command(&self, req: RunCommandSpec) -> FabricResult<GuestRunOutput>;
    async fn stop_vm(&self, container_id: &str) -> FabricResult<()>;
}

#[async_trait]
impl LiveContainerRunner for FabricDaemonRuntime {
    async fn pull_image(&self, image_ref: &str, arch: Option<&str>) -> FabricResult<String> {
        let pulled = self.pull_and_cache(image_ref, arch).await?;
        Ok(pulled.manifest_digest)
    }

    async fn run_command(&self, req: RunCommandSpec) -> FabricResult<GuestRunOutput> {
        self.run_container_command(req).await
    }

    async fn stop_vm(&self, container_id: &str) -> FabricResult<()> {
        self.stop_container_vm(container_id).await
    }
}

#[async_trait]
impl ContainerRuntime for FabricDaemonRuntime {
    async fn resolve_oci(&self, image_ref: &str) -> FabricResult<ArtifactRoot> {
        let pulled = self.pull_and_cache(image_ref, None).await?;
        Ok(pulled.artifact.artifact_root)
    }

    async fn create_pod_microvm(
        &self,
        pod_id: &str,
        image: &ArtifactRoot,
    ) -> FabricResult<RuntimeHandle> {
        let kernel = self.cfg.kernel_path.as_ref().ok_or_else(|| {
            FabricError::Unsupported(
                "kernel_path (FABRIC_KERNEL_PATH / --kernel) is required for create_pod_microvm"
                    .into(),
            )
        })?;
        let guest_init = self.cfg.guest_init_path.as_ref().ok_or_else(|| {
            FabricError::Unsupported(
                "guest_init_path (FABRIC_GUEST_INIT_BIN / --guest-init) is required for create_pod_microvm"
                    .into(),
            )
        })?;
        let guest_init_bin = std::fs::read(guest_init).map_err(|e| {
            FabricError::Transport(format!(
                "read guest init binary '{}': {e}",
                guest_init.display()
            ))
        })?;
        let cached_layers = self
            .image_cache
            .lock()
            .await
            .values()
            .find(|img| img.artifact.artifact_root.root_hash == image.root_hash)
            .map(|img| img.layer_blobs.clone())
            .unwrap_or_default();
        let spec = GuestRunSpec {
            argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            env: Vec::new(),
            cwd: "/".into(),
        };
        let initrd_bytes = build_oci_initramfs(&cached_layers, &guest_init_bin, &spec)?;
        std::fs::create_dir_all(&self.cfg.work_dir).map_err(|e| {
            FabricError::Transport(format!(
                "create work_dir '{}': {e}",
                self.cfg.work_dir.display()
            ))
        })?;
        let initrd_path = self.cfg.work_dir.join(format!("pod-{pod_id}.cpio"));
        std::fs::write(&initrd_path, &initrd_bytes).map_err(|e| {
            FabricError::Transport(format!("write initrd '{}': {e}", initrd_path.display()))
        })?;
        let console = if self.cfg.runtime_id == RuntimeId::CORE_VZ {
            "hvc0"
        } else if self.cfg.target_arch == "amd64" {
            "ttyS0"
        } else {
            "ttyAMA0"
        };
        let cmdline = format!("console={console} panic=-1");
        let resp = self
            .rpc(&WireReq::VmBoot {
                kernel_path: kernel.display().to_string(),
                initrd_path: Some(initrd_path.display().to_string()),
                cmdline,
                vcpus: self.cfg.vcpus,
                memory_bytes: self.cfg.memory_bytes,
                runtime_id: Some(self.cfg.runtime_id.clone()),
            })
            .await?;
        let vm = match resp {
            WireResp::VmInfo(info) => info,
            WireResp::Error { message } => {
                let _ = std::fs::remove_file(&initrd_path);
                return Err(FabricError::Transport(message));
            }
            other => {
                let _ = std::fs::remove_file(&initrd_path);
                return Err(FabricError::InvalidState(format!(
                    "unexpected VmBoot response: {other:?}"
                )));
            }
        };
        self.live_vms
            .lock()
            .await
            .insert(pod_id.to_string(), vm.vm_id_hex.clone());
        let entity_id = derive_entity_id(&self.cfg.local_host.0, pod_id.as_bytes())?;
        let wg_vip = derive_wg_vip(self.cfg.fabric_id, &entity_id);
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&blake3::hash(pod_id.as_bytes()).as_bytes()[0..16]);
        Ok(RuntimeHandle {
            session_id,
            host_id: self.cfg.local_host,
            runtime_id: RuntimeId::new(&self.cfg.runtime_id)?,
            wg_vip,
        })
    }

    async fn exec(&self, pod_id: &str, _spec: ExecSpec) -> FabricResult<ExecProcessHandle> {
        Err(FabricError::Unsupported(format!(
            "live interactive exec into pod '{pod_id}' requires guest vsock agent (use container start command execution)"
        )))
    }

    async fn attach_bind_mount(&self, pod_id: &str, _src: &str, _dst: &str) -> FabricResult<()> {
        Err(FabricError::Unsupported(format!(
            "live bind mounts for pod '{pod_id}' require virtiofs socket wiring in fabricd"
        )))
    }

    async fn publish_port(
        &self,
        pod_id: &str,
        _port: u16,
        _scope: LoopbackScope,
    ) -> FabricResult<()> {
        Err(FabricError::Unsupported(format!(
            "live port publishing for pod '{pod_id}' requires fabric-proxy/overwire socket wiring"
        )))
    }

    async fn update_pod_secrets(
        &self,
        pod_id: &str,
        _secrets: BTreeMap<String, Vec<u8>>,
    ) -> FabricResult<()> {
        Err(FabricError::Unsupported(format!(
            "live secret updates for pod '{pod_id}' require guest tmpfs secret agent"
        )))
    }

    async fn commit_merkle(&self, pod_id: &str) -> FabricResult<Digest32> {
        let vm_id_hex = self
            .live_vms
            .lock()
            .await
            .get(pod_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("no live microVM for '{pod_id}'")))?;
        let seq = {
            let mut g = self.snap_seq.lock().await;
            let cur = *g;
            *g += 1;
            cur
        };
        let snap_name = format!("commit-{seq}");
        match self
            .rpc(&WireReq::VmSnapshot {
                vm_id_hex,
                snap_name,
            })
            .await?
        {
            WireResp::VmSnapshotted { snapshot_root, .. } => Ok(snapshot_root),
            WireResp::Error { message } => Err(FabricError::Transport(message)),
            other => Err(FabricError::InvalidState(format!(
                "unexpected VmSnapshot response: {other:?}"
            ))),
        }
    }

    async fn import_oci_stack_bundle(&self, bundle_ref: &str) -> FabricResult<StackReleaseSpec> {
        Err(FabricError::Unsupported(format!(
            "importing OCI StackRelease bundle '{bundle_ref}' is not yet backed by live registry fetch"
        )))
    }
}
