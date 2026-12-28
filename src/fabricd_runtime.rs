//! Real Tier-C [`ContainerRuntime`] backed by `fabricd`'s local Unix control socket
//! (`DaemonControlReq::Status`, `VmBoot`, `VmBootInteractive`, `VmExec`, `VmShell`, `VmWait`, `VmList`,
//! `VmSnapshot`, `VmStop`, `VmSignal`, `VmReplaceSecrets`, `VmAttachBind`, `VmDetachBind`, `VmPublishPort`).
//!
//! Preserves Tier C isolation: encodes/decodes the exact `minicbor` wire contract of
//! `fabric-node::daemon` over `tokio::net::UnixStream` without depending on `fabric-node` or
//! `fabric-vmm`. What the daemon does not report as a capability is refused with
//! `FabricError::Unsupported`, never sent to it or done in memory only.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use fabric_schema::exec::ProcessAttributes;
use fabric_schema::guest_rpc::GuestExecId;
use fabric_schema::identity::{derive_entity_id, HostId};
use fabric_schema::lease::{Digest32, StackReleaseSpec};
use fabric_schema::runtime::{ArtifactRoot, GuestRunSpec, RuntimeId};
use fabric_traits::{
    ContainerRuntime, ExecProcessHandle, ExecSpec, FabricError, FabricResult, LoopbackScope,
    RuntimeHandle,
};
use minicbor::{Decode, Encode};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use crate::guest_exec::{
    environment, read_frame, route, write_frame, ExecEvent, ExecOutput, ExecProcess, ExecRoute,
    ExecSession, GuestCommand, PidNamespace, TerminalSize,
};
use crate::initramfs::{build_oci_initramfs, decode_guest_run_serial, GuestRunOutput, Rootfs};
use crate::k8s_adapters::EMPTY_DIR_SOURCE;
use crate::oci_registry::{
    decode_hex, encode_hex, OciPullPolicy, OciRegistryClient, RealPulledOciImage,
};

/// Subset of `fabric_node::daemon::DaemonControlReq` matching its exact CBOR variant indices.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Encode)]
enum WireReq {
    #[n(0)]
    Status,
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
    #[n(17)]
    VmBootInteractive {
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
        #[n(6)]
        workspace_dir: Option<String>,
        #[n(7)]
        enable_rosetta: bool,
        /// `fabricd` derives the address of the microVM from it, and gives none to a microVM without a name.
        #[n(8)]
        vm_name: String,
        #[n(13)]
        network_namespace: Option<String>,
    },
    #[n(18)]
    VmExec {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        argv: Vec<String>,
        #[n(2)]
        cwd: Option<String>,
        #[n(3)]
        env: Vec<(String, String)>,
        #[cbor(n(4), with = "minicbor::bytes")]
        stdin: Vec<u8>,
        #[n(5)]
        exec_id: GuestExecId,
        #[n(6)]
        process: ProcessAttributes,
    },
    #[n(19)]
    VmShell {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        argv: Vec<String>,
        #[n(2)]
        cwd: Option<String>,
        #[n(3)]
        tty: Option<bool>,
        #[n(4)]
        rows: Option<u16>,
        #[n(5)]
        cols: Option<u16>,
        #[n(6)]
        env: Vec<(String, String)>,
        #[n(7)]
        exec_id: GuestExecId,
        #[n(8)]
        process: ProcessAttributes,
        #[n(9)]
        root: Option<String>,
        /// `fabricd` refuses a request with this and `join_pid_namespace`.
        #[n(10)]
        pid_namespace: Option<bool>,
        #[n(11)]
        join_pid_namespace: Option<GuestExecId>,
    },
    #[n(36)]
    VmSignal {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        exec_id: GuestExecId,
        #[n(2)]
        signal: u32,
        #[n(3)]
        all: bool,
    },
    #[n(38)]
    VmReplaceSecrets {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        secrets: Vec<SecretFileWire>,
    },
    #[n(39)]
    VmAttachBind {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        source: String,
        #[n(2)]
        target: String,
        #[n(3)]
        read_only: bool,
        /// Where the files of the container are in the guest, unless it has those of the guest itself.
        #[n(4)]
        root: Option<String>,
    },
    #[n(40)]
    VmPublishPort {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        host_port: u16,
        #[n(2)]
        guest_port: u16,
        #[n(3)]
        scope: LoopbackScopeWire,
    },
    /// Undoes the last `VmAttachBind` with this target and root.
    #[n(57)]
    VmDetachBind {
        #[n(0)]
        vm_id_hex: String,
        #[n(1)]
        target: String,
        #[n(2)]
        root: Option<String>,
    },
}

/// Wire mirror of `fabric_schema::guest_rpc::SecretFile`. Its `Debug` form does not have the value.
#[derive(Clone, Encode)]
#[cbor(map)]
struct SecretFileWire {
    #[n(0)]
    name: String,
    #[cbor(n(1), with = "minicbor::bytes")]
    value: Vec<u8>,
}

impl std::fmt::Debug for SecretFileWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretFileWire")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Wire mirror of `LoopbackScope`.
#[derive(Debug, Clone, Copy, Encode)]
#[cbor(index_only)]
enum LoopbackScopeWire {
    #[n(0)]
    Isolated,
    #[n(1)]
    MeshShared,
}

impl From<LoopbackScope> for LoopbackScopeWire {
    fn from(scope: LoopbackScope) -> Self {
        match scope {
            LoopbackScope::Isolated => Self::Isolated,
            LoopbackScope::MeshShared => Self::MeshShared,
        }
    }
}

/// `VmReplaceSecrets`.
const VM_SECRETS: &str = "vm_secrets";
/// `VmAttachBind`.
const VM_BINDS: &str = "vm_binds";
/// `VmDetachBind`, and binds below the `/dev` of a container that has its own files.
const VM_UNBIND: &str = "vm_unbind";
/// `network_namespace` of `VmBootInteractive`.
const VM_NETWORK_NAMESPACE: &str = "vm_network_namespace";
/// `VmPublishPort`.
const VM_PUBLISH: &str = "vm_publish";

/// The names of what this runtime sends to run a pod that an older `fabricd` would skip: the state of a process, `VmSignal` with the ids it takes, and the root and PID namespace of a command.
const NEEDED: [&str; 5] = [
    "process_state",
    "vm_signal",
    "exec_root",
    "pid_namespace",
    "join_pid_namespace",
];

/// The part of `fabric_node::daemon::DaemonStatusReport` this runtime reads.
#[derive(Debug, Clone, Decode)]
#[cbor(map)]
struct StatusWire {
    #[n(2)]
    host_id_hex: String,
    /// Absent from a daemon older than the list.
    #[n(17)]
    capabilities: Option<Vec<String>>,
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
    /// The address of the microVM in the fabric, if it has a name.
    #[n(15)]
    pub wg_vip: Option<String>,
}

/// Subset of `fabric_node::daemon::DaemonControlResp` matching its exact CBOR variant indices.
#[derive(Debug, Clone, Decode)]
enum WireResp {
    #[n(0)]
    Status(#[n(0)] StatusWire),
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
    #[n(18)]
    GuestExec {
        #[n(0)]
        exit_code: i32,
        #[cbor(n(1), with = "minicbor::bytes")]
        stdout: Vec<u8>,
        #[cbor(n(2), with = "minicbor::bytes")]
        stderr: Vec<u8>,
    },
    #[n(19)]
    StreamReady,
    /// Its other field has the peers that offer the port only once they are reached.
    #[n(32)]
    VmPortPublished {
        #[n(0)]
        host_port: u16,
    },
}

/// A microVM this runtime booted, and the initramfs file written for it.
#[derive(Debug)]
struct LiveVm {
    vm_id_hex: String,
    /// None for the microVM of a container command that `VmBoot` started, which has no name.
    wg_vip: Option<Ipv6Addr>,
    initrd_path: PathBuf,
    /// Directories of this host that hold its `emptyDir` volumes.
    empty_dirs: Vec<PathBuf>,
    /// The ports published for a container command, with those the host chose.
    ports: Vec<PublishedPort>,
}

/// The microVMs by container or pod id, and the processes started in them that no one has taken yet.
#[derive(Debug, Default)]
struct LiveState {
    vms: BTreeMap<String, LiveVm>,
    /// Pod ids whose microVM is on its way up.
    booting: BTreeSet<String>,
    execs: BTreeMap<[u8; 16], (String, ExecProcess)>,
    exec_seq: u64,
}

/// A file or directory of the host of `fabricd` that a container has at a path of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBind {
    pub source: PathBuf,
    pub target: String,
    pub read_only: bool,
}

/// A TCP port of a container that its host offers on the loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedPort {
    /// The port of the host, or 0 for a free one.
    pub host_port: u16,
    pub guest_port: u16,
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
        }
    }
}

/// Real microVM-backed [`ContainerRuntime`] communicating with `fabricd.sock`.
#[derive(Debug)]
pub struct FabricDaemonRuntime {
    cfg: FabricDaemonConfig,
    oci: OciRegistryClient,
    image_cache: Mutex<BTreeMap<String, RealPulledOciImage>>,
    live: Mutex<LiveState>,
    /// Tells the exec ids of this instance from those of another one for the same pod.
    started_at: SystemTime,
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
            live: Mutex::new(LiveState::default()),
            started_at: SystemTime::now(),
            snap_seq: Mutex::new(1),
        }
    }

    pub fn config(&self) -> &FabricDaemonConfig {
        &self.cfg
    }

    async fn connect(&self) -> FabricResult<UnixStream> {
        UnixStream::connect(&self.cfg.daemon_socket)
            .await
            .map_err(|e| {
                FabricError::Transport(format!(
                    "connect fabricd socket '{}': {e}",
                    self.cfg.daemon_socket.display()
                ))
            })
    }

    async fn rpc(&self, req: &WireReq) -> FabricResult<WireResp> {
        let mut stream = self.connect().await?;
        write_frame(&mut stream, req).await?;
        read_frame(&mut stream).await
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
    /// `fabricd`, capturing stdout, stderr, and exit code.
    ///
    /// The guest writes them to its serial console, and has to end in time. With `binds` or `ports` it runs under the guest agent instead, for as long as it takes, because the microVM can only be given those once it runs.
    ///
    /// The microVM stops with the command. If it does not, that is only written to standard error, and [`Self::stop_container_vm`] tries again.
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
            binds,
            ports,
        } = req;
        let (kernel, guest_init_bin) = self.boot_files()?;

        let pulled = self
            .pull_and_cache(&image_ref, target_arch.as_deref())
            .await?;

        let argv = arguments(
            entrypoint_override,
            cmd_override.unwrap_or_default(),
            &pulled.config.entrypoint,
            &pulled.config.cmd,
        );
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
        if !binds.is_empty() || !ports.is_empty() {
            let initrd = build_oci_initramfs(&pulled.layer_blobs, &guest_init_bin, None)?;
            self.boot_pod(&container_id, kernel, &initrd, None, None)
                .await?;
            let output = self.run_in(&container_id, spec, &binds, &ports).await;
            self.stop_after_run(&container_id).await;
            return output;
        }
        let initrd_bytes = build_oci_initramfs(&pulled.layer_blobs, &guest_init_bin, Some(&spec))?;

        let initrd_path = self.write_initrd(&container_id, &initrd_bytes)?;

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
        self.live.lock().await.vms.insert(
            container_id.clone(),
            LiveVm {
                vm_id_hex: vm_id_hex.clone(),
                wg_vip: None,
                initrd_path,
                empty_dirs: Vec::new(),
                ports: Vec::new(),
            },
        );

        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let wait_res = self
            .rpc(&WireReq::VmWait {
                vm_id_hex,
                timeout_ms,
            })
            .await;

        self.stop_after_run(&container_id).await;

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

    /// Stop the microVM of a command that has ended, whose result is worth more than whether this works.
    async fn stop_after_run(&self, container_id: &str) {
        if let Err(e) = self.stop_container_vm(container_id).await {
            eprintln!("the microVM of container '{container_id}' still runs: {e}");
        }
    }

    /// Give the running pod `pod_id` what `binds` and `ports` name, then run `spec` in it to its end.
    async fn run_in(
        &self,
        pod_id: &str,
        spec: GuestRunSpec,
        binds: &[HostBind],
        ports: &[PublishedPort],
    ) -> FabricResult<GuestRunOutput> {
        for bind in binds {
            self.attach_bind(pod_id, bind, None).await?;
        }
        for port in ports {
            let host_port = self.publish(pod_id, *port, LoopbackScope::Isolated).await?;
            if let Some(vm) = self.live.lock().await.vms.get_mut(pod_id) {
                vm.ports.push(PublishedPort { host_port, ..*port });
            }
        }
        let command = GuestCommand {
            argv: spec.argv,
            env: spec.env,
            cwd: spec.cwd,
            root: None,
            process: ProcessAttributes::default(),
        };
        let (_, session) = self
            .open_shell(pod_id, command, PidNamespace::Own, None)
            .await?;
        let (mut input, mut events) = session.split();
        // Fails when the process has already ended, which its output reports.
        let _ = input.close().await;
        let mut output = GuestRunOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_code: None,
        };
        while output.exit_code.is_none() {
            match events.next().await? {
                ExecEvent::Stdout(data) => output.stdout.extend(data),
                ExecEvent::Stderr(data) => output.stderr.extend(data),
                ExecEvent::Exit(code) => output.exit_code = Some(code),
            }
        }
        Ok(output)
    }

    /// Boot a pod on a root filesystem that is already unpacked, instead of on an image this runtime pulled.
    ///
    /// The guest has the directory `shared` of the host as `/workspace`, and with `network`, the path of a network namespace of the host, it takes the place of that on its network. Fails with `Unsupported` if `fabricd` cannot do that.
    pub async fn create_pod_from_rootfs(
        &self,
        pod_id: &str,
        rootfs: Rootfs,
        shared: Option<&Path>,
        network: Option<&Path>,
    ) -> FabricResult<RuntimeHandle> {
        let (kernel, guest_init_bin) = self.boot_files()?;
        let initrd = rootfs.into_initramfs(&guest_init_bin, None)?;
        self.boot_pod(pod_id, kernel, &initrd, shared, network)
            .await
    }

    /// Stop the microVM of a container or pod and drop what was started in it. Does nothing when there is none, and leaves it to be stopped again when `fabricd` could not.
    pub async fn stop_container_vm(&self, container_id: &str) -> FabricResult<()> {
        let vm = {
            let mut live = self.live.lock().await;
            live.execs.retain(|_, (pod_id, _)| pod_id != container_id);
            live.vms.remove(container_id)
        };
        let Some(vm) = vm else {
            return Ok(());
        };
        if let Err(e) = self.vm_stop(&vm.vm_id_hex).await {
            let vms = self.list_vms().await;
            let is_gone =
                vms.is_ok_and(|vms| vms.iter().all(|other| other.vm_id_hex != vm.vm_id_hex));
            if is_gone {
                return Self::remove_files_of(&vm);
            }
            self.live
                .lock()
                .await
                .vms
                .insert(container_id.to_string(), vm);
            return Err(e);
        }
        Self::remove_files_of(&vm)
    }

    fn remove_files_of(vm: &LiveVm) -> FabricResult<()> {
        for dir in &vm.empty_dirs {
            std::fs::remove_dir_all(dir).map_err(|e| {
                FabricError::Transport(format!("remove emptyDir '{}': {e}", dir.display()))
            })?;
        }
        std::fs::remove_file(&vm.initrd_path).map_err(|e| {
            FabricError::Transport(format!("remove initrd '{}': {e}", vm.initrd_path.display()))
        })
    }

    /// Stop a microVM by its id, whoever booted it. Does nothing when `fabricd` no longer has it.
    pub async fn stop_vm_by_id(&self, vm_id_hex: &str) -> FabricResult<()> {
        let vms = self.list_vms().await?;
        if vms.iter().any(|vm| vm.vm_id_hex == vm_id_hex) {
            self.vm_stop(vm_id_hex).await?;
        }
        Ok(())
    }

    async fn vm_stop(&self, vm_id_hex: &str) -> FabricResult<()> {
        let request = WireReq::VmStop {
            vm_id_hex: vm_id_hex.to_string(),
        };
        match self.rpc(&request).await? {
            WireResp::Ack => Ok(()),
            WireResp::Error { message } => {
                Err(FabricError::Transport(format!("fabricd VmStop: {message}")))
            }
            other => Err(FabricError::InvalidState(format!(
                "unexpected VmStop response: {other:?}"
            ))),
        }
    }

    /// Hand over a process started by `exec()`. Each one can be taken once, until its pod stops.
    pub async fn take_exec(&self, exec_id: [u8; 16]) -> Option<ExecProcess> {
        let (_, process) = self.live.lock().await.execs.remove(&exec_id)?;
        Some(process)
    }

    /// Start a process whose input and output are streamed, on a terminal when `terminal` is given. The id returned with its stream is what [`Self::signal_exec`] and [`PidNamespace::Of`] take.
    ///
    /// Fails when `pids` names a process that is not running.
    pub async fn open_shell(
        &self,
        pod_id: &str,
        command: GuestCommand,
        pids: PidNamespace,
        terminal: Option<TerminalSize>,
    ) -> FabricResult<([u8; 16], ExecSession)> {
        command.validate()?;
        let (pid_namespace, join_pid_namespace) = match pids {
            PidNamespace::Guest => (None, None),
            PidNamespace::Own => (Some(true), None),
            PidNamespace::Of(exec_id) => (None, Some(GuestExecId(exec_id))),
        };
        let exec_id = self.next_exec_id(pod_id).await?;
        let request = WireReq::VmShell {
            vm_id_hex: self.vm_of(pod_id).await?,
            argv: command.argv,
            cwd: Some(command.cwd),
            tty: Some(terminal.is_some()),
            rows: terminal.map(|t| t.rows),
            cols: terminal.map(|t| t.cols),
            env: command.env,
            exec_id: GuestExecId(exec_id),
            process: command.process,
            root: command.root,
            pid_namespace,
            join_pid_namespace,
        };
        let mut stream = self.connect().await?;
        write_frame(&mut stream, &request).await?;
        match read_frame(&mut stream).await? {
            WireResp::StreamReady => Ok((exec_id, ExecSession::new(stream))),
            WireResp::Error { message } => Err(FabricError::Transport(format!(
                "fabricd VmShell: {message}"
            ))),
            other => Err(FabricError::InvalidState(format!(
                "unexpected VmShell response: {other:?}"
            ))),
        }
    }

    /// Send a Linux signal to a process of a pod, or with `all` to its whole process group.
    ///
    /// Fails with `InvalidState` when the guest refuses it, which it does until it has started the process and again once the process has ended.
    pub async fn signal_exec(
        &self,
        pod_id: &str,
        exec_id: [u8; 16],
        signal: u32,
        all: bool,
    ) -> FabricResult<()> {
        let request = WireReq::VmSignal {
            vm_id_hex: self.vm_of(pod_id).await?,
            exec_id: GuestExecId(exec_id),
            signal,
            all,
        };
        match self.rpc(&request).await? {
            WireResp::Ack => Ok(()),
            WireResp::Error { message } => Err(FabricError::InvalidState(format!(
                "fabricd VmSignal: {message}"
            ))),
            other => Err(FabricError::InvalidState(format!(
                "unexpected VmSignal response: {other:?}"
            ))),
        }
    }

    async fn status(&self) -> FabricResult<StatusWire> {
        match self.rpc(&WireReq::Status).await? {
            WireResp::Status(status) => Ok(status),
            WireResp::Error { message } => {
                Err(FabricError::Transport(format!("fabricd Status: {message}")))
            }
            other => Err(FabricError::InvalidState(format!(
                "unexpected Status response: {other:?}"
            ))),
        }
    }

    /// The host that `fabricd` runs on.
    async fn host_id(&self) -> FabricResult<HostId> {
        let hex = self.status().await?.host_id_hex;
        decode_hex(&hex)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(HostId)
            .ok_or_else(|| {
                FabricError::InvalidState(format!("fabricd has the host id '{hex}', which is none"))
            })
    }

    /// Fail with `Unsupported` unless `fabricd` reports everything in `needed`. It skips a field it does not know, and without [`NEEDED`] would run a command as root, in another container's files or among its processes.
    async fn require_capabilities(&self, needed: &[&str]) -> FabricResult<()> {
        let known = self.status().await?.capabilities.unwrap_or_default();
        match needed.iter().find(|name| !known.iter().any(|k| k == *name)) {
            Some(name) => Err(FabricError::Unsupported(format!(
                "this fabricd does not report the capability '{name}'"
            ))),
            None => Ok(()),
        }
    }

    /// Offer the TCP port `guest_port` of a running pod as `host_port` of `127.0.0.1` of this host, or for 0 as a free one, or with `MeshShared` on every host of the fabric, until the pod ends. Returns the port of the host.
    pub async fn publish(
        &self,
        pod_id: &str,
        port: PublishedPort,
        scope: LoopbackScope,
    ) -> FabricResult<u16> {
        let request = WireReq::VmPublishPort {
            vm_id_hex: self.vm_of(pod_id).await?,
            host_port: port.host_port,
            guest_port: port.guest_port,
            scope: scope.into(),
        };
        self.require_capabilities(&[VM_PUBLISH]).await?;
        match self.rpc(&request).await? {
            WireResp::VmPortPublished { host_port } => Ok(host_port),
            WireResp::Error { message } => Err(FabricError::Transport(format!(
                "fabricd {VM_PUBLISH}: {message}"
            ))),
            other => Err(FabricError::InvalidState(format!(
                "unexpected {VM_PUBLISH} response: {other:?}"
            ))),
        }
    }

    /// Send a request that needs `capability` and that `fabricd` answers with nothing but whether it did it.
    async fn give(&self, capability: &str, request: &WireReq) -> FabricResult<()> {
        self.require_capabilities(&[capability]).await?;
        match self.rpc(request).await? {
            WireResp::Ack => Ok(()),
            WireResp::Error { message } => Err(FabricError::Transport(format!(
                "fabricd {capability}: {message}"
            ))),
            other => Err(FabricError::InvalidState(format!(
                "unexpected {capability} response: {other:?}"
            ))),
        }
    }

    /// Mount `bind` in a running pod, whose microVM stays on this host for as long as it has it. `root` is where the files of a container are in the guest, if that has its own.
    ///
    /// Fails with `Unsupported` for a container with a `root` if [`Self::detach_bind`] could not take it away again.
    pub async fn attach_bind(
        &self,
        pod_id: &str,
        bind: &HostBind,
        root: Option<&str>,
    ) -> FabricResult<()> {
        if root.is_some() {
            self.require_capabilities(&[VM_UNBIND]).await?;
        }
        let request = WireReq::VmAttachBind {
            vm_id_hex: self.vm_of(pod_id).await?,
            source: bind.source.display().to_string(),
            target: bind.target.clone(),
            read_only: bind.read_only,
            root: root.map(str::to_string),
        };
        self.give(VM_BINDS, &request).await
    }

    /// Take away what [`Self::attach_bind`] mounted last at `target` in `root`.
    pub async fn detach_bind(
        &self,
        pod_id: &str,
        target: &str,
        root: Option<&str>,
    ) -> FabricResult<()> {
        let request = WireReq::VmDetachBind {
            vm_id_hex: self.vm_of(pod_id).await?,
            target: target.to_string(),
            root: root.map(str::to_string),
        };
        self.give(VM_UNBIND, &request).await
    }

    /// Make a directory of this host for an `emptyDir` of a running pod. It is removed once the pod has stopped.
    async fn empty_dir(&self, pod_id: &str) -> FabricResult<PathBuf> {
        let mut live = self.live.lock().await;
        let vm = live
            .vms
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("no live microVM for '{pod_id}'")))?;
        let name = format!("emptydir-{}-{}", vm.vm_id_hex, vm.empty_dirs.len());
        let dir = self.cfg.work_dir.join(name);
        let volume = dir.join("volume");
        let failed = |e: std::io::Error| {
            FabricError::Transport(format!("make emptyDir '{}': {e}", volume.display()))
        };
        // Any user of the pod may write to the volume, and no other user of the host gets past its parent.
        let private = std::fs::DirBuilder::new().mode(0o700).create(&dir);
        private.map_err(failed)?;
        vm.empty_dirs.push(dir);
        std::fs::create_dir(&volume).map_err(failed)?;
        // Unlike the mode of a new directory, this is not cut down by the umask.
        std::fs::set_permissions(&volume, std::fs::Permissions::from_mode(0o777))
            .map_err(failed)?;
        Ok(volume)
    }

    /// The id `fabricd` gave the microVM of a pod.
    pub async fn vm_of(&self, pod_id: &str) -> FabricResult<String> {
        self.live
            .lock()
            .await
            .vms
            .get(pod_id)
            .map(|vm| vm.vm_id_hex.clone())
            .ok_or_else(|| FabricError::NotFound(format!("no live microVM for '{pod_id}'")))
    }

    /// When this instance started, which tells it from another one.
    fn instance(&self) -> FabricResult<[u8; 16]> {
        self.started_at
            .duration_since(UNIX_EPOCH)
            .map(|since| since.as_nanos().to_le_bytes())
            .map_err(|e| FabricError::InvalidState(format!("the clock is before 1970: {e}")))
    }

    /// The name of the microVM of `pod_id`. Container ids such as `fabric-ctr-0001` repeat on every host and after a restart, and `fabricd` refuses a second microVM of one name and would give both one address, so the host and this instance are part of it.
    fn vm_name(&self, host: HostId, pod_id: &str) -> FabricResult<String> {
        let session = [&self.instance()?[..], pod_id.as_bytes()].concat();
        Ok(encode_hex(&derive_entity_id(&host.0, &session)?.0))
    }

    /// An id for a new process of a pod, which no other process has.
    async fn next_exec_id(&self, pod_id: &str) -> FabricResult<[u8; 16]> {
        let instance = self.instance()?;
        let mut live = self.live.lock().await;
        live.exec_seq += 1;
        let digest = blake3::Hasher::new()
            .update(b"ocishim/exec-id/v1")
            .update(&instance)
            .update(&live.exec_seq.to_le_bytes())
            .update(pod_id.as_bytes())
            .finalize();
        let mut exec_id = [0; 16];
        exec_id.copy_from_slice(&digest.as_bytes()[..16]);
        Ok(exec_id)
    }

    /// Keep `process` for [`Self::take_exec`], unless its pod stopped while it was starting.
    async fn keep_exec(
        &self,
        pod_id: &str,
        exec_id: [u8; 16],
        process: ExecProcess,
    ) -> FabricResult<()> {
        let mut live = self.live.lock().await;
        if !live.vms.contains_key(pod_id) {
            return Err(FabricError::NotFound(format!(
                "pod '{pod_id}' stopped during the exec"
            )));
        }
        live.execs.insert(exec_id, (pod_id.to_string(), process));
        Ok(())
    }

    /// Write an initramfs to a new file in the work directory.
    fn write_initrd(&self, id: &str, bytes: &[u8]) -> FabricResult<PathBuf> {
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
        let safe_id: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let path = self
            .cfg
            .work_dir
            .join(format!("initrd-{safe_id}-{nonce}.cpio"));
        std::fs::write(&path, bytes).map_err(|e| {
            FabricError::Transport(format!("write initrd '{}': {e}", path.display()))
        })?;
        Ok(path)
    }

    /// Boot an interactive microVM on `initrd` and keep that file for as long as the microVM lives. Returns its address too.
    async fn boot_vm(
        &self,
        pod_id: &str,
        host: HostId,
        kernel: &Path,
        initrd: &[u8],
        shared: Option<&Path>,
        network: Option<&Path>,
    ) -> FabricResult<(LiveVm, Ipv6Addr)> {
        let mut needed = NEEDED.to_vec();
        needed.extend(network.map(|_| VM_NETWORK_NAMESPACE));
        self.require_capabilities(&needed).await?;
        let vm_name = self.vm_name(host, pod_id)?;
        let initrd_path = self.write_initrd(pod_id, initrd)?;
        let booted = match self
            .rpc(&WireReq::VmBootInteractive {
                kernel_path: kernel.display().to_string(),
                initrd_path: Some(initrd_path.display().to_string()),
                // fabricd adds the console of the runtime it picks and the guest agent's mode.
                cmdline: "panic=-1".into(),
                vcpus: self.cfg.vcpus,
                memory_bytes: self.cfg.memory_bytes + unpacking_bytes(initrd),
                runtime_id: Some(self.cfg.runtime_id.clone()),
                workspace_dir: shared.map(|dir| dir.display().to_string()),
                enable_rosetta: false,
                vm_name,
                network_namespace: network.map(|path| path.display().to_string()),
            })
            .await
        {
            Ok(WireResp::VmInfo(info)) => match address_of(&info) {
                Ok(wg_vip) => Ok((info.vm_id_hex, wg_vip)),
                Err(e) => Err(self.vm_stop(&info.vm_id_hex).await.err().unwrap_or(e)),
            },
            Ok(WireResp::Error { message }) => Err(FabricError::Transport(format!(
                "fabricd VmBootInteractive: {message}"
            ))),
            Ok(other) => Err(FabricError::InvalidState(format!(
                "unexpected VmBootInteractive response: {other:?}"
            ))),
            Err(e) => Err(e),
        };
        match booted {
            Ok((vm_id_hex, wg_vip)) => {
                let vm = LiveVm {
                    vm_id_hex,
                    wg_vip: Some(wg_vip),
                    initrd_path,
                    empty_dirs: Vec::new(),
                    ports: Vec::new(),
                };
                Ok((vm, wg_vip))
            }
            Err(e) => {
                let _ = std::fs::remove_file(&initrd_path);
                Err(e)
            }
        }
    }

    /// Boot `initrd` as the pod `pod_id`, with the guest agent that `exec()` needs.
    async fn boot_pod(
        &self,
        pod_id: &str,
        kernel: &Path,
        initrd: &[u8],
        shared: Option<&Path>,
        network: Option<&Path>,
    ) -> FabricResult<RuntimeHandle> {
        let host_id = self.host_id().await?;
        let runtime_id = RuntimeId::new(&self.cfg.runtime_id)?;
        {
            let mut live = self.live.lock().await;
            if live.vms.contains_key(pod_id) || !live.booting.insert(pod_id.to_string()) {
                return Err(FabricError::InvalidState(format!(
                    "pod '{pod_id}' already has a microVM"
                )));
            }
        }
        let booted = self
            .boot_vm(pod_id, host_id, kernel, initrd, shared, network)
            .await;
        let wg_vip = {
            let mut live = self.live.lock().await;
            live.booting.remove(pod_id);
            let (vm, wg_vip) = booted?;
            live.vms.insert(pod_id.to_string(), vm);
            wg_vip
        };
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&blake3::hash(pod_id.as_bytes()).as_bytes()[0..16]);
        Ok(RuntimeHandle {
            session_id,
            host_id,
            runtime_id,
            wg_vip,
        })
    }

    /// The kernel and the guest init binary microVMs boot with.
    fn boot_files(&self) -> FabricResult<(&Path, Vec<u8>)> {
        let kernel = self.cfg.kernel_path.as_deref().ok_or_else(|| {
            FabricError::Unsupported(
                "kernel_path (FABRIC_KERNEL_PATH / --kernel) is required to boot microVMs".into(),
            )
        })?;
        let guest_init = self.cfg.guest_init_path.as_deref().ok_or_else(|| {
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
        Ok((kernel, guest_init_bin))
    }
}

/// The address that `fabricd` gave a microVM that it was given a name for.
fn address_of(info: &DaemonVmInfoWire) -> FabricResult<Ipv6Addr> {
    let wg_vip = info.wg_vip.as_deref().ok_or_else(|| {
        FabricError::InvalidState("fabricd booted a microVM without a wg_vip".into())
    })?;
    wg_vip.parse().map_err(|e| {
        FabricError::InvalidState(format!("fabricd returned the wg_vip '{wg_vip}': {e}"))
    })
}

/// The memory a guest needs, besides what it runs in, to start from `initrd`: while it unpacks one it holds the archive and the files, and the files stay.
fn unpacking_bytes(initrd: &[u8]) -> u64 {
    // Guest memory is backed by huge pages of this size on both architectures.
    const PAGE: usize = 2 << 20;
    (2 * initrd.len().next_multiple_of(PAGE)) as u64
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
    /// How long a command without `binds` and `ports` may run.
    pub timeout: Duration,
    pub binds: Vec<HostBind>,
    pub ports: Vec<PublishedPort>,
}

/// What a container runs, by the rules of Docker: an entrypoint of its own takes the place of both `Entrypoint` and `Cmd` of the image, and one that is a single empty string stands for none.
fn arguments(
    entrypoint: Option<Vec<String>>,
    cmd: Vec<String>,
    image_entrypoint: &[String],
    image_cmd: &[String],
) -> Vec<String> {
    let has_own = entrypoint.as_ref().is_some_and(|own| !own.is_empty());
    let cmd = if has_own || !cmd.is_empty() {
        cmd
    } else {
        image_cmd.to_vec()
    };
    let entrypoint = entrypoint.unwrap_or_else(|| image_entrypoint.to_vec());
    if entrypoint == [""] {
        cmd
    } else {
        [entrypoint, cmd].concat()
    }
}

/// Optional live command runner attached to [`crate::DockerSockServer`] so real `docker run`
/// executes commands inside a microVM rather than silently returning 204.
#[async_trait]
pub trait LiveContainerRunner: Send + Sync {
    async fn pull_image(&self, image_ref: &str, arch: Option<&str>) -> FabricResult<String>;
    async fn run_command(&self, req: RunCommandSpec) -> FabricResult<GuestRunOutput>;
    async fn stop_vm(&self, container_id: &str) -> FabricResult<()>;
    /// The ports of a running container that the host offers, with those it chose itself.
    async fn published_ports(&self, container_id: &str) -> Vec<PublishedPort>;
    /// The address in the fabric of the microVM of a running container, if it has one.
    async fn wg_vip(&self, container_id: &str) -> Option<Ipv6Addr>;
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

    async fn published_ports(&self, container_id: &str) -> Vec<PublishedPort> {
        let live = self.live.lock().await;
        live.vms
            .get(container_id)
            .map_or_else(Vec::new, |vm| vm.ports.clone())
    }

    async fn wg_vip(&self, container_id: &str) -> Option<Ipv6Addr> {
        let live = self.live.lock().await;
        live.vms.get(container_id).and_then(|vm| vm.wg_vip)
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
        let (kernel, guest_init_bin) = self.boot_files()?;
        let layers = self
            .image_cache
            .lock()
            .await
            .values()
            .find(|img| img.artifact.artifact_root.root_hash == image.root_hash)
            .map(|img| img.layer_blobs.clone())
            .ok_or_else(|| {
                FabricError::NotFound(format!(
                    "the image for pod '{pod_id}' was not resolved by this runtime, so its layers are not here"
                ))
            })?;
        let initrd = build_oci_initramfs(&layers, &guest_init_bin, None)?;
        self.boot_pod(pod_id, kernel, &initrd, None, None).await
    }

    /// Start a process in a running pod.
    ///
    /// A command with no input runs to its end before this returns; one with a terminal or live input is returned while it runs. Either way [`Self::take_exec`] hands the process over.
    ///
    /// The process gets the user, groups, umask, signal state and limits of `spec`. Capabilities are only taken away, so a user other than root has none.
    async fn exec(&self, pod_id: &str, spec: ExecSpec) -> FabricResult<ExecProcessHandle> {
        let route = route(&spec)?;
        let remote_host_id = self.host_id().await?;
        let command = GuestCommand {
            env: environment(&spec),
            process: spec.process_attributes(),
            argv: spec.argv,
            cwd: spec.cwd,
            root: None,
        };
        let (exec_id, process) = match route {
            ExecRoute::Collect => {
                command.validate()?;
                let exec_id = self.next_exec_id(pod_id).await?;
                let request = WireReq::VmExec {
                    vm_id_hex: self.vm_of(pod_id).await?,
                    argv: command.argv,
                    cwd: Some(command.cwd),
                    env: command.env,
                    stdin: Vec::new(),
                    exec_id: GuestExecId(exec_id),
                    process: command.process,
                };
                let process = match self.rpc(&request).await? {
                    WireResp::GuestExec {
                        exit_code,
                        stdout,
                        stderr,
                    } => ExecProcess::Finished(ExecOutput {
                        exit_code,
                        stdout,
                        stderr,
                    }),
                    WireResp::Error { message } => {
                        return Err(FabricError::Transport(format!("fabricd VmExec: {message}")))
                    }
                    other => {
                        return Err(FabricError::InvalidState(format!(
                            "unexpected VmExec response: {other:?}"
                        )))
                    }
                };
                (exec_id, process)
            }
            ExecRoute::Stream(terminal) => {
                let (exec_id, session) = self
                    .open_shell(pod_id, command, PidNamespace::Guest, terminal)
                    .await?;
                (exec_id, ExecProcess::Running(session))
            }
        };
        self.keep_exec(pod_id, exec_id, process).await?;
        Ok(ExecProcessHandle {
            exec_id,
            remote_host_id,
            cutthrough_upgraded: false,
        })
    }

    /// Mount `src`, an absolute path of the host of `fabricd` or [`EMPTY_DIR_SOURCE`], at `dst` in a running pod, which can write to it. The pod stays on this host from then on.
    async fn attach_bind_mount(&self, pod_id: &str, src: &str, dst: &str) -> FabricResult<()> {
        let bind = HostBind {
            source: if src == EMPTY_DIR_SOURCE {
                self.empty_dir(pod_id).await?
            } else {
                src.into()
            },
            target: dst.to_string(),
            read_only: false,
        };
        self.attach_bind(pod_id, &bind, None).await
    }

    /// Offer `port` of a running pod on the same port of `127.0.0.1` of this host, or with `MeshShared` of every host of the fabric, until the pod ends. A host that `fabricd` cannot reach offers it once it can.
    async fn publish_port(
        &self,
        pod_id: &str,
        port: u16,
        scope: LoopbackScope,
    ) -> FabricResult<()> {
        let port = PublishedPort {
            host_port: port,
            guest_port: port,
        };
        self.publish(pod_id, port, scope).await.map(drop)
    }

    /// Replace all secrets of a running pod with `secrets`. Its programs read each as the file of that name in `/run/fabric/secrets`, a `tmpfs` that is never swapped, and see the old set or the new one, never a mix.
    async fn update_pod_secrets(
        &self,
        pod_id: &str,
        secrets: BTreeMap<String, Vec<u8>>,
    ) -> FabricResult<()> {
        let request = WireReq::VmReplaceSecrets {
            vm_id_hex: self.vm_of(pod_id).await?,
            secrets: secrets
                .into_iter()
                .map(|(name, value)| SecretFileWire { name, value })
                .collect(),
        };
        self.give(VM_SECRETS, &request).await
    }

    async fn commit_merkle(&self, pod_id: &str) -> FabricResult<Digest32> {
        let vm_id_hex = self.vm_of(pod_id).await?;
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
        self.oci
            .pull_stack_bundle(bundle_ref, self.cfg.registry_endpoint.as_deref())
            .await?
            .into_stack_release()
    }
}

#[cfg(test)]
mod argument_tests {
    use super::arguments;

    #[test]
    fn an_entrypoint_of_its_own_replaces_the_command_of_the_image() {
        let words = |text: &str| text.split_whitespace().map(String::from).collect();
        let run = |entrypoint: Option<Vec<String>>, cmd: &str| {
            let cmd: Vec<String> = words(cmd);
            arguments(entrypoint, cmd, &["/init".into()], &["serve".into()]).join(" ")
        };
        assert_eq!(run(None, ""), "/init serve");
        assert_eq!(run(None, "check --all"), "/init check --all");
        assert_eq!(run(Some(words("/bin/sh -e")), ""), "/bin/sh -e");
        assert_eq!(run(Some(words("/bin/sh")), "-c true"), "/bin/sh -c true");
        assert_eq!(run(Some(vec![String::new()]), "ls"), "ls");
        assert_eq!(run(Some(Vec::new()), ""), "serve");
    }
}
