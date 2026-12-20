//! macOS `~/.fabric/docker.sock` (`DOCKER_HOST`) drop-in & cross-arch fleet build router.
//!
//! Routes Docker/BuildKit build and container requests:
//! - On macOS (`darwin/arm64`): `linux/arm64` -> local `core.vz`, `linux/amd64` -> local `core.vz`
//!   with Rosetta 2 (`VZLinuxRosettaDirectoryShare`) or transparent remote offload to a Linux
//!   `x86_64` fleet `fabricd` peer.
//! - Confidential requests (`confidential == true`): NEVER scheduled on macOS (`core.vz` lacks
//!   hardware SEV-SNP/TDX/CCA); routed strictly to a Linux CVM-capable fleet peer.

use std::path::PathBuf;

use fabric_schema::identity::HostId;
use fabric_schema::runtime::RuntimeId;
use fabric_traits::{FabricError, FabricResult};
use serde::{Deserialize, Serialize};

/// Requested OCI container/build target platform (`os/arch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerTargetPlatform {
    pub os: String,
    pub arch: String,
}

impl DockerTargetPlatform {
    pub fn parse(raw: &str) -> FabricResult<Self> {
        let trimmed = raw.trim();
        let (os, arch) = trimmed.split_once('/').ok_or_else(|| {
            FabricError::InvalidState(format!(
                "invalid OCI platform '{trimmed}', expected os/arch"
            ))
        })?;
        let norm_arch = match arch {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => other,
        };
        Ok(Self {
            os: os.to_ascii_lowercase(),
            arch: norm_arch.to_ascii_lowercase(),
        })
    }
}

/// Remote Linux fleet host reachable via `fabricd` for transparent cross-arch or CVM offload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFleetPeer {
    pub host_id: HostId,
    pub peer_name: String,
    pub rpc_addr: String,
    pub arch: String,
    pub confidential_tee: bool,
}

/// Local host runtime capabilities probed for Docker socket routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRuntimeCapabilities {
    pub host_os: String,
    pub host_arch: String,
    pub has_core_vz: bool,
    pub has_rosetta2: bool,
    pub has_linux_kvm: bool,
    pub local_confidential_tee: bool,
    pub prefer_remote_amd64_offload: bool,
    pub remote_linux_peers: Vec<RemoteFleetPeer>,
}

impl HostRuntimeCapabilities {
    /// Detect defaults for the currently compiling host target.
    pub fn detect_local() -> Self {
        let host_os = std::env::consts::OS.to_string();
        let host_arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            other => other,
        }
        .to_string();
        let is_macos = host_os == "macos";
        Self {
            host_os,
            host_arch,
            has_core_vz: is_macos,
            has_rosetta2: is_macos
                && std::path::Path::new("/Library/Apple/usr/libexec/oah/libRosettaRuntime")
                    .exists(),
            has_linux_kvm: !is_macos && std::path::Path::new("/dev/kvm").exists(),
            local_confidential_tee: false,
            prefer_remote_amd64_offload: false,
            remote_linux_peers: Vec::new(),
        }
    }
}

/// Selected execution route for a `docker run` or `docker build` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DockerExecutionRoute {
    LocalCoreKvm {
        runtime_id: String,
        target_arch: String,
    },
    LocalCoreVz {
        runtime_id: String,
        target_arch: String,
        rosetta2_enabled: bool,
    },
    RemoteLinuxFleetOffload {
        peer_name: String,
        rpc_addr: String,
        host_id: HostId,
        target_arch: String,
        confidential_tee: bool,
    },
}

/// Resolve the default Fabric Docker-compatible Unix socket path.
///
/// Honors `DOCKER_HOST=unix://...` when set; otherwise uses `$HOME/.fabric/docker.sock` on macOS
/// and `/var/run/docker.sock` on Linux.
pub fn default_docker_socket_path() -> PathBuf {
    if let Ok(dh) = std::env::var("DOCKER_HOST") {
        if let Some(stripped) = dh.strip_prefix("unix://") {
            return PathBuf::from(stripped);
        }
    }
    default_docker_socket_for_os(
        std::env::consts::OS,
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

/// Deterministic helper for resolving default socket paths across OS targets.
pub fn default_docker_socket_for_os(os: &str, home_dir: Option<PathBuf>) -> PathBuf {
    if os == "macos" {
        home_dir
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join(".fabric")
            .join("docker.sock")
    } else {
        PathBuf::from("/var/run/docker.sock")
    }
}

/// Format the shell `DOCKER_HOST` export string for a given Unix socket path.
pub fn docker_host_env_value(sock_path: &std::path::Path) -> String {
    format!("unix://{}", sock_path.display())
}

/// Stateless router deciding local `core.vz`/`core.kvm` vs remote Linux fleet offload.
#[derive(Debug, Clone)]
pub struct DockerBuildRouter {
    caps: HostRuntimeCapabilities,
}

impl DockerBuildRouter {
    pub fn new(caps: HostRuntimeCapabilities) -> Self {
        Self { caps }
    }

    pub fn capabilities(&self) -> &HostRuntimeCapabilities {
        &self.caps
    }

    /// Select execution route for `platform` (defaults to `linux/<host_arch>`) and `confidential`.
    pub fn route(
        &self,
        platform: Option<&str>,
        confidential: bool,
    ) -> FabricResult<DockerExecutionRoute> {
        let target = match platform {
            Some(p) if !p.trim().is_empty() => DockerTargetPlatform::parse(p)?,
            _ => DockerTargetPlatform {
                os: "linux".into(),
                arch: self.caps.host_arch.clone(),
            },
        };

        if confidential {
            if self.caps.host_os == "linux"
                && self.caps.local_confidential_tee
                && self.caps.host_arch == target.arch
            {
                return Ok(DockerExecutionRoute::LocalCoreKvm {
                    runtime_id: RuntimeId::CORE_KVM.into(),
                    target_arch: target.arch,
                });
            }
            if let Some(peer) = self
                .caps
                .remote_linux_peers
                .iter()
                .find(|p| p.confidential_tee && p.arch == target.arch)
                .or_else(|| {
                    self.caps
                        .remote_linux_peers
                        .iter()
                        .find(|p| p.confidential_tee)
                })
            {
                return Ok(DockerExecutionRoute::RemoteLinuxFleetOffload {
                    peer_name: peer.peer_name.clone(),
                    rpc_addr: peer.rpc_addr.clone(),
                    host_id: peer.host_id,
                    target_arch: peer.arch.clone(),
                    confidential_tee: true,
                });
            }
            return Err(FabricError::Denied(format!(
                "confidential workload cannot run on '{}' and no Linux TEE fleet peer is available",
                self.caps.host_os
            )));
        }

        if self.caps.host_os == "macos" {
            if target.arch == "arm64" && self.caps.has_core_vz {
                return Ok(DockerExecutionRoute::LocalCoreVz {
                    runtime_id: RuntimeId::CORE_VZ.into(),
                    target_arch: "arm64".into(),
                    rosetta2_enabled: false,
                });
            }
            if target.arch == "amd64" {
                if self.caps.prefer_remote_amd64_offload {
                    if let Some(peer) = self
                        .caps
                        .remote_linux_peers
                        .iter()
                        .find(|p| p.arch == "amd64")
                    {
                        return Ok(DockerExecutionRoute::RemoteLinuxFleetOffload {
                            peer_name: peer.peer_name.clone(),
                            rpc_addr: peer.rpc_addr.clone(),
                            host_id: peer.host_id,
                            target_arch: "amd64".into(),
                            confidential_tee: false,
                        });
                    }
                }
                if self.caps.has_core_vz && self.caps.has_rosetta2 {
                    return Ok(DockerExecutionRoute::LocalCoreVz {
                        runtime_id: RuntimeId::CORE_VZ.into(),
                        target_arch: "amd64".into(),
                        rosetta2_enabled: true,
                    });
                }
                if let Some(peer) = self
                    .caps
                    .remote_linux_peers
                    .iter()
                    .find(|p| p.arch == "amd64")
                {
                    return Ok(DockerExecutionRoute::RemoteLinuxFleetOffload {
                        peer_name: peer.peer_name.clone(),
                        rpc_addr: peer.rpc_addr.clone(),
                        host_id: peer.host_id,
                        target_arch: "amd64".into(),
                        confidential_tee: false,
                    });
                }
            }
            if let Some(peer) = self
                .caps
                .remote_linux_peers
                .iter()
                .find(|p| p.arch == target.arch)
            {
                return Ok(DockerExecutionRoute::RemoteLinuxFleetOffload {
                    peer_name: peer.peer_name.clone(),
                    rpc_addr: peer.rpc_addr.clone(),
                    host_id: peer.host_id,
                    target_arch: peer.arch.clone(),
                    confidential_tee: false,
                });
            }
            return Err(FabricError::NotFound(format!(
                "no local core.vz/Rosetta or remote Linux peer supports platform '{}/{}'",
                target.os, target.arch
            )));
        }

        // Linux host path
        if self.caps.host_arch == target.arch {
            return Ok(DockerExecutionRoute::LocalCoreKvm {
                runtime_id: RuntimeId::CORE_KVM.into(),
                target_arch: target.arch,
            });
        }
        if let Some(peer) = self
            .caps
            .remote_linux_peers
            .iter()
            .find(|p| p.arch == target.arch)
        {
            return Ok(DockerExecutionRoute::RemoteLinuxFleetOffload {
                peer_name: peer.peer_name.clone(),
                rpc_addr: peer.rpc_addr.clone(),
                host_id: peer.host_id,
                target_arch: peer.arch.clone(),
                confidential_tee: false,
            });
        }
        Err(FabricError::NotFound(format!(
            "no host supports target architecture '{}'",
            target.arch
        )))
    }
}
