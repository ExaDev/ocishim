#![forbid(unsafe_code)]
//! `fabric-docker-proxy`: drop-in `/var/run/docker.sock` (Linux) & `~/.fabric/docker.sock` (macOS)
//! backed by `fabricd` (`core.kvm` / `core.vz` microVMs) — zero nested `dockerd` and zero
//! `InMemoryContainerRuntime`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use fabric_schema::identity::HostId;
use ocishim::{
    default_docker_socket_path, docker_host_env_value, ContainerdShimFabricV2, DockerBuildRouter,
    DockerSockServer, FabricDaemonConfig, FabricDaemonRuntime, HostRuntimeCapabilities,
    RemoteFleetPeer,
};

#[derive(Parser)]
#[command(
    name = "fabric-docker-proxy",
    about = "Fabric Docker Engine API Unix socket proxy backed by fabricd microVMs"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print the recommended DOCKER_HOST environment export for this host OS.
    PrintEnv {
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Serve HTTP/1.1 Docker Engine API over AF_UNIX backed by fabricd.sock.
    Serve {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(
            long,
            env = "FABRIC_DAEMON_SOCK",
            default_value = "/run/fabric/fabricd.sock"
        )]
        daemon_sock: PathBuf,
        #[arg(long, env = "FABRIC_KERNEL_PATH")]
        kernel: Option<PathBuf>,
        #[arg(long, env = "FABRIC_GUEST_INIT_BIN")]
        guest_init: Option<PathBuf>,
        #[arg(long)]
        runtime: Option<String>,
        #[arg(long)]
        work_dir: Option<PathBuf>,
        #[arg(long, env = "FABRIC_OCI_REGISTRY")]
        registry_endpoint: Option<String>,
        #[arg(long)]
        memory_bytes: Option<u64>,
        /// Optional Linux amd64 peer (`name=addr`) for transparent macOS cross-arch offload.
        #[arg(long)]
        remote_amd64_peer: Option<String>,
        #[arg(long)]
        prefer_remote_amd64: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::PrintEnv { socket } => {
            let path = socket.unwrap_or_else(default_docker_socket_path);
            println!("export DOCKER_HOST={}", docker_host_env_value(&path));
            ExitCode::SUCCESS
        }
        Cmd::Serve {
            socket,
            daemon_sock,
            kernel,
            guest_init,
            runtime,
            work_dir,
            registry_endpoint,
            memory_bytes,
            remote_amd64_peer,
            prefer_remote_amd64,
        } => {
            let path = socket.unwrap_or_else(default_docker_socket_path);
            let mut cfg = FabricDaemonConfig::host_default(daemon_sock);
            if kernel.is_some() {
                cfg.kernel_path = kernel;
            }
            if guest_init.is_some() {
                cfg.guest_init_path = guest_init;
            }
            if let Some(rt) = runtime {
                cfg.runtime_id = rt;
            }
            if let Some(wd) = work_dir {
                cfg.work_dir = wd;
            }
            if registry_endpoint.is_some() {
                cfg.registry_endpoint = registry_endpoint;
            }
            if let Some(mem) = memory_bytes {
                cfg.memory_bytes = mem;
            }

            let mut caps = HostRuntimeCapabilities::detect_local();
            caps.prefer_remote_amd64_offload = prefer_remote_amd64;
            if let Some(peer_spec) = remote_amd64_peer {
                let (name, addr) = peer_spec
                    .split_once('=')
                    .unwrap_or(("linux-amd64-peer", peer_spec.as_str()));
                caps.remote_linux_peers.push(RemoteFleetPeer {
                    host_id: HostId(*blake3::hash(name.as_bytes()).as_bytes()),
                    peer_name: name.to_string(),
                    rpc_addr: addr.to_string(),
                    arch: "amd64".into(),
                    confidential_tee: false,
                });
            }

            let rt = Arc::new(FabricDaemonRuntime::new(cfg));
            let shim = Arc::new(ContainerdShimFabricV2::new(Arc::clone(&rt)));
            let router = DockerBuildRouter::new(caps);
            match DockerSockServer::bind_with_runner(&path, shim, Some(rt), router).await {
                Ok(_server) => {
                    println!(
                        "{{\"status\":\"listening\",\"docker_host\":\"{}\",\"backend\":\"fabricd\"}}",
                        docker_host_env_value(&path)
                    );
                    let _ = tokio::signal::ctrl_c().await;
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("fabric-docker-proxy failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
