#![forbid(unsafe_code)]
//! `fabric-docker-proxy`: drop-in `/var/run/docker.sock` (Linux) & `~/.fabric/docker.sock` (macOS).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use fabric_schema::identity::{FabricId, HostId};
use ocishim::{
    default_docker_socket_path, docker_host_env_value, ContainerdShimFabricV2, DockerBuildRouter,
    DockerSockServer, HostRuntimeCapabilities, InMemoryContainerRuntime,
};

#[derive(Parser)]
#[command(
    name = "fabric-docker-proxy",
    about = "Fabric Docker Engine API Unix socket proxy"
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
    /// Serve HTTP/1.1 Docker Engine API over AF_UNIX until interrupted.
    Serve {
        #[arg(long)]
        socket: Option<PathBuf>,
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
        Cmd::Serve { socket } => {
            let path = socket.unwrap_or_else(default_docker_socket_path);
            let rt = Arc::new(InMemoryContainerRuntime::new(
                HostId([0x51; 32]),
                FabricId([0xfa, 0xb0, 0x11, 0x22, 0x33]),
            ));
            let shim = Arc::new(ContainerdShimFabricV2::new(rt));
            let router = DockerBuildRouter::new(HostRuntimeCapabilities::detect_local());
            match DockerSockServer::bind(&path, shim, router).await {
                Ok(_server) => {
                    println!(
                        "{{\"status\":\"listening\",\"docker_host\":\"{}\"}}",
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
