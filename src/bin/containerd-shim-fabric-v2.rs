#![forbid(unsafe_code)]
//! `containerd-shim-fabric-v2` executable serving framed `ttrpc` over `AF_UNIX`, backed by
//! `fabricd` (`FabricDaemonRuntime`) rather than `InMemoryContainerRuntime`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use ocishim::{
    ContainerdShimFabricV2, FabricDaemonConfig, FabricDaemonRuntime, TtrpcTaskServer,
    CONTRACT_REVISION,
};

#[derive(Parser)]
#[command(
    name = "containerd-shim-fabric-v2",
    about = "Fabric containerd shim v2 (ttrpc) backed by fabricd"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print shim protocol revision and runtime handler name.
    Version,
    /// Bind and serve the ttrpc Unix domain socket backed by fabricd.sock.
    Serve {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, default_value = "default")]
        namespace: String,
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
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Version => {
            println!(
                "{}",
                serde_json::json!({
                    "shim": "containerd-shim-fabric-v2",
                    "handler": "fabric-v2",
                    "revision": CONTRACT_REVISION,
                    "protocol": "ttrpc-cbor-v1",
                    "backend": "fabricd"
                })
            );
            ExitCode::SUCCESS
        }
        Cmd::Serve {
            socket,
            namespace,
            daemon_sock,
            kernel,
            guest_init,
            runtime,
            work_dir,
        } => {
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
            let rt = Arc::new(FabricDaemonRuntime::new(cfg));
            let shim = Arc::new(ContainerdShimFabricV2::new(rt));
            match TtrpcTaskServer::bind(&socket, shim).await {
                Ok(_server) => {
                    println!(
                        "{{\"status\":\"listening\",\"namespace\":\"{namespace}\",\"socket\":\"{}\",\"backend\":\"fabricd\"}}",
                        socket.display()
                    );
                    let _ = tokio::signal::ctrl_c().await;
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to start containerd-shim-fabric-v2: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
