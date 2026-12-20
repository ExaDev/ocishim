#![forbid(unsafe_code)]
//! `containerd-shim-fabric-v2` executable serving framed `ttrpc` over `AF_UNIX`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use fabric_schema::identity::{FabricId, HostId};
use ocishim::{
    ContainerdShimFabricV2, InMemoryContainerRuntime, TtrpcTaskServer, CONTRACT_REVISION,
};

#[derive(Parser)]
#[command(
    name = "containerd-shim-fabric-v2",
    about = "Fabric containerd shim v2 (ttrpc)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print shim protocol revision and runtime handler name.
    Version,
    /// Bind and serve the ttrpc Unix domain socket until interrupted.
    Serve {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long, default_value = "default")]
        namespace: String,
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
                    "protocol": "ttrpc-cbor-v1"
                })
            );
            ExitCode::SUCCESS
        }
        Cmd::Serve { socket, namespace } => {
            let rt = Arc::new(InMemoryContainerRuntime::new(
                HostId([0x42; 32]),
                FabricId([0xfa, 0xb0, 0x01, 0x02, 0x03]),
            ));
            let shim = Arc::new(ContainerdShimFabricV2::new(rt));
            match TtrpcTaskServer::bind(&socket, shim).await {
                Ok(_server) => {
                    println!(
                        "{{\"status\":\"listening\",\"namespace\":\"{namespace}\",\"socket\":\"{}\"}}",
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
