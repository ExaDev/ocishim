#![forbid(unsafe_code)]
//! `fabric-csi`: Kubernetes CSI storage plugin binary backed by Fabric CAS `vol/k8s/<replica_id>`.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use fabric_schema::identity::HostId;
use ocishim::{render_csi_driver_yaml, FabricCsiPlugin};

#[derive(Parser)]
#[command(
    name = "fabric-csi",
    about = "Fabric Kubernetes CSI plugin (vol/k8s/<replica_id>)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Emit the Kubernetes CSIDriver YAML manifest.
    EmitDriverManifest,
    /// Execute a ControllerPublish + NodeStage/NodePublish (+ optional WAN migrate) workflow.
    PublishAndMigrate {
        #[arg(long)]
        replica_id: String,
        #[arg(long)]
        pod_id: String,
        #[arg(long, default_value = "/var/lib/pod/data")]
        target_path: String,
        #[arg(long)]
        src_host: String,
        #[arg(long)]
        dst_host: Option<String>,
    },
}

fn host_id_from_name(name: &str) -> HostId {
    HostId(*blake3::hash(name.as_bytes()).as_bytes())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::EmitDriverManifest => {
            print!("{}", render_csi_driver_yaml());
            ExitCode::SUCCESS
        }
        Cmd::PublishAndMigrate {
            replica_id,
            pod_id,
            target_path,
            src_host,
            dst_host,
        } => {
            let plugin = FabricCsiPlugin::default();
            let pub_rec =
                match plugin.controller_publish_volume(&replica_id, host_id_from_name(&src_host)) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("controller_publish_volume failed: {e}");
                        return ExitCode::FAILURE;
                    }
                };
            let staged =
                match plugin.node_stage_and_publish(&pub_rec.volume_id, &pod_id, &target_path) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("node_stage_and_publish failed: {e}");
                        return ExitCode::FAILURE;
                    }
                };
            let final_rec = if let Some(dst) = dst_host {
                match plugin.migrate_volume_wan(&staged.volume_id, host_id_from_name(&dst)) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("migrate_volume_wan failed: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                staged
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&final_rec).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
    }
}
