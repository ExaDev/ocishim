#![forbid(unsafe_code)]
//! `fabric-vk`: Kubernetes Virtual Kubelet bridge, DaemonSet/Helm chart emitter, & drain adapter.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ocishim::{
    render_cni_conflist_json, render_fabric_daemonset_yaml, render_helm_chart,
    FabricDaemonSetAdapter, FabricVirtualKubelet, K8sNodeTopologyLabels,
};

#[derive(Parser)]
#[command(
    name = "fabric-vk",
    about = "Fabric Virtual Kubelet & K8s DaemonSet/Helm tool"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Emit the Fabric-on-K8s DaemonSet & RuntimeClass YAML manifest.
    EmitDaemonset {
        #[arg(long, default_value = "prod-k8s")]
        cluster: String,
        #[arg(long, default_value = "ghcr.io/exadev/fabricd:latest")]
        image: String,
    },
    /// Emit a complete Helm chart directory (Chart.yaml, values.yaml, templates/*).
    EmitHelmChart {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "prod-k8s")]
        cluster: String,
        #[arg(long, default_value = "0.1.0")]
        version: String,
        #[arg(long, default_value = "ghcr.io/exadev/fabricd:latest")]
        image: String,
    },
    /// Emit a CNI 1.0 conflist JSON for fabric-cni.
    EmitCniConflist {
        #[arg(long, default_value = "fab0012345")]
        fabric_id: String,
    },
    /// Translate a kubectl node drain into a Fabric drain action JSON.
    TranslateDrain {
        #[arg(long)]
        node: String,
        #[arg(long, default_value = "prod-k8s")]
        cluster: String,
        #[arg(long, default_value = "eu-west-1a")]
        zone: String,
        #[arg(long)]
        borrow: bool,
    },
    /// Verify burst Pod scheduling and ClusterIP -> fabric.internal DNS resolution.
    BurstCheck {
        #[arg(long, default_value = "fabric-vk-0")]
        vk_node: String,
        #[arg(long, default_value = "pod-burst-1")]
        pod_uid: String,
        #[arg(long, default_value = "api.default.svc.cluster.local")]
        svc_fqdn: String,
        #[arg(long, default_value = "api.prod.fabric.internal")]
        fabric_fqdn: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::EmitDaemonset { cluster, image } => {
            print!("{}", render_fabric_daemonset_yaml(&cluster, &image));
            ExitCode::SUCCESS
        }
        Cmd::EmitHelmChart {
            out_dir,
            cluster,
            version,
            image,
        } => {
            let files = render_helm_chart(&cluster, &version, &image);
            for (rel, content) in &files {
                let p = out_dir.join(rel);
                if let Some(parent) = p.parent() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        eprintln!("create dir '{}': {e}", parent.display());
                        return ExitCode::FAILURE;
                    }
                }
                if let Err(e) = std::fs::write(&p, content) {
                    eprintln!("write '{}': {e}", p.display());
                    return ExitCode::FAILURE;
                }
            }
            println!(
                "{}",
                serde_json::json!({
                    "out_dir": out_dir.display().to_string(),
                    "files": files.keys().collect::<Vec<_>>()
                })
            );
            ExitCode::SUCCESS
        }
        Cmd::EmitCniConflist { fabric_id } => {
            println!("{}", render_cni_conflist_json(&fabric_id));
            ExitCode::SUCCESS
        }
        Cmd::TranslateDrain {
            node,
            cluster,
            zone,
            borrow,
        } => {
            let ds = FabricDaemonSetAdapter::default();
            let labels = K8sNodeTopologyLabels {
                node_name: node.clone(),
                cluster_name: cluster,
                region: "eu-west-1".into(),
                zone,
                rack_or_switch: Some("rack-1".into()),
                tpm_hw_pubkey: blake3::hash(node.as_bytes()).as_bytes().to_vec(),
            };
            if let Err(e) = ds.anchor_k8s_node(labels) {
                eprintln!("anchor_k8s_node failed: {e}");
                return ExitCode::FAILURE;
            }
            match ds.translate_kubectl_drain(&node, borrow) {
                Ok(act) => {
                    println!("{}", serde_json::to_string_pretty(&act).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("translate_kubectl_drain failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Cmd::BurstCheck {
            vk_node,
            pod_uid,
            svc_fqdn,
            fabric_fqdn,
        } => {
            let vk = FabricVirtualKubelet::default();
            vk.register_cluster_service_alias(&svc_fqdn, &fabric_fqdn);
            if let Err(e) = vk.burst_schedule_pod(&vk_node, &pod_uid) {
                eprintln!("burst_schedule_pod failed: {e}");
                return ExitCode::FAILURE;
            }
            let resolved = vk.resolve_service_bridge(&svc_fqdn);
            let pods = vk.scheduled_pods(&vk_node);
            println!(
                "{}",
                serde_json::json!({
                    "vk_node": vk_node,
                    "pods": pods,
                    "resolved_fqdn": resolved
                })
            );
            ExitCode::SUCCESS
        }
    }
}
