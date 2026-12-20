#![forbid(unsafe_code)]
//! `fabric-vk`: Kubernetes Virtual Kubelet bridge, DaemonSet/Helm chart emitter, drain adapter,
//! and real K8s/k3s API server Node registration (`register-node`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine as _;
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
    /// Register this Virtual Kubelet Node against a real Kubernetes/k3s API server.
    RegisterNode {
        #[arg(long)]
        kubeconfig: PathBuf,
        #[arg(long, default_value = "fabric-vk-0")]
        node_name: String,
        #[arg(long, default_value = "amd64")]
        arch: String,
        #[arg(long, default_value = "4")]
        cpu: String,
        #[arg(long, default_value = "8Gi")]
        memory: String,
        #[arg(long, default_value = "100")]
        pods: String,
    },
}

struct KubeconfigFields {
    server: String,
    ca_pem: Option<Vec<u8>>,
    client_cert_pem: Option<Vec<u8>>,
    client_key_pem: Option<Vec<u8>>,
}

fn extract_yaml_scalar(content: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            let val = rest.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn parse_kubeconfig(path: &Path) -> Result<KubeconfigFields, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read kubeconfig '{}': {e}", path.display()))?;
    let server = extract_yaml_scalar(&text, "server")
        .ok_or_else(|| "kubeconfig missing 'server:'".to_string())?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let decode = |k: &str| -> Result<Option<Vec<u8>>, String> {
        match extract_yaml_scalar(&text, k) {
            Some(v) => b64
                .decode(v.as_bytes())
                .map(Some)
                .map_err(|e| format!("decode {k}: {e}")),
            None => Ok(None),
        }
    };
    Ok(KubeconfigFields {
        server: server.trim_end_matches('/').to_string(),
        ca_pem: decode("certificate-authority-data")?,
        client_cert_pem: decode("client-certificate-data")?,
        client_key_pem: decode("client-key-data")?,
    })
}

async fn register_node_on_k8s(
    kubeconfig: &Path,
    node_name: &str,
    arch: &str,
    cpu: &str,
    memory: &str,
    pods: &str,
) -> Result<serde_json::Value, String> {
    let kc = parse_kubeconfig(kubeconfig)?;
    let mut builder = reqwest::Client::builder();
    if let Some(ca) = &kc.ca_pem {
        let cert = reqwest::Certificate::from_pem(ca)
            .map_err(|e| format!("parse kubeconfig CA cert: {e}"))?;
        builder = builder.add_root_certificate(cert);
    }
    if let (Some(cc), Some(ck)) = (&kc.client_cert_pem, &kc.client_key_pem) {
        let mut combined = Vec::with_capacity(cc.len() + 1 + ck.len());
        combined.extend_from_slice(cc);
        combined.push(b'\n');
        combined.extend_from_slice(ck);
        let id = reqwest::Identity::from_pem(&combined)
            .map_err(|e| format!("parse kubeconfig client identity: {e}"))?;
        builder = builder.identity(id);
    }
    let client = builder
        .build()
        .map_err(|e| format!("build K8s HTTPS client: {e}"))?;

    let node_body = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {
            "name": node_name,
            "labels": {
                "kubernetes.io/hostname": node_name,
                "kubernetes.io/os": "linux",
                "kubernetes.io/arch": arch,
                "type": "virtual-kubelet",
                "fabric.exadev.dev/vk": "true"
            }
        },
        "spec": {
            "taints": [
                {
                    "key": "virtual-kubelet.io/provider",
                    "value": "fabric",
                    "effect": "NoSchedule"
                }
            ]
        },
        "status": {
            "capacity": {
                "cpu": cpu,
                "memory": memory,
                "pods": pods
            },
            "allocatable": {
                "cpu": cpu,
                "memory": memory,
                "pods": pods
            },
            "conditions": [
                {
                    "type": "Ready",
                    "status": "True",
                    "reason": "FabricVkReady",
                    "message": "fabric-vk registered with Kubernetes API server"
                }
            ],
            "nodeInfo": {
                "operatingSystem": "linux",
                "architecture": arch,
                "kubeletVersion": "v1.31.0-fabric-vk"
            }
        }
    });

    let create_url = format!("{}/api/v1/nodes", kc.server);
    let resp = client
        .post(&create_url)
        .json(&node_body)
        .send()
        .await
        .map_err(|e| format!("POST {create_url}: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("read POST response: {e}"))?;
    if !status.is_success() && status.as_u16() != 409 {
        return Err(format!("POST {create_url} returned HTTP {status}: {text}"));
    }

    let status_url = format!("{}/api/v1/nodes/{node_name}/status", kc.server);
    let patch_body = serde_json::json!({ "status": node_body["status"] });
    let patch_resp = client
        .patch(&status_url)
        .header("Content-Type", "application/strategic-merge-patch+json")
        .json(&patch_body)
        .send()
        .await
        .map_err(|e| format!("PATCH {status_url}: {e}"))?;
    let p_status = patch_resp.status();
    let p_text = patch_resp
        .text()
        .await
        .map_err(|e| format!("read PATCH response: {e}"))?;
    if !p_status.is_success() {
        return Err(format!(
            "PATCH {status_url} returned HTTP {p_status}: {p_text}"
        ));
    }
    Ok(serde_json::json!({
        "registered": true,
        "node": node_name,
        "server": kc.server,
        "created_status": status.as_u16(),
        "status_patch_status": p_status.as_u16()
    }))
}

#[tokio::main]
async fn main() -> ExitCode {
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
        Cmd::RegisterNode {
            kubeconfig,
            node_name,
            arch,
            cpu,
            memory,
            pods,
        } => match register_node_on_k8s(&kubeconfig, &node_name, &arch, &cpu, &memory, &pods).await
        {
            Ok(val) => {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("register-node failed: {e}");
                ExitCode::FAILURE
            }
        },
    }
}
