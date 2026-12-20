#![forbid(unsafe_code)]
//! `fabric-cni`: CNI 1.0 compliant binary assigning stable `wg_vip` + CGNAT IPv4 + `LoopbackScope::Isolated`.

use std::io::{self, Read};
use std::process::ExitCode;

use fabric_schema::identity::{FabricId, HostId};
use ocishim::FabricCniPlugin;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct CniNetConf {
    #[serde(rename = "cniVersion", default = "default_cni_ver")]
    cni_version: String,
    #[serde(rename = "fabricId", default)]
    fabric_id: Option<String>,
}

fn default_cni_ver() -> String {
    "1.0.0".into()
}

fn parse_fabric_id(hex_opt: Option<&str>) -> FabricId {
    if let Some(s) = hex_opt {
        if s.len() == 10 {
            let mut out = [0u8; 5];
            let mut ok = true;
            for i in 0..5 {
                if let Ok(b) = u8::from_str_radix(&s[2 * i..2 * i + 2], 16) {
                    out[i] = b;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                return FabricId(out);
            }
        }
    }
    FabricId([0xfa, 0xb0, 0x01, 0x23, 0x45])
}

fn main() -> ExitCode {
    let cmd = std::env::var("CNI_COMMAND").unwrap_or_else(|_| "VERSION".into());
    if cmd == "VERSION" {
        println!(
            "{}",
            serde_json::json!({
                "cniVersion": "1.0.0",
                "supportedVersions": ["0.4.0", "1.0.0"]
            })
        );
        return ExitCode::SUCCESS;
    }

    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);
    let conf: CniNetConf = serde_json::from_str(&stdin_buf).unwrap_or(CniNetConf {
        cni_version: "1.0.0".into(),
        fabric_id: None,
    });

    let pod_id = std::env::var("CNI_CONTAINERID").unwrap_or_else(|_| "pod-default".into());
    let ifname = std::env::var("CNI_IFNAME").unwrap_or_else(|_| "eth0".into());
    let host_hash = *blake3::hash(
        std::env::var("HOSTNAME")
            .unwrap_or_else(|_| "fabric-host".into())
            .as_bytes(),
    )
    .as_bytes();
    let plugin = FabricCniPlugin::new(parse_fabric_id(conf.fabric_id.as_deref()));

    match cmd.as_str() {
        "ADD" => match plugin.add_pod_network(&pod_id, HostId(host_hash)) {
            Ok(net) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "cniVersion": conf.cni_version,
                        "interfaces": [{ "name": ifname }],
                        "ips": [
                            { "address": format!("{}/128", net.wg_vip), "interface": 0 },
                            { "address": format!("{}/32", net.cgnat_ipv4), "interface": 0 }
                        ],
                        "fabric": {
                            "podId": net.pod_id,
                            "loopbackScope": format!("{:?}", net.loopback_scope),
                            "l4CrossHostOffload": net.l4_cross_host_offload
                        }
                    })
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{{\"cniVersion\":\"1.0.0\",\"code\":100,\"msg\":\"{e}\"}}");
                ExitCode::FAILURE
            }
        },
        "DEL" | "CHECK" => {
            println!(
                "{{\"cniVersion\":\"{}\",\"status\":\"ok\"}}",
                conf.cni_version
            );
            ExitCode::SUCCESS
        }
        other => {
            eprintln!(
                "{{\"cniVersion\":\"1.0.0\",\"code\":4,\"msg\":\"unknown CNI_COMMAND '{other}'\"}}"
            );
            ExitCode::FAILURE
        }
    }
}
