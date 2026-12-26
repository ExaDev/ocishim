//! The part of a `docker run` that gives the container something of its host: volumes and published ports.
//!
//! Field names are those of `HostConfig` in the Docker Engine API (<https://docs.docker.com/reference/api/engine/version/v1.45/#tag/Container/operation/ContainerCreate>). What the microVM cannot be given is refused, never left out.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::fabricd_runtime::{HostBind, PublishedPort};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DockerHostConfig {
    #[serde(default, rename = "Binds")]
    pub binds: Option<Vec<String>>,
    #[serde(default, rename = "Mounts")]
    pub mounts: Option<Vec<DockerMount>>,
    /// By container port, such as `80/tcp`.
    #[serde(default, rename = "PortBindings")]
    pub port_bindings: Option<BTreeMap<String, Option<Vec<DockerPortBinding>>>>,
    #[serde(default, rename = "PublishAllPorts")]
    pub publish_all_ports: bool,
    #[serde(default, rename = "AutoRemove")]
    pub auto_remove: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DockerMount {
    #[serde(default, rename = "Type")]
    pub kind: String,
    #[serde(default, rename = "Source")]
    pub source: String,
    #[serde(default, rename = "Target")]
    pub target: String,
    #[serde(default, rename = "ReadOnly")]
    pub read_only: bool,
    #[serde(default, rename = "BindOptions")]
    pub bind_options: Option<DockerBindOptions>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DockerBindOptions {
    #[serde(default, rename = "Propagation")]
    pub propagation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DockerPortBinding {
    #[serde(default, rename = "HostIp")]
    pub host_ip: String,
    #[serde(default, rename = "HostPort")]
    pub host_port: String,
}

/// Why a container cannot be given something of its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The request makes no sense.
    Invalid(String),
    /// There is no way to do it for a microVM.
    Unsupported(String),
}

/// Read `source:target` or `source:target:options`, as `docker run --volume` has it.
pub(crate) fn volume(text: &str) -> Result<HostBind, Refusal> {
    let mut parts = text.splitn(3, ':');
    let (Some(source), Some(target)) = (parts.next(), parts.next()) else {
        return Err(Refusal::Invalid(format!(
            "the volume '{text}' is not a source and a target"
        )));
    };
    let mut read_only = false;
    for option in parts.flat_map(|options| options.split(',')) {
        match option {
            "ro" => read_only = true,
            // The others are for SELinux, or say how soon the two sides see a change, which is at once.
            "" | "rw" | "z" | "Z" | "consistent" | "cached" | "delegated" => {}
            other => propagation(other, target)?,
        }
    }
    bind(source, target, read_only)
}

fn bind(source: &str, target: &str, read_only: bool) -> Result<HostBind, Refusal> {
    if !target.starts_with('/') {
        return Err(Refusal::Invalid(format!(
            "the target '{target}' is not an absolute path"
        )));
    }
    if !source.starts_with('/') {
        return Err(Refusal::Unsupported(format!(
            "the volume '{source}' for '{target}' has a name: only files and directories of the host can be mounted"
        )));
    }
    Ok(HostBind {
        source: source.into(),
        target: target.into(),
        read_only,
    })
}

/// Fails unless mounts under this `mode` stay on the side where they are made.
fn propagation(mode: &str, target: &str) -> Result<(), Refusal> {
    match mode {
        "" | "private" | "rprivate" => Ok(()),
        _ => Err(Refusal::Unsupported(format!(
            "the option '{mode}' of the mount at '{target}': the microVM has mounts of its own"
        ))),
    }
}

impl DockerHostConfig {
    /// The files and directories of the host that the container is to have.
    pub(crate) fn host_binds(&self) -> Result<Vec<HostBind>, Refusal> {
        let volumes = self.binds.iter().flatten().map(|text| volume(text));
        let mounts = self.mounts.iter().flatten().map(|mount| {
            if mount.kind != "bind" {
                return Err(Refusal::Unsupported(format!(
                    "the {} mount at '{}': only files and directories of the host can be mounted",
                    mount.kind, mount.target
                )));
            }
            if let Some(options) = &mount.bind_options {
                propagation(&options.propagation, &mount.target)?;
            }
            bind(&mount.source, &mount.target, mount.read_only)
        });
        volumes.chain(mounts).collect()
    }

    /// The ports of the container that the host is to offer on its loopback.
    pub(crate) fn published_ports(&self) -> Result<Vec<PublishedPort>, Refusal> {
        if self.publish_all_ports {
            return Err(Refusal::Unsupported(
                "publishing all exposed ports: name each port to publish".into(),
            ));
        }
        let mut ports = Vec::new();
        for (name, bindings) in self.port_bindings.iter().flatten() {
            let (number, protocol) = name.split_once('/').unwrap_or((name, "tcp"));
            for binding in bindings.iter().flatten() {
                if protocol != "tcp" {
                    return Err(Refusal::Unsupported(format!(
                        "the port {name}: only TCP ports can be published"
                    )));
                }
                // No address stands for the usual one, which here is the loopback.
                if !["", "127.0.0.1"].contains(&binding.host_ip.as_str()) {
                    return Err(Refusal::Unsupported(format!(
                        "the address {} for port {name}: ports are published on 127.0.0.1 only",
                        binding.host_ip
                    )));
                }
                let host_port = match binding.host_port.as_str() {
                    "" => 0,
                    number => port(number)?,
                };
                let guest_port = port(number)?;
                if guest_port == 0 {
                    return Err(Refusal::Invalid("0 is not a port of a container".into()));
                }
                ports.push(PublishedPort {
                    host_port,
                    guest_port,
                });
            }
        }
        Ok(ports)
    }
}

fn port(text: &str) -> Result<u16, Refusal> {
    text.parse()
        .map_err(|_| Refusal::Invalid(format!("'{text}' is not a port")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn read(config: Value) -> DockerHostConfig {
        serde_json::from_value(config).expect("a HostConfig")
    }

    #[test]
    fn volumes_and_bind_mounts_are_files_of_the_host() {
        let config = read(json!({
            "Binds": ["/srv:/data", "/conf:/etc/conf:ro,z", "/a:/b:rw,rprivate"],
            "Mounts": [
                {"Type": "bind", "Source": "/src", "Target": "/app", "ReadOnly": true},
                {"Type": "bind", "Source": "/s", "Target": "/t", "BindOptions": {"Propagation": "private"}}
            ]
        }));
        let bind = |source: &str, target: &str, read_only| HostBind {
            source: source.into(),
            target: target.into(),
            read_only,
        };
        assert_eq!(
            config.host_binds(),
            Ok(vec![
                bind("/srv", "/data", false),
                bind("/conf", "/etc/conf", true),
                bind("/a", "/b", false),
                bind("/src", "/app", true),
                bind("/s", "/t", false),
            ])
        );
        assert_eq!(read(json!({"Binds": null})).host_binds(), Ok(Vec::new()));
    }

    #[test]
    fn ports_are_published_on_the_loopback() {
        let config = read(json!({"PortBindings": {
            "443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
            "80": [{"HostIp": "", "HostPort": "8080"}, {"HostPort": ""}],
            "9/udp": null
        }}));
        let port = |host_port, guest_port| PublishedPort {
            host_port,
            guest_port,
        };
        assert_eq!(
            config.published_ports(),
            Ok(vec![port(8443, 443), port(8080, 80), port(0, 80)])
        );
        assert_eq!(read(json!({})).published_ports(), Ok(Vec::new()));
    }

    #[test]
    fn what_a_microvm_cannot_be_given_is_refused() {
        let binding = |ip: &str| json!([{"HostIp": ip, "HostPort": "80"}]);
        let unsupported = [
            json!({"Binds": ["name:/data"]}),
            json!({"Binds": ["/a:/b:rshared"]}),
            json!({"Mounts": [{"Type": "volume", "Source": "name", "Target": "/data"}]}),
            json!({"Mounts": [{"Type": "bind", "Source": "/a", "Target": "/b", "BindOptions": {"Propagation": "rslave"}}]}),
            json!({"PublishAllPorts": true}),
            json!({"PortBindings": {"53/udp": binding("")}}),
            json!({"PortBindings": {"80/tcp": binding("0.0.0.0")}}),
        ];
        let invalid = [
            json!({"Binds": ["/a"]}),
            json!({"Binds": ["/a:b"]}),
            json!({"PortBindings": {"0/tcp": binding("")}}),
            json!({"PortBindings": {"http/tcp": binding("")}}),
            json!({"PortBindings": {"80/tcp": [{"HostPort": "70000"}]}}),
        ];
        let result = |config: &Value| {
            let config = read(config.clone());
            config.host_binds().and(config.published_ports())
        };
        for config in unsupported {
            let refused = result(&config);
            assert!(
                matches!(refused, Err(Refusal::Unsupported(_))),
                "{config}: {refused:?}"
            );
        }
        for config in invalid {
            let refused = result(&config);
            assert!(
                matches!(refused, Err(Refusal::Invalid(_))),
                "{config}: {refused:?}"
            );
        }
    }
}
