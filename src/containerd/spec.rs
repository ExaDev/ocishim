//! The parts of an OCI runtime `config.json` the shim acts on, and a check that refuses what it could only ignore at the container's expense.
//!
//! Field names are those of the OCI Runtime Specification v1.2 (<https://github.com/opencontainers/runtime-spec/blob/v1.2.0/config.md>).

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Map, Value};

use super::proto::Status;
use super::ttrpc::Code;
use crate::guest_exec::{TerminalSize, DEFAULT_TERMINAL};

#[derive(Debug, Deserialize)]
struct Config {
    process: Option<Process>,
    root: Option<Root>,
    #[serde(default)]
    mounts: Vec<Mount>,
    hooks: Option<Map<String, Value>>,
    hostname: Option<String>,
    linux: Option<Linux>,
}

#[derive(Debug, Deserialize)]
struct Root {
    path: PathBuf,
    #[serde(default)]
    readonly: bool,
}

#[derive(Debug, Deserialize)]
struct Mount {
    destination: String,
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    options: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Linux {
    #[serde(default)]
    namespaces: Vec<Namespace>,
    #[serde(default)]
    devices: Vec<Value>,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

#[derive(Debug, Deserialize)]
struct Namespace {
    r#type: String,
    #[serde(default)]
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Process {
    #[serde(default)]
    terminal: bool,
    console_size: Option<ConsoleSize>,
    #[serde(default)]
    user: User,
    args: Option<Vec<String>>,
    env: Option<Vec<String>>,
    cwd: String,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

#[derive(Debug, Deserialize)]
struct ConsoleSize {
    height: u16,
    width: u16,
}

#[derive(Debug, Default, Deserialize)]
struct User {
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// The pseudo-filesystems the guest mounts for itself.
const GUEST_FILESYSTEMS: [&str; 6] = ["proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup"];

/// A process to start in the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: String,
    /// The size of its terminal, for a process that has one.
    pub terminal: Option<TerminalSize>,
}

/// A container's configuration, checked.
#[derive(Debug, PartialEq, Eq)]
pub struct Container {
    pub command: Command,
    /// Where the container's root filesystem is, or is to be mounted.
    pub root: PathBuf,
    /// Settings that restrict or tune the container and have no effect in the microVM.
    pub not_applied: Vec<String>,
}

/// Read and check the `config.json` in `bundle`.
///
/// Fails with `Unimplemented` for a configuration the container could not run correctly without: a user other than root, bind mounts, devices, hooks, or a namespace to join.
pub fn load_container(bundle: &Path) -> Result<Container, Status> {
    let path = bundle.join("config.json");
    let bytes = std::fs::read(&path)
        .map_err(|e| Status::new(Code::Unknown, format!("read '{}': {e}", path.display())))?;
    container(bundle, &bytes)
}

fn container(bundle: &Path, config: &[u8]) -> Result<Container, Status> {
    let config: Config = serde_json::from_slice(config).map_err(|e| {
        Status::new(
            Code::InvalidArgument,
            format!("the container's config.json: {e}"),
        )
    })?;
    let missing = |what: &str| {
        Status::new(
            Code::InvalidArgument,
            format!("the container's config.json has no {what}"),
        )
    };
    let root = config.root.ok_or_else(|| missing("root"))?;
    let (command, mut not_applied) = command(config.process.ok_or_else(|| missing("process"))?)?;

    if let Some(mount) = config.mounts.iter().find(|mount| {
        mount.options.iter().any(|o| o == "bind" || o == "rbind")
            || !GUEST_FILESYSTEMS.contains(&mount.r#type.as_str())
    }) {
        return Err(Status::new(
            Code::Unimplemented,
            format!(
                "the {} mount at '{}': host files cannot be mounted into the microVM",
                mount.r#type, mount.destination
            ),
        ));
    }
    if config
        .hooks
        .is_some_and(|hooks| hooks.values().any(has_effect))
    {
        return Err(Status::new(
            Code::Unimplemented,
            "hooks: the container has no namespaces on the host for them to act on",
        ));
    }
    if root.readonly {
        not_applied.push("root.readonly".into());
    }
    if config.hostname.is_some_and(|name| !name.is_empty()) {
        not_applied.push("hostname".into());
    }
    if let Some(linux) = config.linux {
        if let Some(namespace) = linux.namespaces.iter().find(|ns| !ns.path.is_empty()) {
            return Err(Status::new(
                Code::Unimplemented,
                format!(
                    "joining the {} namespace '{}': the container runs in its own kernel",
                    namespace.r#type, namespace.path
                ),
            ));
        }
        if !linux.devices.is_empty() {
            return Err(Status::new(
                Code::Unimplemented,
                "host devices cannot be passed into the microVM",
            ));
        }
        // Where the host's cgroup would be. There is none.
        let ignored = ["cgroupsPath"];
        not_applied.extend(settings("linux", &linux.rest, &ignored));
    }
    Ok(Container {
        command,
        root: bundle.join(root.path),
        not_applied,
    })
}

/// Read and check the `Process` JSON of an exec. The second value is what does not apply, as [`Container::not_applied`].
pub fn exec_command(process: &[u8]) -> Result<(Command, Vec<String>), Status> {
    command(serde_json::from_slice(process).map_err(|e| {
        Status::new(
            Code::InvalidArgument,
            format!("the exec's process spec: {e}"),
        )
    })?)
}

fn command(process: Process) -> Result<(Command, Vec<String>), Status> {
    let argv = process
        .args
        .filter(|args| !args.is_empty())
        .ok_or_else(|| Status::new(Code::InvalidArgument, "the process has no args"))?;
    let User { uid, gid, rest } = process.user;
    if (uid, gid) != (0, 0) {
        return Err(Status::new(
            Code::Unimplemented,
            format!("the guest agent runs processes as root, not as {uid}:{gid}"),
        ));
    }
    let env = process
        .env
        .unwrap_or_default()
        .iter()
        .map(|variable| {
            variable
                .split_once('=')
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .ok_or_else(|| {
                    Status::new(
                        Code::InvalidArgument,
                        format!("the environment entry '{variable}' has no '='"),
                    )
                })
        })
        .collect::<Result<_, Status>>()?;
    let terminal = process.terminal.then(|| {
        process
            .console_size
            .filter(|size| size.height > 0 && size.width > 0)
            .map_or(DEFAULT_TERMINAL, |size| TerminalSize {
                rows: size.height,
                cols: size.width,
            })
    });
    let mut not_applied = settings("process", &process.rest, &[]);
    // The user's name, which only Windows containers act on.
    not_applied.extend(settings("process.user", &rest, &["username"]));
    Ok((
        Command {
            argv,
            env,
            cwd: process.cwd,
            terminal,
        },
        not_applied,
    ))
}

/// Whether a setting asks for something, as opposed to being present but empty or off.
fn has_effect(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(on) => *on,
        Value::Number(_) => true,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => items.iter().any(has_effect),
        Value::Object(fields) => fields.values().any(has_effect),
    }
}

fn settings(prefix: &str, fields: &Map<String, Value>, ignored: &[&str]) -> Vec<String> {
    fields
        .iter()
        .filter(|(name, value)| !ignored.contains(&name.as_str()) && has_effect(value))
        .map(|(name, _)| format!("{prefix}.{name}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A configuration as `ctr run` writes it, with `change` applied.
    fn check(change: impl FnOnce(&mut Value)) -> Result<Container, Status> {
        let mut config = json!({
            "ociVersion": "1.2.0",
            "process": {
                "user": {"uid": 0, "gid": 0, "additionalGids": [0, 10]},
                "args": ["/bin/sh", "-c", "exit 3"],
                "env": ["PATH=/bin", "EQUALS=a=b"],
                "cwd": "/srv",
                "capabilities": {"bounding": ["CAP_CHOWN"]},
                "rlimits": [{"type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024}],
                "noNewPrivileges": true
            },
            "root": {"path": "rootfs"},
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid"]},
                {"destination": "/dev", "type": "tmpfs", "source": "tmpfs"}
            ],
            "linux": {
                "resources": {"devices": [{"allow": false}]},
                "cgroupsPath": "/default/box",
                "namespaces": [{"type": "pid"}, {"type": "network"}],
                "maskedPaths": ["/proc/kcore"]
            }
        });
        change(&mut config);
        container(Path::new("/bundle"), config.to_string().as_bytes())
    }

    #[test]
    fn a_plain_container_is_read_and_what_does_not_apply_is_named() {
        let container = check(|_| {}).unwrap();
        assert_eq!(container.root, Path::new("/bundle/rootfs"));
        assert_eq!(
            container.command,
            Command {
                argv: vec!["/bin/sh".into(), "-c".into(), "exit 3".into()],
                env: vec![
                    ("PATH".into(), "/bin".into()),
                    ("EQUALS".into(), "a=b".into())
                ],
                cwd: "/srv".into(),
                terminal: None,
            }
        );
        assert_eq!(
            container.not_applied,
            [
                "process.capabilities",
                "process.noNewPrivileges",
                "process.rlimits",
                "process.user.additionalGids",
                "linux.maskedPaths",
            ]
        );
    }

    #[test]
    fn an_absolute_root_is_used_as_it_is() {
        let container = check(|c| c["root"]["path"] = json!("/images/tree")).unwrap();
        assert_eq!(container.root, Path::new("/images/tree"));
    }

    #[test]
    fn a_terminal_has_the_configured_size_or_the_default() {
        let size = |console: Value| {
            check(|c| {
                c["process"]["terminal"] = json!(true);
                c["process"]["consoleSize"] = console;
            })
            .unwrap()
            .command
            .terminal
        };
        assert_eq!(
            size(json!({"height": 50, "width": 120})),
            Some(TerminalSize {
                rows: 50,
                cols: 120
            })
        );
        assert_eq!(
            size(json!({"height": 0, "width": 0})),
            Some(DEFAULT_TERMINAL)
        );
        assert_eq!(size(Value::Null), Some(DEFAULT_TERMINAL));
    }

    #[test]
    fn what_the_container_cannot_do_without_is_refused() {
        type Change = fn(&mut Value);
        let cases: [(&str, Change); 7] = [
            ("uid", |c| c["process"]["user"]["uid"] = json!(1000)),
            ("gid", |c| c["process"]["user"]["gid"] = json!(1000)),
            ("bind mount", |c| {
                c["mounts"] = json!([{"destination": "/data", "type": "bind", "source": "/srv", "options": ["rbind"]}]);
            }),
            ("other filesystem", |c| {
                c["mounts"] =
                    json!([{"destination": "/data", "type": "ext4", "source": "/dev/sdb"}]);
            }),
            ("hooks", |c| {
                c["hooks"] = json!({"prestart": [{"path": "/bin/hook"}]});
            }),
            ("namespace", |c| {
                c["linux"]["namespaces"] = json!([{"type": "network", "path": "/run/netns/a"}]);
            }),
            ("device", |c| {
                c["linux"]["devices"] = json!([{"path": "/dev/fuse", "type": "c"}]);
            }),
        ];
        for (name, change) in cases {
            let result = check(change);
            assert!(
                matches!(result, Err(Status { code: 12, .. })),
                "{name}: {result:?}"
            );
        }
    }

    #[test]
    fn a_configuration_without_a_command_is_malformed() {
        type Change = fn(&mut Value);
        let cases: [(&str, Change); 4] = [
            ("process", |c| c["process"] = Value::Null),
            ("args", |c| c["process"]["args"] = json!([])),
            ("root", |c| c["root"] = Value::Null),
            ("env", |c| c["process"]["env"] = json!(["NOVALUE"])),
        ];
        for (name, change) in cases {
            let result = check(change);
            assert!(
                matches!(result, Err(Status { code: 3, .. })),
                "{name}: {result:?}"
            );
        }
    }
}
