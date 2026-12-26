//! The parts of an OCI runtime `config.json` the shim acts on, and a check that refuses what it could only ignore at the container's expense.
//!
//! Field names are those of the OCI Runtime Specification v1.2 (<https://github.com/opencontainers/runtime-spec/blob/v1.2.0/config.md>).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fabric_schema::exec::{DroppedCapabilities, ProcessAttributes, ResourceLimit, SignalState};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::proto::Status;
use super::share::guest_root;
use super::ttrpc::Code;
use crate::fabricd_runtime::HostBind;
use crate::guest_exec::{GuestCommand, TerminalSize, DEFAULT_TERMINAL};

#[derive(Debug, Deserialize)]
struct Config {
    process: Option<Process>,
    root: Option<Root>,
    #[serde(default)]
    mounts: Vec<Mount>,
    hooks: Option<Map<String, Value>>,
    hostname: Option<String>,
    linux: Option<Linux>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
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
    source: Option<PathBuf>,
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
    capabilities: Option<Capabilities>,
    #[serde(default)]
    rlimits: Vec<Rlimit>,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// The names in each set. What a process may use at first, the effective and permitted sets, follows from these when it starts.
#[derive(Debug, Default, Deserialize)]
struct Capabilities {
    #[serde(default)]
    bounding: Vec<String>,
    #[serde(default)]
    inheritable: Vec<String>,
    #[serde(default)]
    ambient: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Rlimit {
    r#type: String,
    soft: u64,
    hard: u64,
}

#[derive(Debug, Deserialize)]
struct ConsoleSize {
    height: u16,
    width: u16,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
    umask: Option<u32>,
    #[serde(default)]
    additional_gids: Vec<u32>,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

/// The annotation in which containerd's CRI plugin names the sandbox of a container's pod, on the sandbox too.
const SANDBOX_ID: &str = "io.kubernetes.cri.sandbox-id";

/// The pseudo-filesystems the guest mounts for itself.
const GUEST_FILESYSTEMS: [&str; 6] = ["proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup"];

/// The umask of a process whose configuration has none.
const DEFAULT_UMASK: u32 = 0o022;

/// The limits by their Linux numbers, which start at 0.
const RLIMITS: [&str; 16] = [
    "RLIMIT_CPU",
    "RLIMIT_FSIZE",
    "RLIMIT_DATA",
    "RLIMIT_STACK",
    "RLIMIT_CORE",
    "RLIMIT_RSS",
    "RLIMIT_NPROC",
    "RLIMIT_NOFILE",
    "RLIMIT_MEMLOCK",
    "RLIMIT_AS",
    "RLIMIT_LOCKS",
    "RLIMIT_SIGPENDING",
    "RLIMIT_MSGQUEUE",
    "RLIMIT_NICE",
    "RLIMIT_RTPRIO",
    "RLIMIT_RTTIME",
];

/// The capabilities by their Linux numbers, which start at 0.
const CAPABILITIES: [&str; 41] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// A process to start in the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub guest: GuestCommand,
    /// The size of its terminal, for a process that has one.
    pub terminal: Option<TerminalSize>,
}

/// Which microVM a container runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// One that no other container has.
    Alone,
    /// The one of its pod, which it starts.
    Sandbox,
    /// The one of its pod, which this sandbox has started.
    Pod { sandbox: String },
}

/// The PID namespace of a container. An exec has that of its container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pids {
    /// That of the microVM, which stands for the host.
    Guest,
    /// One of its own.
    Own,
    /// That of the container that this process of the host stands for.
    Of(u32),
}

/// A container's configuration, checked.
#[derive(Debug, PartialEq, Eq)]
pub struct Container {
    pub place: Place,
    pub pids: Pids,
    /// Path of the network namespace that the microVM takes the place of, which only a sandbox can have.
    pub network: Option<PathBuf>,
    pub command: Command,
    /// Where the container's root filesystem is, or is to be mounted.
    pub root: PathBuf,
    /// The files and directories of the host that it has, in the order in which they are mounted.
    pub binds: Vec<HostBind>,
    /// Settings that restrict or tune the container and have no effect in the microVM.
    pub not_applied: Vec<String>,
}

/// The process whose PID namespace is at `path`.
fn process_of(path: &str) -> Result<u32, Status> {
    path.strip_prefix("/proc/")
        .and_then(|path| path.strip_suffix("/ns/pid"))
        .and_then(|pid| pid.parse().ok())
        .ok_or_else(|| {
            Status::new(
                Code::Unimplemented,
                format!("joining the pid namespace '{path}': only that of a process can be joined"),
            )
        })
}

/// Read and check the `config.json` in `bundle`, which is that of the container `id`.
///
/// Fails with `Unimplemented` for a configuration the container could not run correctly without: ambient capabilities for a user other than root, filesystems of the host other than by a bind mount, mounts that are to pass between the container and the host, devices, hooks, or a namespace to join, except those of its pod and, for a sandbox, the ones that are not a PID namespace.
pub fn load_container(bundle: &Path, id: &str) -> Result<Container, Status> {
    container(bundle, id, load(bundle)?)
}

/// The sandbox of the pod that the container in `bundle` belongs to, if it belongs to one. A sandbox is its own.
pub fn sandbox_of(bundle: &Path) -> Result<Option<String>, Status> {
    Ok(load(bundle)?.annotations.remove(SANDBOX_ID))
}

fn load(bundle: &Path) -> Result<Config, Status> {
    let path = bundle.join("config.json");
    let bytes = std::fs::read(&path)
        .map_err(|e| Status::new(Code::Unknown, format!("read '{}': {e}", path.display())))?;
    parse(&bytes)
}

fn parse(config: &[u8]) -> Result<Config, Status> {
    serde_json::from_slice(config).map_err(|e| {
        Status::new(
            Code::InvalidArgument,
            format!("the container's config.json: {e}"),
        )
    })
}

fn container(bundle: &Path, id: &str, mut config: Config) -> Result<Container, Status> {
    let place = match config.annotations.remove(SANDBOX_ID) {
        None => Place::Alone,
        Some(sandbox) if sandbox == id => Place::Sandbox,
        Some(sandbox) => Place::Pod { sandbox },
    };
    let missing = |what: &str| {
        Status::new(
            Code::InvalidArgument,
            format!("the container's config.json has no {what}"),
        )
    };
    let root = config.root.ok_or_else(|| missing("root"))?;
    // A container that lists no capabilities has none.
    let none = dropped(&Capabilities::default());
    let process = config.process.ok_or_else(|| missing("process"))?;
    let guest_root = match &place {
        Place::Alone | Place::Sandbox => None,
        Place::Pod { .. } => Some(guest_root(id)),
    };
    let (command, mut not_applied) = command(process, none, guest_root)?;

    let mut binds = Vec::new();
    for mount in config.mounts {
        let is_bind = |option: &String| option == "bind" || option == "rbind";
        if mount.r#type == "bind" || mount.options.iter().any(is_bind) {
            binds.push(bind(bundle, mount, &mut not_applied)?);
        } else if !GUEST_FILESYSTEMS.contains(&mount.r#type.as_str()) {
            return Err(Status::new(
                Code::Unimplemented,
                format!(
                    "the {} mount at '{}': the microVM can only be given files and directories of the host",
                    mount.r#type, mount.destination
                ),
            ));
        }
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
    let mut pids = Pids::Guest;
    let mut network = None;
    if let Some(linux) = config.linux {
        for Namespace { r#type, path } in &linux.namespaces {
            let is_pid = r#type == "pid";
            if is_pid {
                pids = if path.is_empty() {
                    Pids::Own
                } else {
                    Pids::Of(process_of(path)?)
                };
            }
            let applies = match &place {
                Place::Alone | Place::Sandbox if path.is_empty() => true,
                // It is there already, with the address of the pod.
                Place::Sandbox if r#type == "network" => {
                    network = Some(PathBuf::from(path));
                    true
                }
                Place::Sandbox if !is_pid => false,
                Place::Alone | Place::Sandbox => {
                    return Err(Status::new(
                        Code::Unimplemented,
                        format!(
                            "joining the {type} namespace '{path}': the container runs in its own kernel"
                        ),
                    ))
                }
                // Apart from its files and processes it has nothing of its own.
                Place::Pod { .. } => !path.is_empty() || is_pid || r#type == "mount",
            };
            if !applies {
                not_applied.push(format!("linux.namespaces.{type}"));
            }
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
        place,
        pids,
        network,
        command,
        root: bundle.join(root.path),
        binds,
        not_applied,
    })
}

/// Read a bind mount. What it asks for that has no effect is added to `not_applied`.
fn bind(bundle: &Path, mount: Mount, not_applied: &mut Vec<String>) -> Result<HostBind, Status> {
    let target = mount.destination;
    let source = mount.source.ok_or_else(|| {
        Status::new(
            Code::InvalidArgument,
            format!("the bind mount at '{target}' has no source"),
        )
    })?;
    let mut read_only = false;
    for option in mount.options {
        match option.as_str() {
            "ro" | "rro" => read_only = true,
            "rw" | "rrw" => read_only = false,
            // What is mounted on one side later stays there, as these ask for.
            "bind" | "rbind" | "private" | "rprivate" => {}
            "shared" | "rshared" | "slave" | "rslave" | "idmap" | "ridmap" => {
                return Err(Status::new(
                    Code::Unimplemented,
                    format!("the option '{option}' of the bind mount at '{target}': the microVM has mounts of its own"),
                ))
            }
            _ => not_applied.push(format!("mounts.{target}.{option}")),
        }
    }
    Ok(HostBind {
        source: bundle.join(source),
        target,
        read_only,
    })
}

/// Read and check the `Process` JSON of an exec in a container that runs `container`, whose root it has, and whose capabilities if it lists none. The second value is what does not apply, as [`Container::not_applied`].
pub fn exec_command(process: &[u8], container: &Command) -> Result<(Command, Vec<String>), Status> {
    let process = serde_json::from_slice(process).map_err(|e| {
        Status::new(
            Code::InvalidArgument,
            format!("the exec's process spec: {e}"),
        )
    })?;
    command(
        process,
        container.guest.process.dropped_caps,
        container.guest.root.clone(),
    )
}

/// The mask of `names`. Names this version of Linux does not have are left out.
fn mask(names: &[String]) -> u64 {
    CAPABILITIES
        .iter()
        .enumerate()
        .filter(|(_, known)| names.iter().any(|name| name == *known))
        .fold(0, |mask, (number, _)| mask | (1 << number))
}

/// What to take away to leave only what `kept` lists, capabilities it cannot name included.
fn dropped(kept: &Capabilities) -> DroppedCapabilities {
    DroppedCapabilities {
        bounding: !mask(&kept.bounding),
        inheritable: !mask(&kept.inheritable),
        ambient: !mask(&kept.ambient),
    }
}

fn limit(limit: &Rlimit) -> Result<ResourceLimit, Status> {
    let resource = (0..)
        .zip(RLIMITS)
        .find_map(|(number, name)| (name == limit.r#type).then_some(number))
        .ok_or_else(|| {
            Status::new(
                Code::InvalidArgument,
                format!("there is no limit named '{}'", limit.r#type),
            )
        })?;
    Ok(ResourceLimit {
        resource,
        soft: limit.soft,
        hard: limit.hard,
    })
}

/// `without_list` is what a process that lists no capabilities loses.
fn command(
    process: Process,
    without_list: DroppedCapabilities,
    root: Option<String>,
) -> Result<(Command, Vec<String>), Status> {
    let argv = process
        .args
        .filter(|args| !args.is_empty())
        .ok_or_else(|| Status::new(Code::InvalidArgument, "the process has no args"))?;
    let User {
        uid,
        gid,
        umask,
        additional_gids,
        rest,
    } = process.user;
    if let Some(capabilities) = &process.capabilities {
        // The guest agent only takes capabilities away. Root has those of the bounding set without any of these.
        if uid != 0 && !capabilities.ambient.is_empty() {
            return Err(Status::new(
                Code::Unimplemented,
                format!(
                    "the guest agent cannot give user {uid} the capabilities {}",
                    capabilities.ambient.join(", ")
                ),
            ));
        }
    }
    let attributes = ProcessAttributes {
        uid,
        gid,
        groups: additional_gids,
        umask: umask.unwrap_or(DEFAULT_UMASK),
        signals: SignalState::default(),
        rlimits: process
            .rlimits
            .iter()
            .map(limit)
            .collect::<Result<_, Status>>()?,
        dropped_caps: process.capabilities.as_ref().map_or(without_list, dropped),
    };
    attributes
        .validate()
        .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))?;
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
            guest: GuestCommand {
                argv,
                env,
                cwd: process.cwd,
                root,
                process: attributes,
            },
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
        let config = parse(config.to_string().as_bytes())?;
        container(Path::new("/bundle"), "box", config)
    }

    #[test]
    fn a_plain_container_is_read_and_what_does_not_apply_is_named() {
        let container = check(|_| {}).unwrap();
        assert_eq!((container.place, container.pids), (Place::Alone, Pids::Own));
        assert_eq!(container.root, Path::new("/bundle/rootfs"));
        assert_eq!(
            container.command,
            Command {
                guest: GuestCommand {
                    argv: vec!["/bin/sh".into(), "-c".into(), "exit 3".into()],
                    env: vec![
                        ("PATH".into(), "/bin".into()),
                        ("EQUALS".into(), "a=b".into())
                    ],
                    cwd: "/srv".into(),
                    root: None,
                    process: ProcessAttributes {
                        groups: vec![0, 10],
                        rlimits: vec![ResourceLimit {
                            resource: 7,
                            soft: 1024,
                            hard: 1024
                        }],
                        dropped_caps: DroppedCapabilities {
                            bounding: !1,
                            inheritable: !0,
                            ambient: !0
                        },
                        ..ProcessAttributes::default()
                    },
                },
                terminal: None,
            }
        );
        assert_eq!(
            container.not_applied,
            ["process.noNewPrivileges", "linux.maskedPaths"]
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
        let cases: [(&str, Change); 11] = [
            ("ambient capabilities of a user", |c| {
                c["process"]["user"]["uid"] = json!(1000);
                c["process"]["capabilities"]["ambient"] = json!(["CAP_NET_BIND_SERVICE"]);
            }),
            ("mounts that the host makes later", |c| {
                c["mounts"] = json!([{"destination": "/data", "type": "bind", "source": "/srv", "options": ["rbind", "rslave"]}]);
            }),
            ("mounts for the host", |c| {
                c["mounts"] = json!([{"destination": "/data", "type": "bind", "source": "/srv", "options": ["rbind", "rshared"]}]);
            }),
            ("other owners of the files", |c| {
                c["mounts"] = json!([{"destination": "/data", "type": "bind", "source": "/srv", "options": ["rbind", "idmap"]}]);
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
            ("PID namespace", |c| {
                c["linux"]["namespaces"] = json!([{"type": "pid", "path": "/proc/1/ns/pid"}]);
            }),
            ("PID namespace of a sandbox", |c| {
                c["annotations"] = json!({"io.kubernetes.cri.sandbox-id": "box"});
                c["linux"]["namespaces"] = json!([{"type": "pid", "path": "/proc/1/ns/pid"}]);
            }),
            ("PID namespace of no process", |c| {
                c["annotations"] = json!({"io.kubernetes.cri.sandbox-id": "pod"});
                c["linux"]["namespaces"] = json!([{"type": "pid", "path": "/run/pidns/a"}]);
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
    fn a_container_of_a_pod_shares_the_namespaces_it_names() {
        let place = |sandbox: &str, namespaces: Value| {
            let has_network = namespaces.to_string().contains("network");
            let container = check(|c| {
                c["annotations"] = json!({"io.kubernetes.cri.sandbox-id": sandbox});
                c["linux"] = json!({"namespaces": namespaces});
                c["process"]["noNewPrivileges"] = json!(false);
            })
            .unwrap();
            assert_eq!(
                container.network,
                (sandbox == "box" && has_network).then(|| PathBuf::from("/run/netns/a"))
            );
            (container.place, container.pids, container.not_applied)
        };
        let network = json!({"type": "network", "path": "/run/netns/a"});
        assert_eq!(
            place(
                "box",
                json!([{"type": "pid"}, network, {"type": "ipc", "path": "/run/ipcns/a"}])
            ),
            (
                Place::Sandbox,
                Pids::Own,
                vec!["linux.namespaces.ipc".into()]
            )
        );
        let pod = Place::Pod {
            sandbox: "pod".into(),
        };
        assert_eq!(
            place(
                "pod",
                json!([{"type": "pid"}, {"type": "mount"}, {"type": "ipc"}, network])
            ),
            (pod.clone(), Pids::Own, vec!["linux.namespaces.ipc".into()])
        );
        assert_eq!(
            place("pod", json!([{"type": "pid", "path": "/proc/42/ns/pid"}])),
            (pod.clone(), Pids::Of(42), vec![])
        );
        assert_eq!(place("pod", json!([])), (pod, Pids::Guest, vec![]));
        assert_eq!(
            place("box", json!([])),
            (Place::Sandbox, Pids::Guest, vec![])
        );
    }

    #[test]
    fn files_of_the_host_are_read_in_order_and_an_option_without_effect_is_named() {
        let container = check(|c| {
            c["mounts"] = json!([
                {"destination": "/proc", "type": "proc", "source": "proc"},
                {"destination": "/data", "type": "bind", "source": "/srv", "options": ["rbind", "rprivate", "rw"]},
                {"destination": "/data/conf", "type": "none", "source": "conf", "options": ["nosuid", "bind", "ro"]},
                {"destination": "/last", "type": "bind", "source": "/last", "options": ["ro", "rw"]},
                {"destination": "/all", "type": "bind", "source": "/all", "options": ["rro"]}
            ]);
        })
        .unwrap();
        let bind = |source: &str, target: &str, read_only| HostBind {
            source: source.into(),
            target: target.into(),
            read_only,
        };
        assert_eq!(
            container.binds,
            [
                bind("/srv", "/data", false),
                bind("/bundle/conf", "/data/conf", true),
                bind("/last", "/last", false),
                bind("/all", "/all", true),
            ]
        );
        assert_eq!(
            container.not_applied[1..],
            ["mounts./data/conf.nosuid", "linux.maskedPaths"]
        );
    }

    /// The last of each kind, whose numbers are `RLIMIT_RTTIME` and `CAP_CHECKPOINT_RESTORE` in Linux.
    #[test]
    fn limits_and_capabilities_have_their_linux_numbers() {
        let process = check(|c| {
            c["process"]["rlimits"] =
                json!([{"type": "RLIMIT_RTTIME", "soft": 1, "hard": u64::MAX}]);
            c["process"]["capabilities"] = json!({
                "bounding": ["CAP_CHECKPOINT_RESTORE", "CAP_SYS_CHROOT", "CAP_OF_THE_FUTURE"]
            });
        })
        .unwrap()
        .command
        .guest
        .process;
        assert_eq!(
            process.rlimits,
            [ResourceLimit {
                resource: 15,
                soft: 1,
                hard: u64::MAX
            }]
        );
        assert_eq!(process.dropped_caps.bounding, !((1 << 40) | (1 << 18)));
    }

    #[test]
    fn an_exec_without_capabilities_has_those_of_the_container() {
        let container = check(|_| {}).unwrap().command;
        let exec = |capabilities: Value| {
            let process = json!({"args": ["ls"], "cwd": "/", "capabilities": capabilities});
            let (command, _) = exec_command(process.to_string().as_bytes(), &container).unwrap();
            command.guest.process.dropped_caps.bounding
        };
        assert_eq!(exec(Value::Null), !1);
        assert_eq!(exec(json!({"bounding": ["CAP_KILL"]})), !(1 << 5));
        assert_eq!(exec(json!({})), !0);
    }

    #[test]
    fn a_malformed_configuration_is_an_invalid_argument() {
        type Change = fn(&mut Value);
        let cases: [(&str, Change); 8] = [
            ("bind mount without a source", |c| {
                c["mounts"] = json!([{"destination": "/data", "type": "bind"}]);
            }),
            ("limit", |c| {
                c["process"]["rlimits"] = json!([{"type": "RLIMIT_LUCK", "soft": 1, "hard": 1}]);
            }),
            ("limits the wrong way round", |c| {
                c["process"]["rlimits"] = json!([{"type": "RLIMIT_CPU", "soft": 2, "hard": 1}]);
            }),
            ("umask", |c| c["process"]["user"]["umask"] = json!(0o1000)),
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
