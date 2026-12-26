//! The command line containerd runs the shim with.
//!
//! `start` binds a socket, leaves a copy of this program serving the task service on it, and prints where it is. `delete` cleans up after a shim that died. `-info` describes the runtime. `stand-in` is a process that stands for a container. With no action the program is the copy that serves, and its standard input is the bound socket. The contract is containerd's `core/runtime/v2/README.md` and `pkg/shim`.

use std::fs::Permissions;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::SystemTime;

use prost::Message;
use sha2::{Digest, Sha256};

use super::events::Publisher;
use super::log::Log;
use super::proto::{BootstrapParams, BootstrapResult, DeleteResponse, RuntimeInfo, RuntimeVersion};
use super::rootfs;
use super::spec::sandbox_of;
use super::stand_in;
use super::task::{stop_left_over, TaskService};
use super::ttrpc;
use crate::fabricd_runtime::{FabricDaemonConfig, FabricDaemonRuntime};
use crate::CONTRACT_REVISION;

/// The action with which this program stands for a container.
const STAND_IN: &str = "stand-in";

/// The runtime name containerd turns into this program's file name.
pub const RUNTIME: &str = "io.containerd.fabric.v2";

/// The version of the task service a shim started by a containerd that can choose reports.
const TASK_VERSION: i32 = 3;
/// Where containerd's own shims keep their sockets.
const SOCKET_DIR: &str = "/run/containerd/s";
const DEFAULT_DAEMON_SOCKET: &str = "/run/fabric/fabricd.sock";
/// More than containerd sends on standard input.
const MAX_STDIN_BYTES: u64 = 10 << 20;
/// `SIGKILL`, as an exit status.
const KILLED: u32 = 137;

const TTRPC_ADDRESS: &str = "TTRPC_ADDRESS";

/// The flags of containerd's `shim` package.
#[derive(Debug, Default, PartialEq, Eq)]
struct Flags {
    debug: bool,
    version: bool,
    info: bool,
    namespace: String,
    id: String,
    bundle: String,
    address: String,
    action: Option<String>,
}

/// Parse as Go's `flag` package does: one dash or two, a value after `=` or in the next argument, and flags only before the action.
fn parse(args: impl IntoIterator<Item = String>) -> Result<Flags, String> {
    let mut flags = Flags::default();
    // Accepted because containerd passes them, but there is nothing for them to do here.
    let mut unused = String::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let Some(name) = arg.strip_prefix('-') else {
            flags.action = Some(arg);
            break;
        };
        let name = name.strip_prefix('-').unwrap_or(name);
        let (name, value) = match name.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (name, None),
        };
        let switch = match name {
            "debug" => Some(&mut flags.debug),
            "v" | "version" => Some(&mut flags.version),
            "info" => Some(&mut flags.info),
            _ => None,
        };
        if let Some(switch) = switch {
            *switch = match value.as_deref() {
                None | Some("true" | "1") => true,
                Some("false" | "0") => false,
                Some(other) => return Err(format!("-{name} cannot be {other}")),
            };
            continue;
        }
        let target = match name {
            "namespace" => &mut flags.namespace,
            "id" => &mut flags.id,
            "bundle" => &mut flags.bundle,
            "address" => &mut flags.address,
            "socket" | "publish-binary" => &mut unused,
            _ => return Err(format!("flag provided but not defined: -{name}")),
        };
        *target = value
            .or_else(|| args.next())
            .ok_or_else(|| format!("flag needs an argument: -{name}"))?;
    }
    Ok(flags)
}

/// Run the shim with the process's own arguments.
pub fn main() -> ExitCode {
    let result = parse(std::env::args().skip(1)).and_then(|flags| run(&flags));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // containerd puts what a failed shim printed into its own error.
            eprintln!("containerd-shim-fabric-v2: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(flags: &Flags) -> Result<(), String> {
    if flags.version {
        println!(
            "containerd-shim-fabric-v2:\n  Version:  {}\n  Revision: {CONTRACT_REVISION}",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    if flags.info {
        return print(
            &RuntimeInfo {
                name: RUNTIME.into(),
                version: Some(RuntimeVersion {
                    version: env!("CARGO_PKG_VERSION").into(),
                    revision: CONTRACT_REVISION.into(),
                }),
                options: None,
            }
            .encode_to_vec(),
        );
    }
    if flags.action.as_deref() == Some(STAND_IN) {
        return stand_in::wait().map_err(|e| format!("read standard input: {e}"));
    }
    if flags.namespace.is_empty() {
        return Err("shim namespace cannot be empty".into());
    }
    match flags.action.as_deref() {
        Some("start") => start(flags),
        Some("delete") => delete(flags),
        None => serve(flags),
        Some(other) => Err(format!("unknown action '{other}'")),
    }
}

fn print(bytes: &[u8]) -> Result<(), String> {
    let mut stdout = std::io::stdout();
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("write the result: {e}"))
}

fn working_directory() -> Result<PathBuf, String> {
    std::env::current_dir().map_err(|e| format!("find the bundle: {e}"))
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|e| format!("start the async runtime: {e}"))
}

/// The connection to `fabricd`, configured by the environment containerd runs with. The initramfs of a microVM is kept in the bundle.
fn fabricd(bundle: &Path) -> FabricDaemonRuntime {
    let socket = std::env::var_os("FABRIC_DAEMON_SOCK")
        .map_or_else(|| PathBuf::from(DEFAULT_DAEMON_SOCKET), PathBuf::from);
    FabricDaemonRuntime::new(FabricDaemonConfig {
        work_dir: bundle.to_path_buf(),
        ..FabricDaemonConfig::host_default(socket)
    })
}

/// This program as a process that stands for a container.
fn stand_in_program() -> std::io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.arg(STAND_IN);
    Ok(command)
}

/// How containerd wants to be told where the shim listens.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    /// A protobuf `BootstrapResult`.
    Bootstrap,
    /// The JSON form containerd 1.7 to 2.2 read.
    Json,
    /// Only the address, which is all older ones read.
    Address,
}

/// What `start` was told on standard input, in the environment and by its flags.
#[derive(Debug, PartialEq, Eq)]
struct Launch {
    answer: Answer,
    socket_dir: PathBuf,
    ttrpc_address: Option<String>,
}

impl Launch {
    /// Older versions of containerd write the runtime's options where newer ones write `BootstrapParams`, so those count only when they name the same task as the flags.
    fn new(
        flags: &Flags,
        stdin: &[u8],
        max_version: Option<&str>,
        address: Option<String>,
    ) -> Self {
        let bootstrap = BootstrapParams::decode(stdin).ok().filter(|params| {
            !flags.id.is_empty()
                && params.instance_id == flags.id
                && params.namespace == flags.namespace
        });
        match bootstrap {
            Some(params) => Self {
                answer: Answer::Bootstrap,
                socket_dir: params
                    .socket_dir
                    .filter(|dir| !dir.is_empty())
                    .map_or_else(|| PathBuf::from(SOCKET_DIR), PathBuf::from),
                ttrpc_address: Some(params.containerd_ttrpc_address)
                    .filter(|address| !address.is_empty())
                    .or(address),
            },
            None => Self {
                answer: if max_version.is_some() {
                    Answer::Json
                } else {
                    Answer::Address
                },
                socket_dir: PathBuf::from(SOCKET_DIR),
                ttrpc_address: address,
            },
        }
    }

    fn print(&self, address: &str) -> Result<(), String> {
        match self.answer {
            Answer::Bootstrap => print(
                &BootstrapResult {
                    version: TASK_VERSION,
                    address: address.into(),
                    protocol: "ttrpc".into(),
                }
                .encode_to_vec(),
            ),
            Answer::Json => print(
                serde_json::json!({"version": 2, "address": address, "protocol": "ttrpc"})
                    .to_string()
                    .as_bytes(),
            ),
            Answer::Address => print(address.as_bytes()),
        }
    }
}

/// The same socket for the same task or sandbox of the same containerd, so that a second `start` finds the first.
fn socket_path(dir: &Path, flags: &Flags, id: &str) -> PathBuf {
    let task = Path::new(&flags.address).join(&flags.namespace).join(id);
    let digest: String = Sha256::digest(task.as_os_str().as_encoded_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    dir.join(digest)
}

fn start(flags: &Flags) -> Result<(), String> {
    if flags.id.is_empty() {
        return Err("shim id cannot be empty".into());
    }
    let mut stdin = Vec::new();
    std::io::stdin()
        .take(MAX_STDIN_BYTES)
        .read_to_end(&mut stdin)
        .map_err(|e| format!("read the bootstrap parameters: {e}"))?;
    let launch = Launch::new(
        flags,
        &stdin,
        std::env::var("MAX_SHIM_VERSION").ok().as_deref(),
        std::env::var(TTRPC_ADDRESS).ok(),
    );
    let bundle = working_directory()?;
    let sandbox = sandbox_of(&bundle).map_err(|e| e.message)?;
    let server = sandbox.as_deref().unwrap_or(&flags.id);
    let socket = socket_path(&launch.socket_dir, flags, server);
    let address = format!("unix://{}", socket.display());
    let failed = |e: std::io::Error| format!("listen on '{}': {e}", socket.display());

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&launch.socket_dir)
        .map_err(failed)?;
    if UnixStream::connect(&socket).is_ok() {
        return launch.print(&address);
    }
    if server != flags.id {
        return Err(format!(
            "the sandbox '{server}' of this container has no shim"
        ));
    }
    remove_if_present(&socket).map_err(failed)?;
    let listener = UnixListener::bind(&socket).map_err(failed)?;
    let started = std::fs::set_permissions(&socket, Permissions::from_mode(0o600))
        .and_then(|()| std::fs::write(bundle.join("address"), &address))
        .and_then(|()| spawn_server(flags, listener, launch.ttrpc_address.as_deref()))
        .map_err(|e| format!("start the server: {e}"));
    let served = started.and_then(|mut server| {
        launch.print(&address).inspect_err(|_| {
            // No one will ever call it.
            let _ = server.kill().and_then(|()| server.wait());
        })
    });
    if served.is_err() {
        let _ = std::fs::remove_file(&socket);
    }
    served
}

/// Start this program again to serve on `listener`, in a process group of its own so that signals for containerd's do not reach it.
fn spawn_server(
    flags: &Flags,
    listener: UnixListener,
    ttrpc_address: Option<&str>,
) -> std::io::Result<Child> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["-namespace", &flags.namespace, "-id", &flags.id])
        .args(["-address", &flags.address])
        .stdin(Stdio::from(OwnedFd::from(listener)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    if flags.debug {
        command.arg("-debug");
    }
    if let Some(address) = ttrpc_address {
        command.env(TTRPC_ADDRESS, address);
    }
    command.spawn()
}

fn serve(flags: &Flags) -> Result<(), String> {
    let bundle = working_directory()?;
    let log = Log::open(&bundle.join("log")).unwrap_or_else(|_| Log::none());
    let served = serve_task(flags, &bundle, &log);
    if let Err(e) = &served {
        log.error(e);
    }
    served
}

fn serve_task(flags: &Flags, bundle: &Path, log: &Log) -> Result<(), String> {
    let listener = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(UnixListener::from)
        .map_err(|e| format!("take the listening socket: {e}"))?;
    let socket = listener
        .local_addr()
        .ok()
        .and_then(|address| address.as_pathname().map(Path::to_path_buf))
        .ok_or("standard input is not a listening socket; containerd starts this program")?;
    let events = std::env::var(TTRPC_ADDRESS)
        .ok()
        .filter(|address| !address.is_empty())
        .map(|address| PathBuf::from(address.strip_prefix("unix://").unwrap_or(&address)));
    runtime()?.block_on(async {
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("take the listening socket: {e}"))?;
        let listener = tokio::net::UnixListener::from_std(listener)
            .map_err(|e| format!("take the listening socket: {e}"))?;
        let publisher = Publisher::new(flags.namespace.clone(), events, log.clone());
        let service = TaskService::new(
            fabricd(bundle),
            stand_in_program,
            publisher.clone(),
            log.clone(),
        );
        let stopped = service.stopped();
        ttrpc::serve(listener, Arc::new(service), stopped, log.clone()).await;
        publisher.flush().await;
        remove_if_present(&socket).map_err(|e| format!("remove '{}': {e}", socket.display()))
    })
}

/// Undo what a shim that is no longer there had done for a task, as far as it had got.
fn delete(flags: &Flags) -> Result<(), String> {
    let bundle = if flags.bundle.is_empty() {
        working_directory()?
    } else {
        PathBuf::from(&flags.bundle)
    };
    runtime()?.block_on(stop_left_over(&fabricd(&bundle), &bundle))?;
    let root = bundle.join("rootfs");
    rootfs::clean_up(&root).map_err(|e| format!("unmount '{}': {e}", root.display()))?;
    match std::fs::read_to_string(bundle.join("address")) {
        Ok(address) => {
            let socket = address.strip_prefix("unix://").unwrap_or(&address);
            remove_if_present(Path::new(socket)).map_err(|e| format!("remove '{socket}': {e}"))?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("read the shim's address: {e}")),
    }
    print(
        &DeleteResponse {
            pid: 0,
            exit_status: KILLED,
            exited_at: Some(SystemTime::now().into()),
        }
        .encode_to_vec(),
    )
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &[&str]) -> Result<Flags, String> {
        parse(args.iter().map(|arg| (*arg).to_string()))
    }

    #[test]
    fn flags_are_read_as_go_reads_them() {
        let expected = Flags {
            debug: true,
            namespace: "k8s.io".into(),
            id: "box".into(),
            address: "/run/containerd/containerd.sock".into(),
            action: Some("start".into()),
            ..Flags::default()
        };
        let separate = [
            "-namespace",
            "k8s.io",
            "-address",
            "/run/containerd/containerd.sock",
            "-publish-binary",
            "/usr/bin/containerd",
            "-id",
            "box",
            "-debug",
            "start",
        ];
        assert_eq!(parsed(&separate), Ok(expected));
        let joined = parsed(&["--id=box", "-debug=false", "delete", "-id", "other"]).unwrap();
        assert_eq!(
            (joined.id.as_str(), joined.debug, joined.action.as_deref()),
            ("box", false, Some("delete"))
        );
        assert!(parsed(&["-id"]).is_err());
        assert!(parsed(&["-nonsense", "start"]).is_err());
    }

    fn flags() -> Flags {
        Flags {
            namespace: "default".into(),
            id: "box".into(),
            address: "/run/containerd/containerd.sock".into(),
            ..Flags::default()
        }
    }

    #[test]
    fn the_answer_follows_the_containerd_that_asks() {
        let params = |id: &str| BootstrapParams {
            instance_id: id.into(),
            namespace: "default".into(),
            containerd_ttrpc_address: "/run/new.sock".into(),
            containerd_grpc_address: String::new(),
            socket_dir: Some("/run/other".into()),
        };
        let env = Some("/run/env.sock".to_string());
        let new = |stdin: &[u8], max| Launch::new(&flags(), stdin, max, env.clone());

        assert_eq!(
            new(&params("box").encode_to_vec(), Some("5")),
            Launch {
                answer: Answer::Bootstrap,
                socket_dir: "/run/other".into(),
                ttrpc_address: Some("/run/new.sock".into()),
            }
        );
        let legacy = |answer| Launch {
            answer,
            socket_dir: SOCKET_DIR.into(),
            ttrpc_address: env.clone(),
        };
        // Runtime options, which can decode as the parameters by accident but name another task.
        assert_eq!(
            new(&params("not-this").encode_to_vec(), Some("5")),
            legacy(Answer::Json)
        );
        assert_eq!(new(b"\xff\xff", Some("5")), legacy(Answer::Json));
        assert_eq!(new(b"", None), legacy(Answer::Address));
    }

    /// The value is that of containerd's `shim.SocketAddress`: the hash of `/run/containerd/containerd.sock/default/box`.
    #[test]
    fn the_socket_name_is_a_hash_of_the_task() {
        let path = socket_path(Path::new("/s"), &flags(), "box");
        let name = path.file_name().unwrap().to_str().unwrap();
        assert_eq!(
            name,
            "b6933325e7796c00f7def06680d4441edceafe6e24835729fba201193a7a8bf1"
        );
    }
}
