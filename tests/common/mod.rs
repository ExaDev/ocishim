//! A stand-in for `fabricd`'s control socket.
//!
//! Requests are read, and replies written, as raw CBOR with the variant and field indices of `fabric-node`'s `DaemonControlReq` and `DaemonControlResp`, so a wrong index in the crate's own wire types fails here instead of being mirrored.

// Each test binary compiles this module and uses its own part of it.
#![allow(dead_code)]

#[cfg(target_os = "linux")]
pub mod containerd;
#[cfg(unix)]
pub mod live;
pub mod task;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};

// The request indices, read from `DaemonControlReq` in `fabric-node/src/daemon.rs` and never from the crate under test.
pub const STATUS: u32 = 0;
pub const VM_BOOT: u32 = 7;
pub const VM_LIST: u32 = 8;
pub const VM_SNAPSHOT: u32 = 9;
pub const VM_STOP: u32 = 10;
pub const VM_WAIT: u32 = 16;
pub const VM_BOOT_INTERACTIVE: u32 = 17;
pub const VM_EXEC: u32 = 18;
pub const VM_SHELL: u32 = 19;
pub const VM_SIGNAL: u32 = 36;
pub const VM_REPLACE_SECRETS: u32 = 38;
pub const VM_ATTACH_BIND: u32 = 39;
pub const VM_PUBLISH_PORT: u32 = 40;
pub const VM_DETACH_BIND: u32 = 57;

const STATUS_REPLY: u32 = 0;
const ACK: u32 = 6;
const ERROR: u32 = 7;
const VM_INFO: u32 = 8;
const VM_LIST_REPLY: u32 = 9;
const VM_SNAPSHOTTED: u32 = 10;
const VM_OUTPUT: u32 = 16;
const GUEST_EXEC: u32 = 18;
const STREAM_READY: u32 = 19;
const VM_PORT_PUBLISHED: u32 = 32;

/// What the daemon has to understand to run a pod, by the names in `fabric-node/src/capabilities.rs`.
pub const CAPABILITIES: [&str; 5] = [
    "process_state",
    "vm_signal",
    "exec_root",
    "pid_namespace",
    "join_pid_namespace",
];

/// What it has to understand to give a running pod secrets, bind mounts and published ports.
pub const GIVING: [&str; 3] = ["vm_secrets", "vm_binds", "vm_publish"];

/// What it has to understand to take a bind mount away from a running microVM.
pub const UNBINDING: &str = "vm_unbind";

/// What it has to understand to have a microVM take the place of a network namespace.
pub const NETWORK: &str = "vm_network_namespace";

/// A target at which no guest mounts anything.
pub const REFUSED_TARGET: &str = "/refused";

/// The port the daemon chooses when it is asked for any.
pub const FREE_PORT: u16 = 49152;

/// Where the guest agent mounts the directory that `VmBootInteractive` shares, from `fabric-guest-init/src/pid1.rs`.
const SHARED: &str = "/workspace";

pub const VM_ID: &str = "0a0b0c0d0e0f00010203040506070809";

/// The host the daemon runs on, unless a test names another.
pub const HOST_ID: [u8; 32] = [0x7c; 32];

/// The address the daemon gives a microVM that has a name.
pub const WG_VIP: &str = "fd12:3456:789a:1:2:3:4:5";

/// The root a snapshot of the microVM has.
pub const SNAPSHOT_ROOT: [u8; 32] = [0x5a; 32];

/// How the daemon answers `VmWait`.
#[derive(Clone)]
pub enum Wait {
    /// The guest powered off, and this is what it wrote to its serial console.
    Exited(String),
    /// The time ran out first, with what the console held by then.
    TimedOut(String),
    /// The daemon refuses the request.
    Refuse(&'static str),
}

/// One decoded CBOR value, as much of the model as the control protocol uses.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i128),
    Text(String),
    Bytes(Vec<u8>),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
}

pub fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

pub fn texts(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|s| text(s)).collect())
}

pub fn ints(items: &[i128]) -> Value {
    Value::Array(items.iter().copied().map(Value::Int).collect())
}

/// An environment as the requests carry it.
pub fn variables(items: &[(&str, &str)]) -> Value {
    let pair = |(name, value): &(&str, &str)| Value::Array(vec![text(name), text(value)]);
    Value::Array(items.iter().map(pair).collect())
}

/// A structure whose fields are numbered from 1, as those of `fabric_schema::exec` are.
pub fn numbered(fields: Vec<Value>) -> Value {
    Value::Map((1..).map(Value::Int).zip(fields).collect())
}

/// `ProcessAttributes` with this user, group, supplementary groups and umask, and nothing else set.
pub fn attributes(uid: i128, gid: i128, groups: &[i128], umask: i128) -> Value {
    numbered(vec![
        Value::Int(uid),
        Value::Int(gid),
        ints(groups),
        Value::Int(umask),
        numbered(vec![Value::Int(0), Value::Int(0)]),
        Value::Array(Vec::new()),
        numbered(vec![Value::Int(0), Value::Int(0), Value::Int(0)]),
    ])
}

fn value(d: &mut Decoder<'_>) -> Value {
    match d.datatype().expect("cbor type") {
        Type::Null => {
            d.null().expect("null");
            Value::Null
        }
        Type::Bool => Value::Bool(d.bool().expect("bool")),
        Type::String => text(d.str().expect("text")),
        Type::Bytes => Value::Bytes(d.bytes().expect("bytes").to_vec()),
        Type::Array => {
            let len = d.array().expect("array").expect("definite array");
            Value::Array((0..len).map(|_| value(d)).collect())
        }
        Type::Map => {
            let len = d.map().expect("map").expect("definite map");
            Value::Map((0..len).map(|_| (value(d), value(d))).collect())
        }
        _ => Value::Int(d.int().expect("integer").into()),
    }
}

/// A control request: its variant index and its fields in index order. Trailing absent options may be missing.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub op: u32,
    pub fields: Vec<Value>,
}

impl Request {
    pub fn field(&self, index: usize) -> &Value {
        self.fields.get(index).unwrap_or(&Value::Null)
    }
}

/// What the guest does with an exec or a shell.
#[derive(Clone)]
pub enum Guest {
    /// Finish a `VmExec` with this result.
    Exec {
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    /// Run a `VmShell`: send every standard input chunk back on standard output, report sizes on standard error, and exit with this code at end of input.
    Echo { exit_code: i32 },
    /// Run a `VmShell` that writes this and exits.
    Print {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_code: i32,
    },
    /// Refuse the request.
    Refuse(&'static str),
    /// Accept a `VmShell` and end the stream without an exit status, as a guest that dies does.
    Vanish,
    /// Run a `VmShell` that says nothing and ends with the first signal it gets.
    Stay,
    /// Run a `VmShell` that names each signal it gets on standard output, and ends only with `SIGKILL`.
    Trap,
    /// Run a `VmShell` that ends with 0 if this file has this content, with 1 if it has another, and with 2 if there is no such file in the root the command was given.
    Holds { path: String, content: String },
    /// Run a `VmShell` that prints the arguments of every command in its PID namespace, itself included, one per line in alphabetical order.
    Processes,
    /// Run a `VmShell` that sends this signal to the commands with these arguments in its PID namespace, and ends with 0, or with 1 if there is none.
    Signal { number: i128, command: String },
    /// Choose by the arguments of a `VmShell`.
    Choose(fn(&[String]) -> Guest),
}

/// A command that the guest runs.
///
/// The end of the first process of a PID namespace does not end the others here, as it does in a real guest, so a shim that leaves them behind is noticed.
struct Running {
    argv: String,
    /// The id of the command whose PID namespace it is in, or `None` for that of the guest agent.
    pids: Option<Vec<u8>>,
    /// Where signals to it go.
    signals: mpsc::UnboundedSender<i128>,
}

/// A file or directory of the host at a path of the microVM, or of a container that has the directory `root` there.
struct Bind {
    root: Value,
    target: String,
    source: PathBuf,
}

/// What the daemon remembers between connections.
struct Daemon {
    guest: Guest,
    requests: Mutex<Vec<Request>>,
    /// Whether the microVM runs. A shell ends when it stops.
    running: watch::Sender<bool>,
    refuse_stop: Mutex<bool>,
    /// Whether to refuse what a running microVM is given.
    refuse_gifts: Mutex<bool>,
    wait: Mutex<Wait>,
    /// The initramfs of each `VmBoot`, read when the request arrives: the runtime removes the file once the run is over.
    boot_initrds: Mutex<Vec<Vec<u8>>>,
    /// The running commands by id.
    commands: Mutex<BTreeMap<Vec<u8>, Running>>,
    /// How many signals to refuse as a guest does that has not started the command yet.
    refuse_signals: Mutex<u32>,
    /// What of the host is mounted, in the order in which that was done.
    binds: Mutex<Vec<Bind>>,
    /// The capabilities it reports, or none if it is older than the list.
    capabilities: Mutex<Option<Vec<&'static str>>>,
    host_id: Mutex<[u8; 32]>,
    /// Whether to boot a microVM without telling its address.
    withhold_address: Mutex<bool>,
}

pub struct FakeFabricd {
    pub socket: PathBuf,
    daemon: Arc<Daemon>,
    task: tokio::task::JoinHandle<()>,
}

impl FakeFabricd {
    pub fn start(dir: &Path, guest: Guest) -> Self {
        let socket = dir.join("fabricd.sock");
        let listener = UnixListener::bind(&socket).expect("bind fake fabricd");
        let daemon = Arc::new(Daemon {
            guest,
            requests: Mutex::default(),
            running: watch::Sender::new(false),
            refuse_stop: Mutex::new(false),
            refuse_gifts: Mutex::new(false),
            wait: Mutex::new(Wait::Exited(String::new())),
            boot_initrds: Mutex::default(),
            commands: Mutex::default(),
            refuse_signals: Mutex::default(),
            binds: Mutex::default(),
            capabilities: Mutex::new(Some(
                [&CAPABILITIES[..], &GIVING, &[UNBINDING, NETWORK]].concat(),
            )),
            host_id: Mutex::new(HOST_ID),
            withhold_address: Mutex::new(false),
        });
        let shared = Arc::clone(&daemon);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, Arc::clone(&shared)));
            }
        });
        Self {
            socket,
            daemon,
            task,
        }
    }

    pub fn requests(&self, op: u32) -> Vec<Request> {
        self.daemon
            .requests
            .lock()
            .expect("request log")
            .iter()
            .filter(|r| r.op == op)
            .cloned()
            .collect()
    }

    /// The variant index of every request, in the order they came.
    pub fn operations(&self) -> Vec<u32> {
        let requests = self.daemon.requests.lock().expect("request log");
        requests.iter().map(|request| request.op).collect()
    }

    pub fn is_running(&self) -> bool {
        *self.daemon.running.borrow()
    }

    /// What to answer `VmWait` with.
    pub fn set_wait(&self, wait: Wait) {
        *self.daemon.wait.lock().expect("wait") = wait;
    }

    /// The initramfs files the `VmBoot` requests named, as they were when each arrived.
    pub fn boot_initrds(&self) -> Vec<Vec<u8>> {
        self.daemon.boot_initrds.lock().expect("initrds").clone()
    }

    /// The `VmSignal` requests.
    pub fn signals(&self) -> Vec<Request> {
        self.requests(VM_SIGNAL)
    }

    /// Refuse the next `count` signals although their command runs.
    pub fn refuse_signals(&self, count: u32) {
        *self.daemon.refuse_signals.lock().expect("refuse_signals") = count;
    }

    /// Report these capabilities, or no list at all as a daemon does that is older than it.
    pub fn report(&self, capabilities: Option<Vec<&'static str>>) {
        *self.daemon.capabilities.lock().expect("capabilities") = capabilities;
    }

    /// The targets of what of the host is mounted, in the order in which that was done.
    pub fn bound(&self) -> Vec<String> {
        let binds = self.daemon.binds.lock().expect("binds");
        binds.iter().map(|bind| bind.target.clone()).collect()
    }

    /// Whether to answer `VmReplaceSecrets`, `VmAttachBind`, `VmDetachBind` and `VmPublishPort` with an error.
    pub fn refuse_gifts(&self, refuse: bool) {
        *self.daemon.refuse_gifts.lock().expect("refuse_gifts") = refuse;
    }

    /// Whether to answer `VmStop` with an error and leave the microVM running.
    pub fn set_host_id(&self, host_id: [u8; 32]) {
        *self.daemon.host_id.lock().expect("host id") = host_id;
    }

    pub fn withhold_address(&self) {
        *self.daemon.withhold_address.lock().expect("address") = true;
    }

    pub fn refuse_stop(&self, refuse: bool) {
        *self.daemon.refuse_stop.lock().expect("refuse_stop") = refuse;
    }
}

impl Drop for FakeFabricd {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_frame(stream: &mut UnixStream) -> Option<Vec<u8>> {
    let len = stream.read_u32().await.ok()?;
    let mut buf = vec![0; usize::try_from(len).expect("length")];
    stream.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

async fn write_frame(stream: &mut UnixStream, payload: &[u8]) {
    stream
        .write_u32(u32::try_from(payload.len()).expect("length"))
        .await
        .expect("frame length");
    stream.write_all(payload).await.expect("frame");
}

/// `[index, [fields...]]`, the form a derived `minicbor` enum has.
fn variant(index: u32, fields: u64, write: impl FnOnce(&mut Encoder<&mut Vec<u8>>)) -> Vec<u8> {
    let mut out = Vec::new();
    let mut e = Encoder::new(&mut out);
    e.array(2).expect("vec").u32(index).expect("vec");
    e.array(fields).expect("vec");
    write(&mut e);
    out
}

fn error(message: &str) -> Vec<u8> {
    variant(ERROR, 1, |e| {
        e.str(message).expect("vec");
    })
}

fn vm_info(e: &mut Encoder<&mut Vec<u8>>, wg_vip: Option<&str>) {
    // Later optional fields such as the owner node are present, as they are from a real daemon.
    e.map(if wg_vip.is_some() { 8 } else { 7 }).expect("vec");
    e.u8(1).expect("vec").str(VM_ID).expect("vec");
    e.u8(2).expect("vec").str("core.kvm").expect("vec");
    e.u8(3)
        .expect("vec")
        .str("Running (KVM-Interactive)")
        .expect("vec");
    e.u8(4).expect("vec").u32(1).expect("vec");
    e.u8(5).expect("vec").u64(256 << 20).expect("vec");
    e.u8(6).expect("vec").u64(1).expect("vec");
    e.u8(8).expect("vec").str("example-host").expect("vec");
    if let Some(wg_vip) = wg_vip {
        e.u8(15).expect("vec").str(wg_vip).expect("vec");
    }
}

fn shell_bytes(kind: u32, data: &[u8]) -> Vec<u8> {
    variant(kind, 1, |e| {
        e.bytes(data).expect("vec");
    })
}

fn shell_exit(code: i32) -> Vec<u8> {
    variant(4, 1, |e| {
        e.i32(code).expect("vec");
    })
}

async fn serve(mut stream: UnixStream, daemon: Arc<Daemon>) {
    while let Some(frame) = read_frame(&mut stream).await {
        let mut d = Decoder::new(&frame);
        assert_eq!(d.array().expect("request"), Some(2));
        let op = d.u32().expect("request index");
        let Value::Array(fields) = value(&mut d) else {
            panic!("request {op} has no field array");
        };
        let request = Request { op, fields };
        daemon
            .requests
            .lock()
            .expect("request log")
            .push(request.clone());
        match op {
            STATUS => {
                let capabilities = daemon.capabilities.lock().expect("capabilities").clone();
                let reply = variant(STATUS_REPLY, 1, |e| {
                    e.map(if capabilities.is_some() { 4 } else { 3 })
                        .expect("vec");
                    e.u8(1).expect("vec").str("example-host").expect("vec");
                    let host_id = daemon.host_id.lock().expect("host id");
                    let host_id: String = host_id.iter().map(|b| format!("{b:02x}")).collect();
                    e.u8(2).expect("vec").str(&host_id).expect("vec");
                    e.u8(14).expect("vec").array(0).expect("vec");
                    if let Some(names) = &capabilities {
                        e.u8(17).expect("vec").encode(names).expect("vec");
                    }
                });
                write_frame(&mut stream, &reply).await;
            }
            VM_BOOT | VM_BOOT_INTERACTIVE => {
                if op == VM_BOOT {
                    let Value::Text(initrd) = request.field(1) else {
                        panic!("VmBoot without an initrd in {request:?}");
                    };
                    let initrd = std::fs::read(initrd).expect("the initrd exists at boot");
                    daemon.boot_initrds.lock().expect("initrds").push(initrd);
                }
                daemon.running.send_replace(true);
                // Only a microVM with a name has an address.
                let is_named = op == VM_BOOT_INTERACTIVE
                    && matches!(request.fields.get(8), Some(Value::Text(_)));
                let withholds = *daemon.withhold_address.lock().expect("address");
                let wg_vip = (is_named && !withholds).then_some(WG_VIP);
                let reply = variant(VM_INFO, 1, |e| vm_info(e, wg_vip));
                write_frame(&mut stream, &reply).await;
            }
            VM_LIST => {
                let running = *daemon.running.borrow();
                let reply = variant(VM_LIST_REPLY, 1, |e| {
                    e.array(u64::from(running)).expect("vec");
                    if running {
                        vm_info(e, None);
                    }
                });
                write_frame(&mut stream, &reply).await;
            }
            VM_SNAPSHOT => {
                let reply = if *daemon.running.borrow() {
                    variant(VM_SNAPSHOTTED, 2, |e| {
                        e.str(VM_ID).expect("vec");
                        e.bytes(&SNAPSHOT_ROOT).expect("vec");
                    })
                } else {
                    error("no such microVM")
                };
                write_frame(&mut stream, &reply).await;
            }
            VM_WAIT => {
                let wait = daemon.wait.lock().expect("wait").clone();
                let output = |exited: bool, serial: &str| {
                    variant(VM_OUTPUT, 2, |e| {
                        e.bool(exited).expect("vec");
                        e.str(serial).expect("vec");
                    })
                };
                let reply = match wait {
                    Wait::Exited(serial) => output(true, &serial),
                    Wait::TimedOut(serial) => output(false, &serial),
                    Wait::Refuse(message) => error(message),
                };
                write_frame(&mut stream, &reply).await;
            }
            VM_STOP => {
                let refused = *daemon.refuse_stop.lock().expect("refuse_stop");
                let reply = if refused {
                    error("the microVM does not stop")
                } else if daemon.running.send_replace(false) {
                    daemon.binds.lock().expect("binds").clear();
                    variant(ACK, 0, |_| {})
                } else {
                    error("no such microVM")
                };
                write_frame(&mut stream, &reply).await;
            }
            VM_REPLACE_SECRETS | VM_ATTACH_BIND | VM_DETACH_BIND | VM_PUBLISH_PORT => {
                let refused = *daemon.refuse_gifts.lock().expect("refuse_gifts");
                let reply = if refused {
                    error("the microVM does not take this")
                } else if let Err(message) = change_binds(&daemon, &request) {
                    error(message)
                } else if op == VM_PUBLISH_PORT {
                    variant(VM_PORT_PUBLISHED, 2, |e| {
                        let Value::Int(port) = request.field(1) else {
                            panic!("no host port in {request:?}");
                        };
                        let port = match u16::try_from(*port).expect("port") {
                            0 => FREE_PORT,
                            port => port,
                        };
                        e.u16(port).expect("vec");
                        // The peers that offer the port later.
                        e.array(1).expect("vec").str("example-peer").expect("vec");
                    })
                } else {
                    variant(ACK, 0, |_| {})
                };
                write_frame(&mut stream, &reply).await;
            }
            VM_EXEC => {
                let reply = match &daemon.guest {
                    Guest::Exec {
                        exit_code,
                        stdout,
                        stderr,
                    } => variant(GUEST_EXEC, 3, |e| {
                        e.i32(*exit_code).expect("vec");
                        e.bytes(stdout).expect("vec");
                        e.bytes(stderr).expect("vec");
                    }),
                    Guest::Refuse(message) => error(message),
                    _ => error("this guest only runs shells"),
                };
                write_frame(&mut stream, &reply).await;
            }
            VM_SHELL => {
                let mut running = daemon.running.subscribe();
                let guest = match &daemon.guest {
                    Guest::Choose(choose) => choose(&command(request.field(1))),
                    guest => guest.clone(),
                };
                let guest = match guest {
                    Guest::Holds { path, content } => {
                        let found = file_in_guest(&daemon, request.field(9), &path);
                        Guest::Print {
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            exit_code: match found {
                                Some(found) if found == content.as_bytes() => 0,
                                Some(_) => 1,
                                None => 2,
                            },
                        }
                    }
                    guest => guest,
                };
                let argv = command(request.field(1)).join(" ");
                let Value::Bytes(id) = request.field(7).clone() else {
                    panic!("a shell without an id cannot be signalled: {request:?}");
                };
                assert_eq!(id.len(), 16);
                let pids = match pid_namespace(&daemon, &id, &request) {
                    Ok(pids) => pids,
                    Err(message) => return write_frame(&mut stream, &error(message)).await,
                };
                let (sender, signals) = mpsc::unbounded_channel();
                daemon.commands.lock().expect("commands").insert(
                    id.clone(),
                    Running {
                        argv,
                        pids: pids.clone(),
                        signals: sender,
                    },
                );
                let guest = act_on_processes(&daemon, pids.as_ref(), guest);
                tokio::select! {
                    () = shell(stream, guest, signals) => {}
                    _ = running.wait_for(|running| !*running) => {}
                }
                daemon.commands.lock().expect("commands").remove(&id);
                return;
            }
            VM_SIGNAL => {
                let reply = match signal(&daemon, &request) {
                    Ok(()) => variant(ACK, 0, |_| {}),
                    Err(message) => error(message),
                };
                write_frame(&mut stream, &reply).await;
            }
            other => write_frame(&mut stream, &error(&format!("no request {other} here"))).await,
        }
    }
}

/// The PID namespace that the `VmShell` of the command `id` asks for, or why the guest starts nothing.
fn pid_namespace(
    daemon: &Daemon,
    id: &[u8],
    request: &Request,
) -> Result<Option<Vec<u8>>, &'static str> {
    match (request.field(10), request.field(11)) {
        (Value::Null | Value::Bool(false), Value::Null) => Ok(None),
        (Value::Bool(true), Value::Null) => Ok(Some(id.to_vec())),
        (Value::Null | Value::Bool(false), Value::Bytes(other)) => {
            assert_eq!(other.len(), 16);
            let commands = daemon.commands.lock().expect("commands");
            commands
                .get(other)
                .map(|other| other.pids.clone())
                .ok_or("no command with this id is running")
        }
        (Value::Bool(true), Value::Bytes(_)) => Err("both a PID namespace of its own and another"),
        other => panic!("the PID namespace {other:?}"),
    }
}

/// Do what `guest` does with the commands in the PID namespace `pids`, if that is what it does.
fn act_on_processes(daemon: &Daemon, pids: Option<&Vec<u8>>, guest: Guest) -> Guest {
    let commands = daemon.commands.lock().expect("commands");
    let seen = || {
        commands
            .values()
            .filter(|other| other.pids.as_ref() == pids)
    };
    let (stdout, exit_code) = match guest {
        Guest::Processes => {
            let mut lines: Vec<&str> = seen().map(|other| other.argv.as_str()).collect();
            lines.sort_unstable();
            (lines.join("\n").into_bytes(), 0)
        }
        Guest::Signal { number, command } => {
            let mut exit_code = 1;
            for other in seen().filter(|other| other.argv == command) {
                other.signals.send(number).expect("a running command");
                exit_code = 0;
            }
            (Vec::new(), exit_code)
        }
        guest => return guest,
    };
    Guest::Print {
        stdout,
        stderr: Vec::new(),
        exit_code,
    }
}

/// Do what a `VmAttachBind` or `VmDetachBind` asks for, and nothing for any other request.
fn change_binds(daemon: &Daemon, request: &Request) -> Result<(), &'static str> {
    let mut binds = daemon.binds.lock().expect("binds");
    match (request.op, request.field(1), request.field(2)) {
        (VM_ATTACH_BIND, Value::Text(source), Value::Text(target)) => {
            let root = request.field(4).clone();
            if let Value::Text(root) = &root {
                let dir = shared_dir(daemon, root);
                assert!(dir.is_dir(), "the guest refuses the root {dir:?}");
            }
            if target == REFUSED_TARGET {
                return Err("the guest cannot mount this");
            }
            binds.push(Bind {
                root,
                target: target.clone(),
                source: source.into(),
            });
        }
        (VM_DETACH_BIND, Value::Text(target), root) => {
            let last = binds
                .iter()
                .rposition(|bind| bind.target == *target && bind.root == *root);
            binds.remove(last.ok_or("nothing is mounted there")?);
        }
        _ => {}
    }
    Ok(())
}

/// The last request that started the microVM.
fn boot(daemon: &Daemon) -> Request {
    let requests = daemon.requests.lock().expect("request log");
    let boot = requests.iter().rev().find(|r| r.op == VM_BOOT_INTERACTIVE);
    boot.expect("a running microVM").clone()
}

/// Where the directory `root` of the guest, which is in the shared one, is on the host.
fn shared_dir(daemon: &Daemon, root: &str) -> PathBuf {
    let below = Path::new(root)
        .strip_prefix(SHARED)
        .expect("a root in the shared directory");
    match boot(daemon).field(6) {
        Value::Text(shared) => Path::new(shared).join(below),
        other => panic!("the microVM shares {other:?}"),
    }
}

/// What a command sees at the absolute `path` when its request names this `root`: a file of the host if that is mounted there, or else one of the initramfs without a root, and one of the shared directory below it.
fn file_in_guest(daemon: &Daemon, root: &Value, path: &str) -> Option<Vec<u8>> {
    let bound = {
        let binds = daemon.binds.lock().expect("binds");
        let of_root = binds.iter().rev().filter(|bind| bind.root == *root);
        of_root
            .filter_map(|bind| {
                let below = Path::new(path).strip_prefix(&bind.target).ok()?;
                // Joining an empty path would add a slash, which a file cannot have.
                let is_target = below.as_os_str().is_empty();
                Some(if is_target {
                    bind.source.clone()
                } else {
                    bind.source.join(below)
                })
            })
            .next()
    };
    if let Some(bound) = bound {
        return std::fs::read(bound).ok();
    }
    let path = path.strip_prefix('/').expect("an absolute path");
    match (root, boot(daemon).field(1)) {
        (Value::Null, Value::Text(initrd)) => {
            file_in_cpio(&std::fs::read(initrd).expect("initramfs"), path)
        }
        (Value::Text(root), _) => {
            let root = shared_dir(daemon, root);
            assert!(root.is_dir(), "the guest refuses the root {root:?}");
            std::fs::read(root.join(path)).ok()
        }
        other => panic!("no root for a command in {other:?}"),
    }
}

/// The content of the file `path` of a `newc` archive.
fn file_in_cpio(mut archive: &[u8], path: &str) -> Option<Vec<u8>> {
    const HEADER: usize = 110;
    loop {
        let field = |index: usize| {
            let digits = &archive[6 + 8 * index..][..8];
            let digits = std::str::from_utf8(digits).expect("hexadecimal");
            usize::from_str_radix(digits, 16).expect("hexadecimal")
        };
        let (size, name_size) = (field(6), field(11));
        let name = &archive[HEADER..HEADER + name_size - 1];
        let start = (HEADER + name_size).next_multiple_of(4);
        if name == path.as_bytes() {
            return Some(archive[start..start + size].to_vec());
        }
        if name == b"TRAILER!!!" {
            return None;
        }
        archive = &archive[(start + size).next_multiple_of(4)..];
    }
}

/// Deliver a `VmSignal`, or say as the guest does why not.
fn signal(daemon: &Daemon, request: &Request) -> Result<(), &'static str> {
    let [Value::Text(vm), Value::Bytes(id), Value::Int(number), Value::Bool(_)] =
        request.fields.as_slice()
    else {
        panic!("a signal of another form: {request:?}");
    };
    if vm != VM_ID {
        return Err("no such microVM");
    }
    let commands = daemon.commands.lock().expect("commands");
    let command = commands
        .get(id)
        .ok_or("no command with this id is running")?;
    let mut refuse = daemon.refuse_signals.lock().expect("refuse_signals");
    if *refuse > 0 {
        *refuse -= 1;
        return Err("no command with this id is running");
    }
    // Fails for a command that is ending, which is a zombie to a real guest.
    let _ = command.signals.send(*number);
    Ok(())
}

/// The arguments of a shell.
fn command(argv: &Value) -> Vec<String> {
    let Value::Array(argv) = argv else {
        panic!("a shell without arguments");
    };
    argv.iter()
        .map(|arg| match arg {
            Value::Text(arg) => arg.clone(),
            other => panic!("the argument {other:?}"),
        })
        .collect()
}

fn killed_by(signal: i128) -> Vec<u8> {
    shell_exit(128 + i32::try_from(signal).expect("a signal"))
}

async fn shell(mut stream: UnixStream, guest: Guest, mut signals: mpsc::UnboundedReceiver<i128>) {
    if let Guest::Refuse(message) = guest {
        return write_frame(&mut stream, &error(message)).await;
    }
    write_frame(&mut stream, &variant(STREAM_READY, 0, |_| {})).await;
    match guest {
        Guest::Echo { exit_code } => {
            while let Some(frame) = read_frame(&mut stream).await {
                let mut d = Decoder::new(&frame);
                assert_eq!(d.array().expect("shell frame"), Some(2));
                let kind = d.u32().expect("shell frame index");
                let Value::Array(fields) = value(&mut d) else {
                    panic!("shell frame {kind} has no field array");
                };
                match (kind, fields.as_slice()) {
                    (0, [Value::Bytes(data)]) => {
                        write_frame(&mut stream, &shell_bytes(1, data)).await;
                    }
                    (5, [Value::Int(rows), Value::Int(cols)]) => {
                        let size = format!("{rows}x{cols}");
                        write_frame(&mut stream, &shell_bytes(2, size.as_bytes())).await;
                    }
                    (3, []) => {
                        write_frame(&mut stream, &shell_exit(exit_code)).await;
                        return;
                    }
                    other => panic!("unexpected shell frame {other:?}"),
                }
            }
        }
        Guest::Print {
            stdout,
            stderr,
            exit_code,
        } => {
            write_frame(&mut stream, &shell_bytes(1, &stdout)).await;
            write_frame(&mut stream, &shell_bytes(2, &stderr)).await;
            write_frame(&mut stream, &shell_exit(exit_code)).await;
        }
        Guest::Vanish => {}
        Guest::Stay => {
            let client = async { while read_frame(&mut stream).await.is_some() {} };
            let signal = tokio::select! {
                () = client => return,
                signal = signals.recv() => signal,
            };
            let signal = signal.expect("the daemon holds the sender");
            write_frame(&mut stream, &killed_by(signal)).await;
        }
        Guest::Trap => {
            while let Some(signal) = signals.recv().await {
                if signal == 9 {
                    return write_frame(&mut stream, &killed_by(signal)).await;
                }
                let line = format!("signal {signal}\n");
                write_frame(&mut stream, &shell_bytes(1, line.as_bytes())).await;
            }
        }
        Guest::Exec { .. }
        | Guest::Refuse(_)
        | Guest::Holds { .. }
        | Guest::Processes
        | Guest::Signal { .. }
        | Guest::Choose(_) => {
            unreachable!("handled before the stream starts")
        }
    }
}
