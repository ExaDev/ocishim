//! A stand-in for `fabricd`'s control socket.
//!
//! Requests are read, and replies written, as raw CBOR with the variant and field indices of `fabric-node`'s `DaemonControlReq` and `DaemonControlResp`, so a wrong index in the crate's own wire types fails here instead of being mirrored.

// Each test binary compiles this module and uses its own part of it.
#![allow(dead_code)]

pub mod task;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use minicbor::data::Type;
use minicbor::{Decoder, Encoder};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

// The request indices, read from `DaemonControlReq` in `fabric-node/src/daemon.rs` and never from the crate under test.
pub const VM_BOOT: u32 = 7;
pub const VM_LIST: u32 = 8;
pub const VM_SNAPSHOT: u32 = 9;
pub const VM_STOP: u32 = 10;
pub const VM_WAIT: u32 = 16;
pub const VM_BOOT_INTERACTIVE: u32 = 17;
pub const VM_EXEC: u32 = 18;
pub const VM_SHELL: u32 = 19;

const ACK: u32 = 6;
const ERROR: u32 = 7;
const VM_INFO: u32 = 8;
const VM_LIST_REPLY: u32 = 9;
const VM_SNAPSHOTTED: u32 = 10;
const VM_OUTPUT: u32 = 16;
const GUEST_EXEC: u32 = 18;
const STREAM_READY: u32 = 19;

pub const VM_ID: &str = "0a0b0c0d0e0f00010203040506070809";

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
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
    Array(Vec<Value>),
}

pub fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

pub fn texts(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|s| text(s)).collect())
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
        _ => Value::Int(d.i64().expect("integer")),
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
    /// Run a `VmShell` that says nothing and does not end by itself.
    Stay,
    /// Choose by the arguments of a `VmShell`, without the `env` that sets its environment.
    Choose(fn(&[String]) -> Guest),
}

/// What the daemon remembers between connections.
struct Daemon {
    guest: Guest,
    requests: Mutex<Vec<Request>>,
    /// Whether the microVM runs. A shell ends when it stops.
    running: watch::Sender<bool>,
    refuse_stop: Mutex<bool>,
    wait: Mutex<Wait>,
    /// The initramfs of each `VmBoot`, read when the request arrives: the runtime removes the file once the run is over.
    boot_initrds: Mutex<Vec<Vec<u8>>>,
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
            wait: Mutex::new(Wait::Exited(String::new())),
            boot_initrds: Mutex::default(),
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

    /// Whether to answer `VmStop` with an error and leave the microVM running.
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

fn vm_info(e: &mut Encoder<&mut Vec<u8>>) {
    // Later optional fields such as the owner node are present, as they are from a real daemon.
    e.map(7).expect("vec");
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
            VM_BOOT | VM_BOOT_INTERACTIVE => {
                if op == VM_BOOT {
                    let Value::Text(initrd) = request.field(1) else {
                        panic!("VmBoot without an initrd in {request:?}");
                    };
                    let initrd = std::fs::read(initrd).expect("the initrd exists at boot");
                    daemon.boot_initrds.lock().expect("initrds").push(initrd);
                }
                daemon.running.send_replace(true);
                write_frame(&mut stream, &variant(VM_INFO, 1, vm_info)).await;
            }
            VM_LIST => {
                let running = *daemon.running.borrow();
                let reply = variant(VM_LIST_REPLY, 1, |e| {
                    e.array(u64::from(running)).expect("vec");
                    if running {
                        vm_info(e);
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
                    variant(ACK, 0, |_| {})
                } else {
                    error("no such microVM")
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
                tokio::select! {
                    () = shell(stream, guest) => {}
                    _ = running.wait_for(|running| !*running) => {}
                }
                return;
            }
            other => write_frame(&mut stream, &error(&format!("no request {other} here"))).await,
        }
    }
}

/// The arguments of a shell, less a leading `env -- NAME=value...`.
fn command(argv: &Value) -> Vec<String> {
    let Value::Array(argv) = argv else {
        panic!("a shell without arguments");
    };
    let mut argv: Vec<String> = argv
        .iter()
        .map(|arg| match arg {
            Value::Text(arg) => arg.clone(),
            other => panic!("the argument {other:?}"),
        })
        .collect();
    if argv.starts_with(&["env".into(), "--".into()]) {
        argv.drain(..2);
        let variables = argv.iter().take_while(|arg| arg.contains('=')).count();
        argv.drain(..variables);
    }
    argv
}

async fn shell(mut stream: UnixStream, guest: Guest) {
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
        Guest::Stay => while read_frame(&mut stream).await.is_some() {},
        Guest::Exec { .. } | Guest::Refuse(_) | Guest::Choose(_) => {
            unreachable!("handled before the stream starts")
        }
    }
}
