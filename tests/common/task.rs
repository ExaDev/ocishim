//! What containerd is to a shim: a bundle, FIFOs, a task client and an events server.
//!
//! The client and the server are those of `containerd-shim-protos`, which the containerd project generates from its own `.proto` files, over the `ttrpc` crate. They share no code with the shim, so a wrong field number or frame fails here instead of being mirrored.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use containerd_shim_protos::events::task as events;
use containerd_shim_protos::protobuf::well_known_types::any::Any;
use containerd_shim_protos::protobuf::well_known_types::empty::Empty;
use containerd_shim_protos::protobuf::Message;
use containerd_shim_protos::shim::events::ForwardRequest;
use containerd_shim_protos::shim_async::{create_events, Client, Events, TaskClient};
use ocishim::containerd::events::Publisher;
use ocishim::containerd::log::Log;
use ocishim::containerd::task::TaskService;
use ocishim::containerd::ttrpc::serve;
use ocishim::{FabricDaemonConfig, FabricDaemonRuntime};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::net::unix::pipe;
use tokio::net::UnixListener;
use tokio::sync::mpsc;

use super::{FakeFabricd, Guest};

/// Longer than anything here takes, so that only a hang reaches it.
pub const PATIENCE: Duration = Duration::from_secs(60);

pub async fn soon<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, work).await.expect("a hang")
}

/// A bundle directory as containerd prepares it, with a root filesystem that is already in place.
pub struct Bundle {
    pub path: PathBuf,
}

impl Bundle {
    pub fn new(dir: &Path) -> Self {
        Self::named(dir, "bundle")
    }

    pub fn named(dir: &Path, name: &str) -> Self {
        let path = dir.join(name);
        std::fs::create_dir_all(path.join("rootfs/bin")).expect("rootfs");
        // Kept on disk, while the bundle itself is in memory.
        let work = dir.join(format!("{name}-work"));
        std::fs::create_dir(&work).expect("work");
        std::os::unix::fs::symlink(&work, path.join("work")).expect("link to work");
        std::fs::write(path.join("rootfs/bin/app"), b"app-binary").expect("app");
        let bundle = Self { path };
        bundle.configure(|_| {});
        bundle
    }

    /// Write `config.json`, with `change` applied to a plain container's.
    pub fn configure(&self, change: impl FnOnce(&mut Value)) {
        let mut config = json!({
            "ociVersion": "1.2.0",
            "process": process(&["/bin/app", "serve"]),
            "root": {"path": "rootfs"},
            "mounts": [{"destination": "/proc", "type": "proc", "source": "proc"}],
            "linux": {"namespaces": [{"type": "pid"}]}
        });
        change(&mut config);
        std::fs::write(self.path.join("config.json"), config.to_string()).expect("config");
    }

    /// Change the configuration that is there.
    pub fn change(&self, change: impl FnOnce(&mut Value)) {
        let path = self.path.join("config.json");
        let config = std::fs::read(&path).expect("config");
        let mut config = serde_json::from_slice(&config).expect("json");
        change(&mut config);
        std::fs::write(path, config.to_string()).expect("config");
    }

    /// Make this the container `id` of the pod `sandbox`, or the sandbox itself, as the CRI plugin of containerd does.
    pub fn join_pod(&self, sandbox: &str, args: &[&str]) {
        self.configure(|config| {
            config["process"] = process(args);
            config["annotations"] = json!({"io.kubernetes.cri.sandbox-id": sandbox});
            config["linux"]["namespaces"] = json!([
                {"type": "pid"},
                {"type": "network", "path": "/proc/1/ns/net"}
            ]);
        });
    }

    pub fn fifo(&self, name: &str) -> String {
        let path = self.path.join(name).display().to_string();
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        path
    }
}

pub fn process(args: &[&str]) -> Value {
    json!({
        "user": {"uid": 0, "gid": 0},
        "args": args,
        "env": ["LANG=C"],
        "cwd": "/srv"
    })
}

/// The `spec` of an exec request, as containerd's `typeurl` marshals a type it has only a Go struct for.
pub fn exec_spec(args: &[&str]) -> Any {
    Any {
        type_url: "types.containerd.io/opencontainers/runtime-spec/1/Process".into(),
        value: process(args).to_string().into_bytes(),
        ..Any::default()
    }
}

/// The client's end of an output FIFO, open before the shim's as containerd's is.
pub struct OutputFifo {
    pub path: String,
    reader: pipe::Receiver,
}

impl OutputFifo {
    pub fn new(bundle: &Bundle, name: &str) -> Self {
        let path = bundle.fifo(name);
        let reader = pipe::OpenOptions::new()
            .open_receiver(&path)
            .expect("open output");
        Self { path, reader }
    }

    pub async fn expect(&mut self, expected: &[u8]) {
        let mut data = vec![0; expected.len()];
        soon(self.reader.read_exact(&mut data)).await.expect("read");
        assert_eq!(data, expected);
    }
}

pub fn open_stdin(path: &str) -> pipe::Sender {
    pipe::OpenOptions::new()
        .open_sender(path)
        .expect("open input")
}

pub async fn connect(address: &str) -> TaskClient {
    TaskClient::new(Client::connect(address).await.expect("connect"))
}

/// The task service on a socket of its own in this process, with a stand-in for `fabricd` behind it.
pub struct ShimServer {
    pub fabricd: FakeFabricd,
    pub events: EventServer,
    pub client: TaskClient,
    pub address: String,
    pub server: tokio::task::JoinHandle<()>,
}

impl ShimServer {
    /// `work_dir` is where the runtime keeps the files of its microVMs.
    pub async fn start(dir: &Path, work_dir: &Path, guest: Guest) -> Self {
        std::fs::write(dir.join("vmlinux"), b"kernel").expect("kernel");
        std::fs::write(dir.join("init"), b"guest-init").expect("init");
        let fabricd = FakeFabricd::start(dir, guest);
        let events_socket = dir.join("events.sock");
        let events = EventServer::start(&events_socket).await;
        let runtime = FabricDaemonRuntime::new(FabricDaemonConfig {
            kernel_path: Some(dir.join("vmlinux")),
            guest_init_path: Some(dir.join("init")),
            work_dir: work_dir.to_path_buf(),
            ..FabricDaemonConfig::host_default(fabricd.socket.clone())
        });
        let publisher = Publisher::new("test-ns".into(), Some(events_socket), Log::none());
        let service = TaskService::new(
            runtime,
            || Ok(std::process::Command::new("cat")),
            publisher,
            Log::none(),
        );
        let socket = dir.join("shim.sock");
        let listener = UnixListener::bind(&socket).expect("bind shim");
        let stopped = service.stopped();
        let server = tokio::spawn(serve(listener, Arc::new(service), stopped, Log::none()));
        let address = format!("unix://{}", socket.display());
        Self {
            fabricd,
            events,
            client: connect(&address).await,
            address,
            server,
        }
    }
}

/// Containerd's side of event forwarding.
pub struct EventServer {
    server: ttrpc::asynchronous::Server,
    received: mpsc::UnboundedReceiver<ForwardRequest>,
}

struct Receiver(mpsc::UnboundedSender<ForwardRequest>);

#[async_trait::async_trait]
impl Events for Receiver {
    async fn forward(
        &self,
        _: &ttrpc::r#async::TtrpcContext,
        request: ForwardRequest,
    ) -> ttrpc::Result<Empty> {
        self.0.send(request).expect("the test is still there");
        Ok(Empty::new())
    }
}

impl EventServer {
    pub async fn start(socket: &Path) -> Self {
        let (sender, received) = mpsc::unbounded_channel();
        let mut server = ttrpc::asynchronous::Server::new()
            .bind(&format!("unix://{}", socket.display()))
            .expect("bind events")
            .register_service(create_events(Arc::new(Receiver(sender))));
        server.start().await.expect("serve events");
        Self { server, received }
    }

    /// The next event as one line: its topic, and the fields that identify what happened.
    pub async fn next(&mut self) -> String {
        let envelope = soon(self.received.recv())
            .await
            .expect("an event")
            .envelope
            .unwrap();
        assert_eq!(envelope.namespace, "test-ns");
        assert!(envelope.timestamp.is_some());
        let event = envelope.event.unwrap();
        let topic = envelope.topic.as_str();
        let (name, line) = match topic {
            "/tasks/create" => {
                let e: events::TaskCreate = parse(&event);
                ("TaskCreate", format!("{} {}", e.container_id, e.io.stdout))
            }
            "/tasks/start" => {
                let e: events::TaskStart = parse(&event);
                assert_ne!(e.pid, 0);
                ("TaskStart", e.container_id)
            }
            "/tasks/exit" => {
                let e: events::TaskExit = parse(&event);
                assert!(e.exited_at.is_some());
                (
                    "TaskExit",
                    format!("{} {} {}", e.container_id, e.id, e.exit_status),
                )
            }
            "/tasks/delete" => {
                let e: events::TaskDelete = parse(&event);
                (
                    "TaskDelete",
                    format!("{} {}", e.container_id, e.exit_status),
                )
            }
            "/tasks/exec-added" => {
                let e: events::TaskExecAdded = parse(&event);
                ("TaskExecAdded", format!("{} {}", e.container_id, e.exec_id))
            }
            "/tasks/exec-started" => {
                let e: events::TaskExecStarted = parse(&event);
                (
                    "TaskExecStarted",
                    format!("{} {}", e.container_id, e.exec_id),
                )
            }
            other => panic!("the topic {other}"),
        };
        assert_eq!(event.type_url, format!("containerd.events.{name}"));
        format!("{topic} {line}")
    }

    /// Stop serving, as when containerd restarts.
    pub async fn stop(mut self) {
        self.server.shutdown().await.expect("stop events");
    }

    /// Fails if an event is waiting that no test step accounted for.
    pub async fn expect_no_more(mut self) {
        self.server.shutdown().await.expect("stop events");
        assert_eq!(self.received.try_recv().ok(), None);
    }
}

fn parse<M: Message + std::fmt::Debug>(event: &Any) -> M {
    let message = M::parse_from_bytes(&event.value).expect("event");
    // A field sent under a number containerd does not have is kept apart instead of failing.
    assert_eq!(
        message.special_fields().unknown_fields().iter().count(),
        0,
        "{message:?}"
    );
    message
}
