//! Task events, forwarded to containerd's own ttrpc socket.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use prost::Message;
use prost_types::Any;
use tokio::sync::{mpsc, oneshot};

use super::log::Log;
use super::proto::{
    Envelope, ForwardRequest, TaskCreate, TaskDelete, TaskExecAdded, TaskExecStarted, TaskExit,
    TaskStart,
};
use super::ttrpc::Client;

const SERVICE: &str = "containerd.services.events.ttrpc.v1.Events";
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait before each new attempt. containerd restarting is what these have to outlast.
const RETRY_AFTER: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(3),
    Duration::from_secs(4),
];
const FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// A message containerd knows as a task event.
pub trait Event: Message {
    const TOPIC: &'static str;
    /// The full protobuf name, which is also the `type_url` containerd gives it.
    const NAME: &'static str;
}

macro_rules! event {
    ($message:ty, $topic:literal, $name:literal) => {
        impl Event for $message {
            const TOPIC: &'static str = $topic;
            const NAME: &'static str = $name;
        }
    };
}

event!(TaskCreate, "/tasks/create", "containerd.events.TaskCreate");
event!(TaskStart, "/tasks/start", "containerd.events.TaskStart");
event!(TaskExit, "/tasks/exit", "containerd.events.TaskExit");
event!(TaskDelete, "/tasks/delete", "containerd.events.TaskDelete");
event!(
    TaskExecAdded,
    "/tasks/exec-added",
    "containerd.events.TaskExecAdded"
);
event!(
    TaskExecStarted,
    "/tasks/exec-started",
    "containerd.events.TaskExecStarted"
);

enum Item {
    Event(Envelope),
    Flush(oneshot::Sender<()>),
}

/// Sends events in the order they are published, from a task of its own so that no caller waits for containerd.
#[derive(Debug, Clone)]
pub struct Publisher {
    namespace: String,
    queue: mpsc::UnboundedSender<Item>,
}

impl Publisher {
    /// Publish to the ttrpc socket at `socket`, or only take note of events when there is none. Call within a Tokio runtime.
    pub fn new(namespace: String, socket: Option<PathBuf>, log: Log) -> Self {
        let (queue, items) = mpsc::unbounded_channel();
        tokio::spawn(forward(items, socket.map(Client::new), log));
        Self { namespace, queue }
    }

    pub fn publish<E: Event>(&self, event: &E) {
        // Fails only once the runtime is shutting down, when nothing can be sent any more.
        let _ = self.queue.send(Item::Event(Envelope {
            timestamp: Some(SystemTime::now().into()),
            namespace: self.namespace.clone(),
            topic: E::TOPIC.into(),
            event: Some(Any {
                type_url: E::NAME.into(),
                value: event.encode_to_vec(),
            }),
        }));
    }

    /// Wait until everything published so far is sent or given up, but no longer than a limit.
    pub async fn flush(&self) {
        let (done, flushed) = oneshot::channel();
        if self.queue.send(Item::Flush(done)).is_ok() {
            let _ = tokio::time::timeout(FLUSH_TIMEOUT, flushed).await;
        }
    }
}

async fn forward(mut items: mpsc::UnboundedReceiver<Item>, mut client: Option<Client>, log: Log) {
    while let Some(item) = items.recv().await {
        match item {
            Item::Flush(done) => {
                let _ = done.send(());
            }
            Item::Event(envelope) => {
                let topic = envelope.topic.clone();
                let sent = match &mut client {
                    Some(client) => send(client, envelope).await,
                    None => Err("containerd gave no ttrpc address".into()),
                };
                if let Err(e) = sent {
                    log.error(&format!("the event {topic} was not published: {e}"));
                }
            }
        }
    }
}

async fn send(client: &mut Client, envelope: Envelope) -> Result<(), String> {
    let request = ForwardRequest {
        envelope: Some(envelope),
    }
    .encode_to_vec();
    let mut retries = RETRY_AFTER.into_iter();
    loop {
        let result = client
            .call(SERVICE, "Forward", request.clone(), CALL_TIMEOUT)
            .await;
        match (result, retries.next()) {
            (Ok(_), _) => return Ok(()),
            (Err(_), Some(delay)) => tokio::time::sleep(delay).await,
            (Err(e), None) => return Err(e.to_string()),
        }
    }
}
