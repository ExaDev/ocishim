#![forbid(unsafe_code)]
#![cfg(unix)]
//! The ttrpc transport at the level of its bytes, as ttrpc's `PROTOCOL.md` and its Go server define them.
//!
//! Headers are written out here and messages are encoded by the `ttrpc` crate, so neither comes from the code under test.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ocishim::containerd::log::Log;
use ocishim::containerd::proto::Status;
use ocishim::containerd::ttrpc::{serve, CallError, Client, Code, Service, MAX_MESSAGE_BYTES};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Notify};
use ttrpc::proto::Codec;

const REQUEST: u8 = 1;
const RESPONSE: u8 = 2;
const DATA: u8 = 3;
const REMOTE_CLOSED: u8 = 1;
const REMOTE_OPEN: u8 = 2;

const INVALID_ARGUMENT: i32 = 3;
const DEADLINE_EXCEEDED: i32 = 4;
const RESOURCE_EXHAUSTED: i32 = 8;
const UNIMPLEMENTED: i32 = 12;

#[derive(Default)]
struct Echo {
    release: Notify,
    released: Notify,
}

#[async_trait]
impl Service for Echo {
    async fn call(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, Status> {
        match (service, method) {
            ("Test", "Echo") => Ok(payload.to_vec()),
            ("Test", "Large") => Ok(vec![0; MAX_MESSAGE_BYTES]),
            ("Test", "Block") => {
                self.release.notified().await;
                self.released.notify_one();
                Ok(b"released".to_vec())
            }
            _ => Err(Status::new(Code::Unimplemented, "nothing here")),
        }
    }
}

struct Server {
    echo: Arc<Echo>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    socket: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn server() -> Server {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("s");
    let listener = UnixListener::bind(&socket).expect("bind");
    let echo = Arc::new(Echo::default());
    let stop = watch::Sender::new(false);
    let service: Arc<dyn Service> = echo.clone();
    let task = tokio::spawn(serve(listener, service, stop.subscribe(), Log::none()));
    Server {
        echo,
        stop,
        task,
        socket,
        _dir: dir,
    }
}

async fn soon<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), work)
        .await
        .expect("a hang")
}

struct Raw(UnixStream);

impl Raw {
    async fn connect(server: &Server) -> Self {
        Self(UnixStream::connect(&server.socket).await.expect("connect"))
    }

    async fn send(&mut self, id: u32, kind: u8, flags: u8, payload: &[u8]) {
        let len = u32::try_from(payload.len()).expect("length");
        let mut message = len.to_be_bytes().to_vec();
        message.extend(id.to_be_bytes());
        message.extend([kind, flags]);
        message.extend(payload);
        self.0.write_all(&message).await.expect("send");
    }

    async fn call(&mut self, id: u32, method: &str, payload: &[u8], timeout: Duration) {
        let request = ttrpc::Request {
            service: "Test".into(),
            method: method.into(),
            payload: payload.to_vec(),
            timeout_nano: i64::try_from(timeout.as_nanos()).expect("nanoseconds"),
            ..Default::default()
        };
        let request = request.encode().expect("encode");
        self.send(id, REQUEST, REMOTE_CLOSED, &request).await;
    }

    /// The stream id, the status code, and the payload or status message of the next response.
    async fn response(&mut self) -> (u32, i32, String) {
        let mut head = [0; 10];
        soon(self.0.read_exact(&mut head)).await.expect("header");
        let len = u32::from_be_bytes(head[..4].try_into().expect("four bytes"));
        let id = u32::from_be_bytes(head[4..8].try_into().expect("four bytes"));
        assert_eq!(head[8..], [RESPONSE, 0]);
        let mut payload = vec![0; usize::try_from(len).expect("length")];
        soon(self.0.read_exact(&mut payload))
            .await
            .expect("payload");
        let response = ttrpc::Response::decode(&payload).expect("decode");
        match response.status.as_ref() {
            Some(status) => (id, status.code.value(), status.message.clone()),
            None => (
                id,
                0,
                String::from_utf8(response.payload.clone()).expect("text"),
            ),
        }
    }

    /// Proves that the connection still serves, and that nothing else was answered before.
    async fn expect_working(&mut self, id: u32) {
        self.call(id, "Echo", b"still here", Duration::ZERO).await;
        assert_eq!(self.response().await, (id, 0, "still here".into()));
    }
}

#[tokio::test]
async fn a_request_that_breaks_the_protocol_is_answered_on_its_stream() {
    let server = server();
    let mut raw = Raw::connect(&server).await;
    raw.expect_working(3).await;

    for (id, message) in [
        (4, "StreamID must be odd for client initiated streams"),
        (3, "StreamID cannot be re-used and must increment"),
        (1, "StreamID cannot be re-used and must increment"),
    ] {
        raw.call(id, "Echo", b"", Duration::ZERO).await;
        assert_eq!(raw.response().await, (id, INVALID_ARGUMENT, message.into()));
    }
    raw.send(3, DATA, 0, b"late").await;
    assert_eq!(
        raw.response().await,
        (3, INVALID_ARGUMENT, "StreamID is no longer active".into())
    );
    raw.send(5, REQUEST, REMOTE_CLOSED, b"\xff").await;
    let (id, code, _) = raw.response().await;
    assert_eq!((id, code), (5, INVALID_ARGUMENT));
    raw.send(7, REQUEST, REMOTE_OPEN, b"").await;
    let (id, code, _) = raw.response().await;
    assert_eq!((id, code), (7, UNIMPLEMENTED));
    raw.call(9, "Nothing", b"", Duration::ZERO).await;
    assert_eq!(
        raw.response().await,
        (9, UNIMPLEMENTED, "nothing here".into())
    );
    // A type this version does not know is passed over.
    raw.send(11, 200, 0, b"future").await;
    raw.expect_working(11).await;
}

#[tokio::test]
async fn a_message_over_the_limit_is_refused_without_losing_the_connection() {
    let server = server();
    let mut raw = Raw::connect(&server).await;
    raw.send(1, REQUEST, REMOTE_CLOSED, &vec![0; MAX_MESSAGE_BYTES + 1])
        .await;
    let (id, code, _) = raw.response().await;
    assert_eq!((id, code), (1, RESOURCE_EXHAUSTED));
    // The payload fits but the response around it does not.
    raw.call(3, "Large", b"", Duration::ZERO).await;
    let (id, code, _) = raw.response().await;
    assert_eq!((id, code), (3, RESOURCE_EXHAUSTED));
    raw.expect_working(5).await;
}

#[tokio::test]
async fn a_call_that_blocks_does_not_hold_up_the_next_or_outlast_its_deadline() {
    let server = server();
    let mut raw = Raw::connect(&server).await;
    raw.call(1, "Block", b"", Duration::ZERO).await;
    raw.expect_working(3).await;
    server.echo.release.notify_one();
    assert_eq!(raw.response().await, (1, 0, "released".into()));
    server.echo.released.notified().await;

    raw.call(5, "Block", b"", Duration::from_millis(20)).await;
    let (id, code, _) = raw.response().await;
    assert_eq!((id, code), (5, DEADLINE_EXCEEDED));
    // What the caller gave up on still runs to its end.
    server.echo.release.notify_one();
    soon(server.echo.released.notified()).await;
}

#[tokio::test]
async fn a_stopping_server_finishes_the_calls_in_progress() {
    let server = server();
    let mut raw = Raw::connect(&server).await;
    raw.call(1, "Block", b"", Duration::ZERO).await;
    raw.expect_working(3).await;
    server.stop.send_replace(true);
    server.echo.release.notify_one();
    assert_eq!(raw.response().await, (1, 0, "released".into()));
    soon(server.task).await.expect("the server returns");
    assert_eq!(raw.0.read(&mut [0]).await.expect("end"), 0);
}

#[tokio::test]
async fn the_client_keeps_its_connection_and_makes_a_new_one_after_a_failure() {
    let server = server();
    let mut client = Client::new(&server.socket);
    let long = Duration::from_secs(60);
    for payload in [b"one", b"two"] {
        let echoed = client.call("Test", "Echo", payload.to_vec(), long).await;
        assert_eq!(echoed.expect("echo"), payload);
    }
    let refused = client.call("Test", "Nothing", Vec::new(), long).await;
    assert!(
        matches!(&refused, Err(CallError::Refused(status)) if status.code == UNIMPLEMENTED),
        "{refused:?}"
    );
    let slow = client
        .call("Test", "Block", Vec::new(), Duration::from_millis(20))
        .await;
    assert!(slow.is_err(), "{slow:?}");
    let echoed = client.call("Test", "Echo", b"again".to_vec(), long).await;
    assert_eq!(echoed.expect("echo"), b"again");
}
