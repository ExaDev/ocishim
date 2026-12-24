//! ttrpc over `AF_UNIX`: the message framing of ttrpc's `PROTOCOL.md`, a server for unary methods, and a client for them.
//!
//! A message is a ten-byte header (big-endian payload length, big-endian stream id, type, flags) and its payload, a [`Request`] or a [`Response`].

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fabric_traits::FabricError;
use prost::Message as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinSet;

use super::log::Log;
use super::proto::{Request, Response, Status};

/// The largest payload either side may send.
pub const MAX_MESSAGE_BYTES: usize = 4 << 20;

const HEADER_BYTES: usize = 10;
const TYPE_REQUEST: u8 = 1;
const TYPE_RESPONSE: u8 = 2;
const TYPE_DATA: u8 = 3;
/// On a request: the client will send data on the stream.
const FLAG_REMOTE_OPEN: u8 = 2;

/// The gRPC status codes the shim answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Code {
    Unknown = 2,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    NotFound = 5,
    AlreadyExists = 6,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    Unimplemented = 12,
    Unavailable = 14,
}

impl Status {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            // The discriminants are the wire values.
            code: code as i32,
            message: message.into(),
        }
    }
}

impl From<FabricError> for Status {
    fn from(e: FabricError) -> Self {
        let code = match &e {
            FabricError::Schema(_) => Code::InvalidArgument,
            FabricError::NotFound(_) => Code::NotFound,
            FabricError::AlreadyExists(_) | FabricError::AddrInUse(_) => Code::AlreadyExists,
            FabricError::Denied(_) => Code::PermissionDenied,
            FabricError::StaleFence { .. }
            | FabricError::InvalidState(_)
            | FabricError::HeldNodeBound(_) => Code::FailedPrecondition,
            FabricError::Transport(_) => Code::Unavailable,
            FabricError::PointerIoctlFallback(_)
            | FabricError::CrossDevice(_)
            | FabricError::Unsupported(_) => Code::Unimplemented,
        };
        Self::new(code, e.to_string())
    }
}

/// The methods a [`serve`]d socket answers.
#[async_trait]
pub trait Service: Send + Sync + 'static {
    /// Run `method` of `service` on an encoded request and return the encoded response.
    ///
    /// Calls on one connection run at the same time. A call runs to its end even when its client has gone or stopped waiting.
    async fn call(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, Status>;
}

struct Header {
    stream_id: u32,
    kind: u8,
    flags: u8,
}

/// A payload, or the length of one that was over the limit and has been skipped.
type Payload = Result<Vec<u8>, u32>;

/// Read one message, or `None` if the peer closed the connection between two.
async fn read_message(
    reader: &mut (impl AsyncRead + Unpin),
) -> std::io::Result<Option<(Header, Payload)>> {
    let mut head = [0; HEADER_BYTES];
    if reader.read(&mut head[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut head[1..]).await?;
    let [l0, l1, l2, l3, s0, s1, s2, s3, kind, flags] = head;
    let len = u32::from_be_bytes([l0, l1, l2, l3]);
    let header = Header {
        stream_id: u32::from_be_bytes([s0, s1, s2, s3]),
        kind,
        flags,
    };
    match usize::try_from(len) {
        Ok(size) if size <= MAX_MESSAGE_BYTES => {
            let mut payload = vec![0; size];
            reader.read_exact(&mut payload).await?;
            Ok(Some((header, Ok(payload))))
        }
        _ => {
            let mut rest = reader.take(u64::from(len));
            if tokio::io::copy(&mut rest, &mut tokio::io::sink()).await? != u64::from(len) {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            Ok(Some((header, Err(len))))
        }
    }
}

async fn write_message(
    writer: &mut (impl AsyncWrite + Unpin),
    stream_id: u32,
    kind: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    if payload.len() > MAX_MESSAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ttrpc message over the size limit",
        ));
    }
    let len = u32::try_from(payload.len()).map_err(std::io::Error::other)?;
    let mut message = Vec::with_capacity(HEADER_BYTES + payload.len());
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(&stream_id.to_be_bytes());
    message.extend_from_slice(&[kind, 0]);
    message.extend_from_slice(payload);
    writer.write_all(&message).await?;
    writer.flush().await
}

/// Wait until `stop` is true, or can no longer become so.
async fn stopping(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Answer `service` on every connection to `listener` until `stop` becomes true, then let the calls in progress finish.
pub async fn serve(
    listener: UnixListener,
    service: Arc<dyn Service>,
    mut stop: watch::Receiver<bool>,
    log: Log,
) {
    let mut connections = JoinSet::new();
    let for_connections = stop.clone();
    loop {
        tokio::select! {
            () = stopping(&mut stop) => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve_connection(
                        stream,
                        Arc::clone(&service),
                        for_connections.clone(),
                        log.clone(),
                    ));
                }
                Err(e) => {
                    log.error(&format!("accept a ttrpc connection: {e}"));
                    // Running out of descriptors fails every accept at once, so wait for some to close.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = connections.join_next() => {}
        }
    }
    while connections.join_next().await.is_some() {}
}

async fn serve_connection(
    stream: UnixStream,
    service: Arc<dyn Service>,
    mut stop: watch::Receiver<bool>,
    log: Log,
) {
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));
    let mut calls = JoinSet::new();
    let mut last_stream_id = 0;
    let gone = loop {
        let message = tokio::select! {
            () = stopping(&mut stop) => break false,
            message = read_message(&mut reader) => message,
            Some(_) = calls.join_next() => continue,
        };
        let (header, payload) = match message {
            Ok(Some(message)) => message,
            Ok(None) => break true,
            Err(e) => {
                log.error(&format!("read a ttrpc message: {e}"));
                break true;
            }
        };
        let id = header.stream_id;
        let refusal = match (&payload, header.kind) {
            (Err(len), _) => Some(Status::new(
                Code::ResourceExhausted,
                format!("message length {len} exceeds the maximum of {MAX_MESSAGE_BYTES}"),
            )),
            (Ok(_), _) if id % 2 != 1 => Some(Status::new(
                Code::InvalidArgument,
                "StreamID must be odd for client initiated streams",
            )),
            (Ok(_), TYPE_DATA) => Some(Status::new(
                Code::InvalidArgument,
                "StreamID is no longer active",
            )),
            // Left unanswered so that a later protocol version can add types.
            (Ok(_), kind) if kind != TYPE_REQUEST => continue,
            (Ok(_), _) if id <= last_stream_id => Some(Status::new(
                Code::InvalidArgument,
                "StreamID cannot be re-used and must increment",
            )),
            (Ok(_), _) if header.flags & FLAG_REMOTE_OPEN != 0 => {
                last_stream_id = id;
                Some(Status::new(
                    Code::Unimplemented,
                    "no method takes a stream of messages",
                ))
            }
            (Ok(_), _) => None,
        };
        match (refusal, payload) {
            (Some(status), _) => respond(&writer, id, Err(status), &log).await,
            (None, Ok(payload)) => {
                last_stream_id = id;
                let service = Arc::clone(&service);
                let writer = Arc::clone(&writer);
                let log = log.clone();
                calls.spawn(async move {
                    let result = dispatch(service, &payload).await;
                    respond(&writer, id, result, &log).await;
                });
            }
            (None, Err(_)) => unreachable!("an oversized message is refused above"),
        }
    };
    if gone {
        calls.detach_all();
    }
    while calls.join_next().await.is_some() {}
}

async fn dispatch(service: Arc<dyn Service>, payload: &[u8]) -> Result<Vec<u8>, Status> {
    let request = Request::decode(payload).map_err(|e| {
        Status::new(
            Code::InvalidArgument,
            format!("unmarshal request error: {e}"),
        )
    })?;
    let timeout = u64::try_from(request.timeout_nano)
        .ok()
        .filter(|nanos| *nanos > 0);
    // Its own task, so that a call that outlasts its caller's patience still finishes what it began.
    let call = tokio::spawn(async move {
        service
            .call(&request.service, &request.method, &request.payload)
            .await
    });
    let finished = match timeout {
        Some(nanos) => tokio::time::timeout(Duration::from_nanos(nanos), call)
            .await
            .map_err(|_| Status::new(Code::DeadlineExceeded, "context deadline exceeded"))?,
        None => call.await,
    };
    finished.map_err(|e| Status::new(Code::Unknown, format!("the call failed: {e}")))?
}

async fn respond(
    writer: &Mutex<OwnedWriteHalf>,
    stream_id: u32,
    result: Result<Vec<u8>, Status>,
    log: &Log,
) {
    let refused = |status| {
        Response {
            status: Some(status),
            payload: Vec::new(),
        }
        .encode_to_vec()
    };
    let mut response = match result {
        Ok(payload) => Response {
            status: None,
            payload,
        }
        .encode_to_vec(),
        Err(status) => refused(status),
    };
    if response.len() > MAX_MESSAGE_BYTES {
        response = refused(Status::new(
            Code::ResourceExhausted,
            format!(
                "response length {} exceeds the maximum of {MAX_MESSAGE_BYTES}",
                response.len()
            ),
        ));
    }
    let written = write_message(
        &mut *writer.lock().await,
        stream_id,
        TYPE_RESPONSE,
        &response,
    )
    .await;
    if let Err(e) = written {
        log.error(&format!("answer ttrpc stream {stream_id}: {e}"));
    }
}

/// A client that makes one call at a time, and connects again after a connection failed.
#[derive(Debug)]
pub struct Client {
    socket: PathBuf,
    connection: Option<Connection>,
}

#[derive(Debug)]
struct Connection {
    stream: UnixStream,
    next_stream_id: u32,
}

/// Why a [`Client`] call brought no response payload.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("decode the response: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("status {}: {}", .0.code, .0.message)]
    Refused(Status),
}

impl Client {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            connection: None,
        }
    }

    /// Call `method` of `service` and return the encoded response. After an error the next call uses a new connection.
    pub async fn call(
        &mut self,
        service: &str,
        method: &str,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, CallError> {
        // Taken out for the call, so a connection left half-way through one is dropped instead of reused.
        let taken = self.connection.take();
        let call = async {
            let mut connection = match taken {
                Some(connection) => connection,
                None => Connection {
                    stream: UnixStream::connect(&self.socket).await?,
                    next_stream_id: 1,
                },
            };
            let response = connection
                .call(&Request {
                    service: service.into(),
                    method: method.into(),
                    payload,
                    timeout_nano: i64::try_from(timeout.as_nanos()).unwrap_or(i64::MAX),
                    metadata: Vec::new(),
                })
                .await?;
            Ok::<_, CallError>((connection, response))
        };
        let (connection, response) = tokio::time::timeout(timeout, call)
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        self.connection = Some(connection);
        match response.status {
            Some(status) if status.code != 0 => Err(CallError::Refused(status)),
            _ => Ok(response.payload),
        }
    }
}

impl Connection {
    async fn call(&mut self, request: &Request) -> Result<Response, CallError> {
        let id = self.next_stream_id;
        self.next_stream_id += 2;
        write_message(&mut self.stream, id, TYPE_REQUEST, &request.encode_to_vec()).await?;
        loop {
            let Some((header, payload)) = read_message(&mut self.stream).await? else {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            };
            if header.kind == TYPE_RESPONSE && header.stream_id == id {
                let payload = payload.map_err(|len| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("a response of {len} bytes is over the limit"),
                    )
                })?;
                return Ok(Response::decode(payload.as_slice())?);
            }
        }
    }
}
