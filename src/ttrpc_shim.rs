//! Pure-Rust binary framed `ttrpc` server & client over `AF_UNIX` for `containerd-shim-fabric-v2`.
//!
//! Wire frame layout (10-byte ttrpc header + canonical CBOR payload):
//! `[u32_be length][u32_be stream_id][u8 message_type][u8 flags][payload...]`
//! Message types: `0x01` = Request, `0x02` = Response.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fabric_traits::{ContainerRuntime, ExecSpec, FabricError, FabricResult, LoopbackScope};
use minicbor::{Decode, Encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::shim_v2::{captured_process_state, ContainerdShimFabricV2, DockerRunRequest};

pub const TTRPC_MSG_REQUEST: u8 = 0x01;
pub const TTRPC_MSG_RESPONSE: u8 = 0x02;
const MAX_TTRPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TtrpcTaskRequest {
    #[n(1)]
    pub method: String,
    #[n(2)]
    pub container_id: String,
    #[n(3)]
    pub image_ref: Option<String>,
    #[n(4)]
    pub argv: Vec<String>,
    #[n(5)]
    pub signal: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct TtrpcTaskResponse {
    #[n(1)]
    pub ok: bool,
    #[n(2)]
    pub status: String,
    #[n(3)]
    pub pid: u32,
    #[n(4)]
    pub wg_vip: Option<String>,
    #[n(5)]
    pub error: Option<String>,
}

struct TaskRecord {
    status: String,
    pid: u32,
    wg_vip: String,
}

struct TtrpcState<C: ContainerRuntime> {
    shim: Arc<ContainerdShimFabricV2<C>>,
    tasks: Mutex<BTreeMap<String, TaskRecord>>,
    next_pid: Mutex<u32>,
}

/// Live `AF_UNIX` `ttrpc` server backing `containerd-shim-fabric-v2`.
pub struct TtrpcTaskServer {
    socket_path: PathBuf,
    handle: tokio::task::JoinHandle<()>,
}

impl TtrpcTaskServer {
    pub async fn bind<C: ContainerRuntime + 'static>(
        socket_path: impl Into<PathBuf>,
        shim: Arc<ContainerdShimFabricV2<C>>,
    ) -> FabricResult<Self> {
        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path).map_err(|e| {
            FabricError::Transport(format!(
                "bind ttrpc socket '{}': {e}",
                socket_path.display()
            ))
        })?;
        let state = Arc::new(TtrpcState {
            shim,
            tasks: Mutex::new(BTreeMap::new()),
            next_pid: Mutex::new(1000),
        });
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_ttrpc_conn(stream, st).await;
                });
            }
        });
        Ok(Self {
            socket_path,
            handle,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for TtrpcTaskServer {
    fn drop(&mut self) {
        self.handle.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn handle_ttrpc_conn<C: ContainerRuntime>(
    mut stream: UnixStream,
    state: Arc<TtrpcState<C>>,
) -> std::io::Result<()> {
    while let Ok((stream_id, msg_type, payload)) = read_ttrpc_frame(&mut stream).await {
        if msg_type != TTRPC_MSG_REQUEST {
            break;
        }
        let resp = match minicbor::decode::<TtrpcTaskRequest>(&payload) {
            Ok(req) => dispatch_ttrpc(req, &state).await,
            Err(e) => TtrpcTaskResponse {
                ok: false,
                status: "error".into(),
                pid: 0,
                wg_vip: None,
                error: Some(format!("decode ttrpc request: {e}")),
            },
        };
        let encoded = minicbor::to_vec(&resp).unwrap_or_default();
        write_ttrpc_frame(&mut stream, stream_id, TTRPC_MSG_RESPONSE, &encoded).await?;
    }
    Ok(())
}

async fn dispatch_ttrpc<C: ContainerRuntime>(
    req: TtrpcTaskRequest,
    state: &TtrpcState<C>,
) -> TtrpcTaskResponse {
    match req.method.as_str() {
        "Create" => {
            let image_ref = match req.image_ref {
                Some(r) => r,
                None => {
                    return TtrpcTaskResponse {
                        ok: false,
                        status: "error".into(),
                        pid: 0,
                        wg_vip: None,
                        error: Some("Create requires image_ref".into()),
                    };
                }
            };
            let run_req = DockerRunRequest {
                container_id: req.container_id.clone(),
                image_ref,
                bind_mounts: Vec::new(),
                published_ports: Vec::new(),
                secrets: Vec::new(),
                loopback_scope: Some(LoopbackScope::Isolated),
            };
            match state.shim.create_and_start(run_req).await {
                Ok(rec) => {
                    let mut p = state.next_pid.lock().await;
                    let pid = *p;
                    *p += 1;
                    let vip = rec.handle.wg_vip.to_string();
                    state.tasks.lock().await.insert(
                        req.container_id,
                        TaskRecord {
                            status: "CREATED".into(),
                            pid,
                            wg_vip: vip.clone(),
                        },
                    );
                    TtrpcTaskResponse {
                        ok: true,
                        status: "CREATED".into(),
                        pid,
                        wg_vip: Some(vip),
                        error: None,
                    }
                }
                Err(e) => TtrpcTaskResponse {
                    ok: false,
                    status: "error".into(),
                    pid: 0,
                    wg_vip: None,
                    error: Some(e.to_string()),
                },
            }
        }
        "Start" => {
            let mut tasks = state.tasks.lock().await;
            if let Some(t) = tasks.get_mut(&req.container_id) {
                t.status = "RUNNING".into();
                TtrpcTaskResponse {
                    ok: true,
                    status: t.status.clone(),
                    pid: t.pid,
                    wg_vip: Some(t.wg_vip.clone()),
                    error: None,
                }
            } else {
                TtrpcTaskResponse {
                    ok: false,
                    status: "UNKNOWN".into(),
                    pid: 0,
                    wg_vip: None,
                    error: Some(format!("task '{}' not found", req.container_id)),
                }
            }
        }
        "Exec" => {
            let spec = ExecSpec {
                argv: req.argv,
                env: Vec::new(),
                cwd: "/".into(),
                uid: 0,
                gid: 0,
                pty: false,
                memoize_hermetic: false,
                trace: None,
                state: captured_process_state(),
            };
            match state.shim.exec_in_container(&req.container_id, spec).await {
                Ok(_h) => {
                    let tasks = state.tasks.lock().await;
                    let (pid, vip) = tasks
                        .get(&req.container_id)
                        .map(|t| (t.pid, Some(t.wg_vip.clone())))
                        .unwrap_or((0, None));
                    TtrpcTaskResponse {
                        ok: true,
                        status: "RUNNING".into(),
                        pid,
                        wg_vip: vip,
                        error: None,
                    }
                }
                Err(e) => TtrpcTaskResponse {
                    ok: false,
                    status: "error".into(),
                    pid: 0,
                    wg_vip: None,
                    error: Some(e.to_string()),
                },
            }
        }
        "State" => {
            let tasks = state.tasks.lock().await;
            if let Some(t) = tasks.get(&req.container_id) {
                TtrpcTaskResponse {
                    ok: true,
                    status: t.status.clone(),
                    pid: t.pid,
                    wg_vip: Some(t.wg_vip.clone()),
                    error: None,
                }
            } else {
                TtrpcTaskResponse {
                    ok: false,
                    status: "UNKNOWN".into(),
                    pid: 0,
                    wg_vip: None,
                    error: Some(format!("task '{}' not found", req.container_id)),
                }
            }
        }
        "Kill" => {
            let mut tasks = state.tasks.lock().await;
            if let Some(t) = tasks.get_mut(&req.container_id) {
                t.status = "STOPPED".into();
                TtrpcTaskResponse {
                    ok: true,
                    status: t.status.clone(),
                    pid: t.pid,
                    wg_vip: Some(t.wg_vip.clone()),
                    error: None,
                }
            } else {
                TtrpcTaskResponse {
                    ok: false,
                    status: "UNKNOWN".into(),
                    pid: 0,
                    wg_vip: None,
                    error: Some(format!("task '{}' not found", req.container_id)),
                }
            }
        }
        "Delete" => {
            let removed = state.tasks.lock().await.remove(&req.container_id);
            match removed {
                Some(t) => TtrpcTaskResponse {
                    ok: true,
                    status: "DELETED".into(),
                    pid: t.pid,
                    wg_vip: Some(t.wg_vip),
                    error: None,
                },
                None => TtrpcTaskResponse {
                    ok: false,
                    status: "UNKNOWN".into(),
                    pid: 0,
                    wg_vip: None,
                    error: Some(format!("task '{}' not found", req.container_id)),
                },
            }
        }
        "Shutdown" => TtrpcTaskResponse {
            ok: true,
            status: "SHUTDOWN".into(),
            pid: 0,
            wg_vip: None,
            error: None,
        },
        other => TtrpcTaskResponse {
            ok: false,
            status: "error".into(),
            pid: 0,
            wg_vip: None,
            error: Some(format!("unsupported ttrpc method '{other}'")),
        },
    }
}

/// Client for invoking `containerd-shim-fabric-v2` over `AF_UNIX` `ttrpc`.
#[derive(Debug, Clone)]
pub struct TtrpcTaskClient {
    socket_path: PathBuf,
}

impl TtrpcTaskClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub async fn call(
        &self,
        stream_id: u32,
        req: &TtrpcTaskRequest,
    ) -> FabricResult<TtrpcTaskResponse> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            FabricError::Transport(format!(
                "connect ttrpc '{}': {e}",
                self.socket_path.display()
            ))
        })?;
        let payload = minicbor::to_vec(req)
            .map_err(|e| FabricError::InvalidState(format!("encode ttrpc req: {e}")))?;
        write_ttrpc_frame(&mut stream, stream_id, TTRPC_MSG_REQUEST, &payload)
            .await
            .map_err(|e| FabricError::Transport(format!("write ttrpc frame: {e}")))?;
        let (resp_sid, msg_type, resp_bytes) = read_ttrpc_frame(&mut stream)
            .await
            .map_err(|e| FabricError::Transport(format!("read ttrpc frame: {e}")))?;
        if resp_sid != stream_id || msg_type != TTRPC_MSG_RESPONSE {
            return Err(FabricError::Transport(format!(
                "ttrpc framing mismatch: sid={resp_sid} type={msg_type}"
            )));
        }
        minicbor::decode::<TtrpcTaskResponse>(&resp_bytes)
            .map_err(|e| FabricError::InvalidState(format!("decode ttrpc resp: {e}")))
    }
}

async fn write_ttrpc_frame(
    stream: &mut UnixStream,
    stream_id: u32,
    msg_type: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut hdr = [0u8; 10];
    hdr[0..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    hdr[4..8].copy_from_slice(&stream_id.to_be_bytes());
    hdr[8] = msg_type;
    hdr[9] = 0;
    stream.write_all(&hdr).await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

async fn read_ttrpc_frame(stream: &mut UnixStream) -> std::io::Result<(u32, u8, Vec<u8>)> {
    let mut hdr = [0u8; 10];
    stream.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if len > MAX_TTRPC_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ttrpc frame exceeds limit",
        ));
    }
    let stream_id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let msg_type = hdr[8];
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((stream_id, msg_type, payload))
}
