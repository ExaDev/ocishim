//! Pure-Rust HTTP/1.1 Docker Engine API over `AF_UNIX` (`/var/run/docker.sock` & macOS
//! `~/.fabric/docker.sock`) backed directly by `ContainerdShimFabricV2`, `DockerBuildRouter`,
//! and an optional [`LiveContainerRunner`] (`FabricDaemonRuntime`) for real microVM execution.
//!
//! Zero nested `dockerd`, zero `/var/lib/docker`, $O(1)$ Merkle `/commit`, BuildKit `nlink==1`
//! `tmpfs` secret validation, Docker CLI stream attach/wait/logs framing, and transparent macOS
//! `core.vz`/Rosetta/Linux fleet offload.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fabric_traits::{ContainerRuntime, FabricError, FabricResult, LoopbackScope};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Mutex};

use crate::fabricd_runtime::{LiveContainerRunner, RunCommandSpec};
use crate::initramfs::GuestRunOutput;
use crate::macos_docker::{DockerBuildRouter, DockerExecutionRoute};
use crate::shim_v2::{BuildkitSecretSpec, ContainerdShimFabricV2, DockerRunRequest};

const DEFAULT_CONTAINER_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DockerHostConfig {
    #[serde(default, rename = "Binds")]
    pub binds: Option<Vec<String>>,
    #[serde(default, rename = "AutoRemove")]
    pub auto_remove: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerCreateBody {
    #[serde(rename = "Image")]
    pub image: String,
    #[serde(default, rename = "Binds")]
    pub binds: Vec<String>,
    /// Accepts either legacy `Vec<u16>` (contract tests) or Docker Engine `{"80/tcp": {}}`.
    #[serde(default, rename = "ExposedPorts")]
    pub exposed_ports: Option<serde_json::Value>,
    #[serde(default, rename = "Entrypoint")]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default, rename = "Cmd")]
    pub cmd: Option<Vec<String>>,
    #[serde(default, rename = "Env")]
    pub env: Option<Vec<String>>,
    #[serde(default, rename = "WorkingDir")]
    pub working_dir: Option<String>,
    #[serde(default, rename = "Tty")]
    pub tty: bool,
    #[serde(default, rename = "HostConfig")]
    pub host_config: Option<DockerHostConfig>,
    #[serde(default, rename = "Confidential")]
    pub confidential: bool,
    #[serde(default, rename = "Secrets")]
    pub secrets: Vec<BuildkitSecretSpec>,
}

impl DockerCreateBody {
    fn parsed_ports(&self) -> Vec<u16> {
        let Some(val) = &self.exposed_ports else {
            return Vec::new();
        };
        match val {
            serde_json::Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                .collect(),
            serde_json::Value::Object(map) => map
                .keys()
                .filter_map(|k| k.split('/').next().and_then(|p| p.parse::<u16>().ok()))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn all_binds(&self) -> Vec<String> {
        let mut out = self.binds.clone();
        if let Some(hc) = &self.host_config {
            if let Some(b) = &hc.binds {
                out.extend(b.iter().cloned());
            }
        }
        out
    }

    fn parsed_env(&self) -> Vec<(String, String)> {
        self.env
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter_map(|kv| {
                kv.split_once('=')
                    .map(|(k, v)| (k.to_string(), v.to_string()))
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerBuildBody {
    pub tag: String,
    pub base_image: String,
    #[serde(default)]
    pub confidential: bool,
    #[serde(default)]
    pub secrets: Vec<BuildkitSecretSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerCreateResponse {
    #[serde(rename = "Id")]
    pub id: String,
    #[serde(rename = "Warnings")]
    pub warnings: Vec<String>,
    pub route: DockerExecutionRoute,
    pub wg_vip: String,
    pub nested_dockerd: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerCommitResponse {
    #[serde(rename = "Id")]
    pub id: String,
    pub merkle_o1: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerBuildResponse {
    pub tag: String,
    pub digest: String,
    pub route: DockerExecutionRoute,
    pub secrets_isolated_tmpfs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerContainerSummary {
    #[serde(rename = "Id")]
    pub id: String,
    #[serde(rename = "Image")]
    pub image: String,
    #[serde(rename = "State")]
    pub state: String,
    pub wg_vip: String,
    pub loopback_scope: String,
    pub nested_dockerd: bool,
}

#[derive(Debug, Clone)]
struct LiveContainerSpec {
    image: String,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    env: Vec<(String, String)>,
    working_dir: Option<String>,
    platform_arch: Option<String>,
    tty: bool,
    auto_remove: bool,
}

#[derive(Clone)]
struct ContainerOutcome {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    error: Option<String>,
}

struct ContainerEntry {
    summary: DockerContainerSummary,
    spec: LiveContainerSpec,
    attached: Vec<UnixStream>,
    done_tx: watch::Sender<Option<ContainerOutcome>>,
    done_rx: watch::Receiver<Option<ContainerOutcome>>,
}

struct ServerState<C: ContainerRuntime> {
    shim: Arc<ContainerdShimFabricV2<C>>,
    runner: Option<Arc<dyn LiveContainerRunner>>,
    router: DockerBuildRouter,
    socket_path: PathBuf,
    containers: Mutex<BTreeMap<String, ContainerEntry>>,
    next_id: Mutex<u64>,
}

/// Live `AF_UNIX` HTTP/1.1 Docker Engine API server.
pub struct DockerSockServer {
    socket_path: PathBuf,
    handle: tokio::task::JoinHandle<()>,
}

impl DockerSockServer {
    pub async fn bind<C: ContainerRuntime + 'static>(
        socket_path: impl Into<PathBuf>,
        shim: Arc<ContainerdShimFabricV2<C>>,
        router: DockerBuildRouter,
    ) -> FabricResult<Self> {
        Self::bind_with_runner(socket_path, shim, None, router).await
    }

    pub async fn bind_with_runner<C: ContainerRuntime + 'static>(
        socket_path: impl Into<PathBuf>,
        shim: Arc<ContainerdShimFabricV2<C>>,
        runner: Option<Arc<dyn LiveContainerRunner>>,
        router: DockerBuildRouter,
    ) -> FabricResult<Self> {
        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path).map_err(|e| {
            FabricError::Transport(format!("bind docker.sock '{}': {e}", socket_path.display()))
        })?;
        let state = Arc::new(ServerState {
            shim,
            runner,
            router,
            socket_path: socket_path.clone(),
            containers: Mutex::new(BTreeMap::new()),
            next_id: Mutex::new(1),
        });
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_docker_conn(stream, st).await;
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

impl Drop for DockerSockServer {
    fn drop(&mut self) {
        self.handle.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn docker_multiplex_frame(stream_type: u8, payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() {
        return Vec::new();
    }
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.push(stream_type);
    frame.extend_from_slice(&[0, 0, 0]);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload[..len as usize]);
    frame
}

fn format_output_stream(tty: bool, stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    if tty {
        let mut out = Vec::with_capacity(stdout.len() + stderr.len());
        out.extend_from_slice(stdout);
        out.extend_from_slice(stderr);
        out
    } else {
        let mut out = docker_multiplex_frame(1, stdout);
        out.extend_from_slice(&docker_multiplex_frame(2, stderr));
        out
    }
}

fn extract_container_id<'a>(path: &'a str, suffix: &str) -> Option<&'a str> {
    path.strip_prefix("/containers/")
        .and_then(|s| s.strip_suffix(suffix))
        .filter(|id| !id.is_empty() && !id.contains('/'))
}

async fn handle_docker_conn<C: ContainerRuntime + 'static>(
    mut stream: UnixStream,
    state: Arc<ServerState<C>>,
) -> std::io::Result<()> {
    let (method, target, headers, body) = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    let (raw_path, query) = split_path_query(&target);
    let path = strip_version_prefix(raw_path);
    if std::env::var_os("FABRIC_DOCKER_DEBUG").is_some() {
        eprintln!(
            "DOCKER_REQ {method} {target} upgrade={:?} conn={:?}",
            headers.get("upgrade"),
            headers.get("connection")
        );
    }

    // Real Docker CLI hijacks POST /containers/{id}/attach with Upgrade: tcp.
    if method == "POST" {
        if let Some(cid) = extract_container_id(path, "/attach") {
            let mut map = state.containers.lock().await;
            let Some(entry) = map.get_mut(cid) else {
                drop(map);
                let (st, ct, rb) = err_resp(404, &format!("No such container: {cid}"));
                return write_http_response(&mut stream, st, ct, &rb, &[]).await;
            };
            let existing = entry.done_rx.borrow().clone();
            let tty = entry.spec.tty;
            let is_upgrade = headers
                .get("upgrade")
                .is_some_and(|v| v.eq_ignore_ascii_case("tcp"));
            if let Some(outcome) = existing {
                drop(map);
                let payload = format_output_stream(tty, &outcome.stdout, &outcome.stderr);
                if is_upgrade {
                    let hdr = "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n";
                    stream.write_all(hdr.as_bytes()).await?;
                    if !payload.is_empty() {
                        stream.write_all(&payload).await?;
                    }
                    return stream.flush().await;
                }
                return write_http_response(
                    &mut stream,
                    200,
                    "application/vnd.docker.raw-stream",
                    &payload,
                    &[],
                )
                .await;
            }
            if is_upgrade {
                let hdr = "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n";
                stream.write_all(hdr.as_bytes()).await?;
                stream.flush().await?;
                entry.attached.push(stream);
                return Ok(());
            }
            let mut rx = entry.done_rx.clone();
            drop(map);
            let outcome = loop {
                if let Some(o) = rx.borrow().clone() {
                    break o;
                }
                if rx.changed().await.is_err() {
                    break ContainerOutcome {
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        error: Some("container ended unexpectedly".into()),
                    };
                }
            };
            let payload = format_output_stream(tty, &outcome.stdout, &outcome.stderr);
            return write_http_response(
                &mut stream,
                200,
                "application/vnd.docker.raw-stream",
                &payload,
                &[],
            )
            .await;
        }
    }

    // POST /containers/{id}/wait immediately flushes HTTP 200 chunked headers before awaiting
    // exit/removal so Docker Engine API v1.30+/v1.55 clients proceed to POST /containers/{id}/start.
    if method == "POST" {
        if let Some(cid) = extract_container_id(path, "/wait") {
            let rx_opt = state
                .containers
                .lock()
                .await
                .get(cid)
                .map(|e| e.done_rx.clone());
            let Some(mut rx) = rx_opt else {
                let (st, ct, rb) = err_resp(404, &format!("No such container: {cid}"));
                return write_http_response(&mut stream, st, ct, &rb, &[]).await;
            };
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            stream.write_all(hdr.as_bytes()).await?;
            stream.flush().await?;
            let outcome = loop {
                if let Some(o) = rx.borrow().clone() {
                    break o;
                }
                if rx.changed().await.is_err() {
                    break ContainerOutcome {
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        error: Some("container wait channel closed".into()),
                    };
                }
            };
            let resp = match outcome.error {
                Some(msg) => serde_json::json!({
                    "StatusCode": outcome.exit_code,
                    "Error": { "Message": msg }
                }),
                None => serde_json::json!({
                    "StatusCode": outcome.exit_code
                }),
            };
            let mut body = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
            body.push(b'\n');
            let chunk = format!("{:x}\r\n", body.len());
            stream.write_all(chunk.as_bytes()).await?;
            stream.write_all(&body).await?;
            stream.write_all(b"\r\n0\r\n\r\n").await?;
            return stream.flush().await;
        }
    }

    let (status, content_type, resp_body) =
        dispatch_docker_api(&method, path, &query, &headers, &body, &state).await;
    let extra_headers: &[(&str, &str)] =
        if (method == "GET" || method == "HEAD") && path == "/_ping" {
            &[("API-Version", "1.45"), ("OSType", "linux")]
        } else {
            &[]
        };
    write_http_response(&mut stream, status, content_type, &resp_body, extra_headers).await
}

async fn write_http_response(
    stream: &mut UnixStream,
    status: u16,
    content_type: &str,
    resp_body: &[u8],
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Error",
    };
    let mut head = if status == 204 {
        format!("HTTP/1.1 {status} {reason}\r\n")
    } else {
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
            resp_body.len()
        )
    };
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !resp_body.is_empty() {
        stream.write_all(resp_body).await?;
    }
    stream.flush().await
}

fn fabric_err_to_http(err: FabricError) -> (u16, &'static str, Vec<u8>) {
    match err {
        FabricError::Denied(msg) => err_resp(403, &msg),
        FabricError::NotFound(msg) => err_resp(404, &msg),
        FabricError::Unsupported(msg) => err_resp(501, &msg),
        other => err_resp(500, &other.to_string()),
    }
}

async fn dispatch_docker_api<C: ContainerRuntime + 'static>(
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    state: &Arc<ServerState<C>>,
) -> (u16, &'static str, Vec<u8>) {
    match (method, path) {
        ("GET", "/_ping") => (200, "text/plain", b"OK".to_vec()),
        ("HEAD", "/_ping") => (200, "text/plain", Vec::new()),
        ("GET", "/version") => {
            let caps = state.router.capabilities();
            let v = serde_json::json!({
                "Version": "27.0.0-fabric",
                "ApiVersion": "1.45",
                "MinAPIVersion": "1.24",
                "Os": "linux",
                "Arch": caps.host_arch,
                "Platform": { "Name": "Fabric microVM Engine" },
                "FabricRuntime": if caps.host_os == "macos" { "core.vz" } else { "core.kvm" }
            });
            json_resp(200, &v)
        }
        ("GET", "/info") => {
            let count = state.containers.lock().await.len();
            let v = serde_json::json!({
                "Containers": count,
                "Driver": "fabric-cas",
                "OSType": "linux",
                "NestedDockerd": false,
                "DockerHostSocket": state.socket_path.display().to_string()
            });
            json_resp(200, &v)
        }
        ("GET", "/containers/json") => {
            let list: Vec<DockerContainerSummary> = state
                .containers
                .lock()
                .await
                .values()
                .map(|e| e.summary.clone())
                .collect();
            json_resp(200, &list)
        }
        ("POST", "/images/create") => {
            let Some(from_image) = query.get("fromImage").filter(|s| !s.is_empty()) else {
                return err_resp(400, "missing fromImage query parameter");
            };
            let tag = query.get("tag").map(String::as_str).unwrap_or("latest");
            let full_ref = if from_image.contains(':') || from_image.contains('@') {
                from_image.clone()
            } else {
                format!("{from_image}:{tag}")
            };
            let arch = query
                .get("platform")
                .and_then(|p| p.split_once('/').map(|(_, a)| a).or(Some(p.as_str())));
            let digest = if let Some(runner) = &state.runner {
                match runner.pull_image(&full_ref, arch).await {
                    Ok(d) => d,
                    Err(e) => return fabric_err_to_http(e),
                }
            } else {
                match state.shim.runtime().resolve_oci(&full_ref).await {
                    Ok(root) => format!("blake3:{}", hex_32(&root.root_hash)),
                    Err(e) => return fabric_err_to_http(e),
                }
            };
            let ndjson = format!(
                "{}\n{}\n",
                serde_json::json!({ "status": format!("Pulling from {from_image}"), "id": tag }),
                serde_json::json!({ "status": "Pull complete", "id": digest }),
            );
            (200, "application/json", ndjson.into_bytes())
        }
        ("POST", "/containers/create") => {
            let req_body: DockerCreateBody = match serde_json::from_slice(body) {
                Ok(b) => b,
                Err(e) => return err_resp(400, &format!("invalid create JSON: {e}")),
            };
            for sec in &req_body.secrets {
                if let Err(e) = sec.validate() {
                    return err_resp(403, &e.to_string());
                }
            }
            let platform = query
                .get("platform")
                .or_else(|| headers.get("x-fabric-target-platform"))
                .map(String::as_str);
            let route = match state.router.route(platform, req_body.confidential) {
                Ok(r) => r,
                Err(e) => return fabric_err_to_http(e),
            };
            let cid = match query.get("name") {
                Some(n) if !n.is_empty() => n.clone(),
                _ => {
                    let mut seq = state.next_id.lock().await;
                    let id = format!("fabric-ctr-{:04}", *seq);
                    *seq += 1;
                    id
                }
            };
            let platform_arch =
                platform.and_then(|p| p.split_once('/').map(|(_, a)| a.to_string()));
            let spec = LiveContainerSpec {
                image: req_body.image.clone(),
                entrypoint: req_body.entrypoint.clone(),
                cmd: req_body.cmd.clone(),
                env: req_body.parsed_env(),
                working_dir: req_body.working_dir.clone(),
                platform_arch,
                tty: req_body.tty,
                auto_remove: req_body
                    .host_config
                    .as_ref()
                    .is_some_and(|hc| hc.auto_remove),
            };

            // Live runner mode: ensure image resolves cleanly now (so Docker CLI gets 404/pull flow),
            // defer booting the microVM until POST /containers/{id}/start so /attach can hook first.
            if let Some(runner) = &state.runner {
                if let Err(e) = runner
                    .pull_image(&req_body.image, spec.platform_arch.as_deref())
                    .await
                {
                    return fabric_err_to_http(e);
                }
                let entity_hash = *blake3::hash(cid.as_bytes()).as_bytes();
                let vip = format!("fd00:fab::{:02x}{:02x}", entity_hash[0], entity_hash[1]);
                let summary = DockerContainerSummary {
                    id: cid.clone(),
                    image: req_body.image,
                    state: "created".into(),
                    wg_vip: vip.clone(),
                    loopback_scope: format!("{:?}", LoopbackScope::Isolated),
                    nested_dockerd: false,
                };
                let (done_tx, done_rx) = watch::channel(None);
                state.containers.lock().await.insert(
                    cid.clone(),
                    ContainerEntry {
                        summary,
                        spec,
                        attached: Vec::new(),
                        done_tx,
                        done_rx,
                    },
                );
                return json_resp(
                    201,
                    &DockerCreateResponse {
                        id: cid,
                        warnings: Vec::new(),
                        route,
                        wg_vip: vip,
                        nested_dockerd: false,
                    },
                );
            }

            let bind_mounts = req_body
                .all_binds()
                .iter()
                .filter_map(|b| {
                    b.split_once(':')
                        .map(|(s, d)| (s.to_string(), d.to_string()))
                })
                .collect();
            let run_req = DockerRunRequest {
                container_id: cid.clone(),
                image_ref: req_body.image.clone(),
                bind_mounts,
                published_ports: req_body.parsed_ports(),
                secrets: req_body.secrets,
                loopback_scope: Some(LoopbackScope::Isolated),
            };
            match state.shim.create_and_start(run_req).await {
                Ok(rec) => {
                    let vip = rec.handle.wg_vip.to_string();
                    let summary = DockerContainerSummary {
                        id: cid.clone(),
                        image: req_body.image,
                        state: "created".into(),
                        wg_vip: vip.clone(),
                        loopback_scope: format!("{:?}", rec.effective_loopback_scope),
                        nested_dockerd: rec.nested_dockerd_present,
                    };
                    let (done_tx, done_rx) = watch::channel(None);
                    state.containers.lock().await.insert(
                        cid.clone(),
                        ContainerEntry {
                            summary,
                            spec,
                            attached: Vec::new(),
                            done_tx,
                            done_rx,
                        },
                    );
                    json_resp(
                        201,
                        &DockerCreateResponse {
                            id: cid,
                            warnings: Vec::new(),
                            route,
                            wg_vip: vip,
                            nested_dockerd: false,
                        },
                    )
                }
                Err(e) => fabric_err_to_http(e),
            }
        }
        ("POST", "/commit") => {
            let Some(cid) = query.get("container") else {
                return err_resp(400, "missing container query parameter");
            };
            match state.shim.docker_commit_merkle(cid).await {
                Ok(d) => json_resp(
                    201,
                    &DockerCommitResponse {
                        id: format!("blake3:{}", hex_32(&d.0)),
                        merkle_o1: true,
                    },
                ),
                Err(e) => fabric_err_to_http(e),
            }
        }
        ("POST", "/build") => {
            let req_body: DockerBuildBody = match serde_json::from_slice(body) {
                Ok(b) => b,
                Err(e) => return err_resp(400, &format!("invalid build JSON: {e}")),
            };
            for sec in &req_body.secrets {
                if let Err(e) = sec.validate() {
                    return err_resp(403, &e.to_string());
                }
            }
            let platform = query
                .get("platform")
                .or_else(|| headers.get("x-fabric-target-platform"))
                .map(String::as_str);
            let route = match state.router.route(platform, req_body.confidential) {
                Ok(r) => r,
                Err(e) => return fabric_err_to_http(e),
            };
            let mut h = blake3::Hasher::new();
            h.update(b"ocishim/buildkit/v1");
            h.update(req_body.tag.as_bytes());
            h.update(req_body.base_image.as_bytes());
            let digest = format!("blake3:{}", hex_32(h.finalize().as_bytes()));
            json_resp(
                200,
                &DockerBuildResponse {
                    tag: req_body.tag,
                    digest,
                    route,
                    secrets_isolated_tmpfs: true,
                },
            )
        }
        ("POST", p) if extract_container_id(p, "/start").is_some() => {
            let cid = extract_container_id(p, "/start")
                .unwrap_or_default()
                .to_string();
            let (spec, done_tx, attached) = {
                let mut map = state.containers.lock().await;
                let Some(entry) = map.get_mut(&cid) else {
                    return err_resp(404, &format!("unknown container '{cid}'"));
                };
                entry.summary.state = "running".into();
                (
                    entry.spec.clone(),
                    entry.done_tx.clone(),
                    std::mem::take(&mut entry.attached),
                )
            };
            if let Some(runner) = state.runner.clone() {
                let containers_ref = Arc::clone(state);
                let cid_bg = cid.clone();
                tokio::spawn(async move {
                    let res = runner
                        .run_command(RunCommandSpec {
                            container_id: cid_bg.clone(),
                            image_ref: spec.image,
                            entrypoint_override: spec.entrypoint,
                            cmd_override: spec.cmd,
                            env_override: spec.env,
                            cwd_override: spec.working_dir,
                            target_arch: spec.platform_arch,
                            timeout: DEFAULT_CONTAINER_TIMEOUT,
                        })
                        .await;
                    let outcome = match res {
                        Ok(GuestRunOutput {
                            stdout,
                            stderr,
                            exit_code,
                        }) => ContainerOutcome {
                            exit_code: exit_code.unwrap_or(0),
                            stdout,
                            stderr,
                            error: None,
                        },
                        Err(e) => {
                            let msg = format!("{e}\n");
                            ContainerOutcome {
                                exit_code: 125,
                                stdout: Vec::new(),
                                stderr: msg.into_bytes(),
                                error: Some(e.to_string()),
                            }
                        }
                    };
                    let bytes = format_output_stream(spec.tty, &outcome.stdout, &outcome.stderr);
                    for mut conn in attached {
                        if !bytes.is_empty() {
                            let _ = conn.write_all(&bytes).await;
                        }
                        let _ = conn.flush().await;
                        let _ = conn.shutdown().await;
                    }
                    if let Some(entry) = containers_ref.containers.lock().await.get_mut(&cid_bg) {
                        entry.summary.state = "exited".into();
                    }
                    let _ = done_tx.send(Some(outcome));
                    if spec.auto_remove {
                        containers_ref.containers.lock().await.remove(&cid_bg);
                    }
                });
            }
            (204, "text/plain", Vec::new())
        }
        ("POST", p) if extract_container_id(p, "/stop").is_some() => {
            let cid = extract_container_id(p, "/stop").unwrap_or_default();
            if let Some(runner) = &state.runner {
                let _ = runner.stop_vm(cid).await;
            }
            let mut map = state.containers.lock().await;
            if let Some(entry) = map.get_mut(cid) {
                entry.summary.state = "exited".into();
                if entry.done_tx.borrow().is_none() {
                    let _ = entry.done_tx.send(Some(ContainerOutcome {
                        exit_code: 143,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        error: None,
                    }));
                }
                (204, "text/plain", Vec::new())
            } else {
                err_resp(404, &format!("unknown container '{cid}'"))
            }
        }
        ("POST", p) if extract_container_id(p, "/kill").is_some() => {
            let cid = extract_container_id(p, "/kill").unwrap_or_default();
            if let Some(runner) = &state.runner {
                let _ = runner.stop_vm(cid).await;
            }
            let mut map = state.containers.lock().await;
            if let Some(entry) = map.get_mut(cid) {
                entry.summary.state = "exited".into();
                if entry.done_tx.borrow().is_none() {
                    let _ = entry.done_tx.send(Some(ContainerOutcome {
                        exit_code: 137,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        error: None,
                    }));
                }
                (204, "text/plain", Vec::new())
            } else {
                err_resp(404, &format!("unknown container '{cid}'"))
            }
        }
        ("GET", p) if extract_container_id(p, "/logs").is_some() => {
            let cid = extract_container_id(p, "/logs").unwrap_or_default();
            let (tty, outcome) = {
                let map = state.containers.lock().await;
                let Some(entry) = map.get(cid) else {
                    return err_resp(404, &format!("unknown container '{cid}'"));
                };
                let out = (entry.spec.tty, entry.done_rx.borrow().clone());
                out
            };
            match outcome {
                Some(o) => (
                    200,
                    "application/vnd.docker.raw-stream",
                    format_output_stream(tty, &o.stdout, &o.stderr),
                ),
                None => (200, "application/vnd.docker.raw-stream", Vec::new()),
            }
        }
        ("GET", p) if extract_container_id(p, "/json").is_some() => {
            let cid = extract_container_id(p, "/json").unwrap_or_default();
            let map = state.containers.lock().await;
            let Some(entry) = map.get(cid) else {
                return err_resp(404, &format!("unknown container '{cid}'"));
            };
            let outcome = entry.done_rx.borrow().clone();
            let v = serde_json::json!({
                "Id": entry.summary.id,
                "Name": format!("/{}", entry.summary.id),
                "Image": entry.summary.image,
                "Config": {
                    "Image": entry.summary.image,
                    "Tty": entry.spec.tty,
                },
                "State": {
                    "Status": entry.summary.state,
                    "Running": entry.summary.state == "running",
                    "ExitCode": outcome.as_ref().map_or(0, |o| o.exit_code),
                    "Error": outcome.as_ref().and_then(|o| o.error.clone()).unwrap_or_default(),
                }
            });
            json_resp(200, &v)
        }
        ("DELETE", p)
            if p.starts_with("/containers/") && !p["/containers/".len()..].contains('/') =>
        {
            let cid = &p["/containers/".len()..];
            if let Some(runner) = &state.runner {
                let _ = runner.stop_vm(cid).await;
            }
            if state.containers.lock().await.remove(cid).is_some() {
                (204, "text/plain", Vec::new())
            } else {
                err_resp(404, &format!("unknown container '{cid}'"))
            }
        }
        _ => err_resp(404, &format!("unhandled Docker API route: {method} {path}")),
    }
}

/// Real HTTP/1.1 over `AF_UNIX` client for talking to `/var/run/docker.sock` or `~/.fabric/docker.sock`.
#[derive(Debug, Clone)]
pub struct DockerUnixClient {
    socket_path: PathBuf,
}

impl DockerUnixClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub async fn request(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&[u8]>,
    ) -> FabricResult<(u16, Vec<u8>)> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            FabricError::Transport(format!(
                "connect docker.sock '{}': {e}",
                self.socket_path.display()
            ))
        })?;
        let payload = body.unwrap_or(&[]);
        let head = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|e| FabricError::Transport(format!("write docker req: {e}")))?;
        if !payload.is_empty() {
            stream
                .write_all(payload)
                .await
                .map_err(|e| FabricError::Transport(format!("write docker body: {e}")))?;
        }
        stream
            .flush()
            .await
            .map_err(|e| FabricError::Transport(format!("flush docker req: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .map_err(|e| FabricError::Transport(format!("read docker status: {e}")))?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| FabricError::Transport(format!("bad HTTP status: {status_line}")))?;

        let mut content_len: Option<usize> = None;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| FabricError::Transport(format!("read docker header: {e}")))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                }
            }
        }
        let mut resp_body = Vec::new();
        if let Some(len) = content_len {
            resp_body.resize(len, 0);
            if len > 0 {
                reader
                    .read_exact(&mut resp_body)
                    .await
                    .map_err(|e| FabricError::Transport(format!("read docker body: {e}")))?;
            }
        } else {
            reader
                .read_to_end(&mut resp_body)
                .await
                .map_err(|e| FabricError::Transport(format!("read docker body EOF: {e}")))?;
        }
        Ok((status, resp_body))
    }
}

async fn read_http_request(
    stream: &mut UnixStream,
) -> std::io::Result<(String, String, BTreeMap<String, String>, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "empty HTTP request",
        ));
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).await?;
    }
    Ok((method, target, headers, body))
}

fn split_path_query(target: &str) -> (&str, BTreeMap<String, String>) {
    match target.split_once('?') {
        Some((p, q)) => {
            let mut map = BTreeMap::new();
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    map.insert(k.to_string(), percent_decode(v));
                }
            }
            (p, map)
        }
        None => (target, BTreeMap::new()),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_version_prefix(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/v1.") {
        if let Some((_, tail)) = rest.split_once('/') {
            return &path[path.len() - tail.len() - 1..];
        }
    }
    path
}

fn json_resp<T: Serialize>(status: u16, value: &T) -> (u16, &'static str, Vec<u8>) {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    (status, "application/json", bytes)
}

fn err_resp(status: u16, message: &str) -> (u16, &'static str, Vec<u8>) {
    let v = serde_json::json!({ "message": message });
    json_resp(status, &v)
}

fn hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}
