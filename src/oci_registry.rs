//! Pure-Rust OCI Distribution v2 HTTP client, cosign Ed25519 signature verification,
//! and deterministic EROFS / eStargz TOC materialization into 4 KB BLAKE3 CAS chunks.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fabric_schema::runtime::{ArtifactRoot, MediaType};
use fabric_traits::{FabricError, FabricResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// Chunk size aligned with Fabric Layer 2 CAS (4 KiB).
pub const OCI_CAS_CHUNK_BYTES: usize = 4096;

/// Artifact verification policy enforced when pulling OCI manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OciPullPolicy {
    Permissive,
    SignedDigestOnly,
}

/// OCI image manifest descriptor (subset of OCI Image Spec v1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// OCI image manifest document served by `/v2/<name>/manifests/<ref>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciImageManifest {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "mediaType")]
    pub media_type: String,
    pub config: OciDescriptor,
    pub layers: Vec<OciDescriptor>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// Cosign-compatible Ed25519 signature envelope over an OCI manifest digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignEd25519Envelope {
    pub critical_image_ref: String,
    pub manifest_sha256_digest: String,
    pub signature_hex: String,
}

impl CosignEd25519Envelope {
    /// Sign a manifest digest deterministically with `signing_key`.
    pub fn sign(signing_key: &SigningKey, image_ref: &str, manifest_sha256_digest: &str) -> Self {
        let payload = Self::canonical_payload(image_ref, manifest_sha256_digest);
        let sig = signing_key.sign(payload.as_bytes());
        Self {
            critical_image_ref: image_ref.to_string(),
            manifest_sha256_digest: manifest_sha256_digest.to_string(),
            signature_hex: encode_hex(&sig.to_bytes()),
        }
    }

    /// Verify Ed25519 signature against `verifying_key` and expected `manifest_sha256_digest`.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        expected_manifest_digest: &str,
    ) -> FabricResult<()> {
        if self.manifest_sha256_digest != expected_manifest_digest {
            return Err(FabricError::Denied(format!(
                "cosign digest mismatch: envelope '{}' != manifest '{}'",
                self.manifest_sha256_digest, expected_manifest_digest
            )));
        }
        let sig_bytes = decode_hex(&self.signature_hex)
            .map_err(|e| FabricError::Denied(format!("invalid cosign hex signature: {e}")))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| FabricError::Denied("cosign signature must be 64 bytes".into()))?;
        let sig = Signature::from_bytes(&sig_arr);
        let payload =
            Self::canonical_payload(&self.critical_image_ref, &self.manifest_sha256_digest);
        verifying_key
            .verify(payload.as_bytes(), &sig)
            .map_err(|e| FabricError::Denied(format!("cosign verification failed: {e}")))
    }

    fn canonical_payload(image_ref: &str, digest: &str) -> String {
        format!("fabric.cosign.v1\nref={image_ref}\ndigest={digest}\n")
    }
}

/// Content-addressed EROFS / eStargz TOC entry produced from pulled OCI layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstargzTocEntry {
    pub layer_digest: String,
    pub media_type: String,
    pub estargz_lazy: bool,
    pub erofs_ro_dax: bool,
    pub byte_len: u64,
    pub chunk_blake3_digests: Vec<[u8; 32]>,
}

/// Materialized OCI image artifact verified and indexed into 4 KB BLAKE3 CAS chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledOciArtifact {
    pub image_ref: String,
    pub manifest_digest: String,
    pub signature_verified: bool,
    pub toc: Vec<EstargzTocEntry>,
    pub cas_chunks: BTreeMap<[u8; 32], Vec<u8>>,
    pub artifact_root: ArtifactRoot,
}

/// Subset of the OCI Image Config (`config` block inside the image config JSON blob).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciImageConfig {
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub env: Vec<String>,
    pub working_dir: String,
    pub architecture: String,
    pub os: String,
}

/// Real OCI image pulled over HTTP/HTTPS with raw layer blobs retained for initramfs assembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealPulledOciImage {
    pub image_ref: String,
    pub manifest_digest: String,
    pub config: OciImageConfig,
    pub layer_blobs: Vec<Vec<u8>>,
    pub artifact: PulledOciArtifact,
}

#[derive(Debug, Deserialize)]
struct OciIndexDocument {
    manifests: Vec<OciIndexEntry>,
}

#[derive(Debug, Deserialize)]
struct OciIndexEntry {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    platform: Option<OciPlatformSpec>,
}

#[derive(Debug, Deserialize)]
struct OciPlatformSpec {
    os: String,
    architecture: String,
}

#[derive(Debug, Default, Deserialize)]
struct RawOciConfigBlob {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    config: RawOciContainerConfig,
}

#[derive(Debug, Default, Deserialize)]
struct RawOciContainerConfig {
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
}

/// Normalize an OCI image reference (e.g. `alpine`, `alpine:3.20`, `docker.io/library/alpine`,
/// `ghcr.io/org/app:v1`, `127.0.0.1:5000/repo:tag`) into `(registry_host, repository, reference)`.
pub fn parse_image_ref(image: &str) -> (String, String, String) {
    let trimmed = image.trim();
    let (name_part, reference) = if let Some((n, d)) = trimmed.split_once('@') {
        (n, d.to_string())
    } else {
        // Only treat `:` after the final `/` as a tag separator so registry ports survive.
        let last_slash = trimmed.rfind('/').map_or(0, |i| i + 1);
        if let Some(rel_colon) = trimmed[last_slash..].find(':') {
            let idx = last_slash + rel_colon;
            (&trimmed[..idx], trimmed[idx + 1..].to_string())
        } else {
            (trimmed, "latest".to_string())
        }
    };

    let (registry, repo) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            let norm = if first == "docker.io" || first == "index.docker.io" {
                "registry-1.docker.io"
            } else {
                first
            };
            (norm.to_string(), rest.to_string())
        }
        _ => ("registry-1.docker.io".to_string(), name_part.to_string()),
    };

    let final_repo = if registry == "registry-1.docker.io" && !repo.contains('/') {
        format!("library/{repo}")
    } else {
        repo
    };
    (registry, final_repo, reference)
}

fn norm_arch(arch: &str) -> &str {
    match arch {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

fn parse_www_authenticate_bearer(header: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = header.trim().strip_prefix("Bearer ")?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in rest.split(',') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let val = v.trim().trim_matches('"').to_string();
        match k.trim().to_ascii_lowercase().as_str() {
            "realm" => realm = Some(val),
            "service" => service = Some(val),
            "scope" => scope = Some(val),
            _ => {}
        }
    }
    realm.map(|r| (r, service, scope))
}

/// Pure-Rust HTTP/1.1 OCI Distribution v2 client (`GET /v2/<name>/manifests/<ref>` & blobs).
#[derive(Debug, Clone)]
pub struct OciRegistryClient {
    endpoint: String,
    bearer_token: Option<String>,
    policy: OciPullPolicy,
    trusted_cosign_key: Option<VerifyingKey>,
}

impl OciRegistryClient {
    pub fn new(endpoint: impl Into<String>, policy: OciPullPolicy) -> Self {
        Self {
            endpoint: endpoint.into(),
            bearer_token: None,
            policy,
            trusted_cosign_key: None,
        }
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    pub fn with_trusted_cosign_key(mut self, key: VerifyingKey) -> Self {
        self.trusted_cosign_key = Some(key);
        self
    }

    /// Pull manifest, optionally verify cosign Ed25519 signature, fetch layer blobs,
    /// verify SHA-256 digests, and materialize EROFS / eStargz TOC + 4 KB BLAKE3 CAS chunks.
    pub async fn pull_image(
        &self,
        repository: &str,
        reference: &str,
    ) -> FabricResult<PulledOciArtifact> {
        let image_ref = format!("{repository}:{reference}");
        let manifest_path = format!("/v2/{repository}/manifests/{reference}");
        let (status, headers, manifest_bytes) = self
            .http_get(
                &manifest_path,
                "application/vnd.oci.image.manifest.v1+json, application/json",
            )
            .await?;
        if status != 200 {
            return Err(FabricError::Transport(format!(
                "OCI manifest pull '{image_ref}' failed with HTTP {status} (-EIO)"
            )));
        }

        let computed_digest = sha256_digest_string(&manifest_bytes);
        if let Some(hdr_digest) = headers.get("docker-content-digest") {
            if hdr_digest != &computed_digest {
                return Err(FabricError::Denied(format!(
                    "OCI manifest digest mismatch: header '{hdr_digest}' != computed '{computed_digest}'"
                )));
            }
        }

        let manifest: OciImageManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| FabricError::InvalidState(format!("invalid OCI manifest JSON: {e}")))?;

        let mut sig_verified = false;
        if let Some(sig_json) = headers
            .get("x-fabric-cosign-envelope")
            .or_else(|| manifest.annotations.get("dev.exadev.fabric.cosign"))
        {
            let env: CosignEd25519Envelope = serde_json::from_str(sig_json)
                .map_err(|e| FabricError::Denied(format!("malformed cosign envelope: {e}")))?;
            let vk = self.trusted_cosign_key.as_ref().ok_or_else(|| {
                FabricError::Denied("cosign envelope present but no trusted key configured".into())
            })?;
            env.verify(vk, &computed_digest)?;
            sig_verified = true;
        }

        if self.policy == OciPullPolicy::SignedDigestOnly && !sig_verified {
            return Err(FabricError::Denied(format!(
                "image '{image_ref}' rejected by SignedDigestOnly policy (missing verified cosign signature)"
            )));
        }

        let mut cas_chunks = BTreeMap::new();
        let mut toc = Vec::with_capacity(manifest.layers.len());
        let mut root_hasher = blake3::Hasher::new();
        root_hasher.update(b"ocishim/erofs-estargz/v1");
        root_hasher.update(computed_digest.as_bytes());
        let mut total_size = 0u64;

        for layer in &manifest.layers {
            let blob_path = format!("/v2/{repository}/blobs/{}", layer.digest);
            let (b_status, _b_hdrs, blob) = self
                .http_get(&blob_path, "application/octet-stream")
                .await?;
            if b_status != 200 {
                return Err(FabricError::Transport(format!(
                    "OCI blob '{}' fetch failed with HTTP {b_status} (-EIO)",
                    layer.digest
                )));
            }
            let actual_blob_digest = sha256_digest_string(&blob);
            if actual_blob_digest != layer.digest {
                return Err(FabricError::Denied(format!(
                    "OCI layer digest mismatch: expected '{}', got '{actual_blob_digest}'",
                    layer.digest
                )));
            }
            let estargz_lazy = layer.media_type.contains("estargz")
                || layer
                    .annotations
                    .contains_key("containerd.io/snapshot/stargz/toc.digest");
            let erofs_ro_dax = !layer.media_type.contains("rw");

            let mut chunk_digests = Vec::new();
            for chunk in blob.chunks(OCI_CAS_CHUNK_BYTES) {
                let d = *blake3::hash(chunk).as_bytes();
                root_hasher.update(&d);
                cas_chunks.insert(d, chunk.to_vec());
                chunk_digests.push(d);
            }
            total_size = total_size.saturating_add(blob.len() as u64);
            toc.push(EstargzTocEntry {
                layer_digest: layer.digest.clone(),
                media_type: layer.media_type.clone(),
                estargz_lazy,
                erofs_ro_dax,
                byte_len: blob.len() as u64,
                chunk_blake3_digests: chunk_digests,
            });
        }

        let root_hash = *root_hasher.finalize().as_bytes();
        let artifact_root = ArtifactRoot {
            root_hash,
            media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
            size_bytes: total_size,
            manifest_cbor: manifest_bytes,
            boot_payload: None,
            extra: BTreeMap::from([(
                "oci.manifest.digest".into(),
                computed_digest.as_bytes().to_vec(),
            )]),
        };

        Ok(PulledOciArtifact {
            image_ref,
            manifest_digest: computed_digest,
            signature_verified: sig_verified,
            toc,
            cas_chunks,
            artifact_root,
        })
    }

    /// Pull a real OCI image over HTTPS/HTTP (including Docker Hub Bearer token auth, multi-arch
    /// manifest list resolution, blob redirects, SHA-256 verification, and image config parsing).
    pub async fn pull_image_real(
        &self,
        image: &str,
        target_os: &str,
        target_arch: &str,
        registry_override: Option<&str>,
    ) -> FabricResult<RealPulledOciImage> {
        let (parsed_registry, repository, reference) = parse_image_ref(image);
        let base_url = if let Some(ov) = registry_override {
            let trimmed = ov.trim_end_matches('/');
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                trimmed.to_string()
            } else {
                format!("http://{trimmed}")
            }
        } else if parsed_registry.starts_with("127.0.0.1")
            || parsed_registry.starts_with("localhost")
        {
            format!("http://{parsed_registry}")
        } else {
            format!("https://{parsed_registry}")
        };

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()
            .map_err(|e| FabricError::Transport(format!("build reqwest client: {e}")))?;

        let mut bearer = self.bearer_token.clone();
        let manifest_accept = concat!(
            "application/vnd.oci.image.index.v1+json, ",
            "application/vnd.docker.distribution.manifest.list.v2+json, ",
            "application/vnd.oci.image.manifest.v1+json, ",
            "application/vnd.docker.distribution.manifest.v2+json, ",
            "application/json"
        );
        let manifest_url = format!("{base_url}/v2/{repository}/manifests/{reference}");
        let (mut m_status, mut m_headers, mut m_bytes) =
            reqwest_get(&http, &manifest_url, manifest_accept, bearer.as_deref()).await?;

        if m_status == 401 && bearer.is_none() {
            if let Some(chal) = m_headers.get("www-authenticate") {
                if let Some((realm, service, scope)) = parse_www_authenticate_bearer(chal) {
                    let mut tok_req = http.get(&realm);
                    let mut qp = Vec::new();
                    if let Some(s) = service {
                        qp.push(("service", s));
                    }
                    if let Some(sc) = scope {
                        qp.push(("scope", sc));
                    }
                    if !qp.is_empty() {
                        tok_req = tok_req.query(&qp);
                    }
                    let tok_resp = tok_req.send().await.map_err(|e| {
                        FabricError::Transport(format!("OCI auth token fetch: {e}"))
                    })?;
                    if !tok_resp.status().is_success() {
                        return Err(FabricError::Denied(format!(
                            "OCI bearer token exchange failed with HTTP {}",
                            tok_resp.status()
                        )));
                    }
                    let tok_json: serde_json::Value = tok_resp
                        .json()
                        .await
                        .map_err(|e| FabricError::InvalidState(format!("OCI token JSON: {e}")))?;
                    let tok = tok_json
                        .get("token")
                        .or_else(|| tok_json.get("access_token"))
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            FabricError::Denied("OCI auth response missing token field".into())
                        })?;
                    bearer = Some(tok.to_string());
                    let retry =
                        reqwest_get(&http, &manifest_url, manifest_accept, bearer.as_deref())
                            .await?;
                    m_status = retry.0;
                    m_headers = retry.1;
                    m_bytes = retry.2;
                }
            }
        }

        if m_status != 200 {
            return Err(FabricError::Transport(format!(
                "OCI manifest pull '{image}' ({manifest_url}) failed with HTTP {m_status} (-EIO)"
            )));
        }

        // Resolve manifest index / list to the requested os/arch.
        let want_arch = norm_arch(target_arch);
        let want_os = target_os.to_ascii_lowercase();
        let content_type = m_headers
            .get("content-type")
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let looks_like_index = content_type.contains("manifest.list")
            || content_type.contains("image.index")
            || serde_json::from_slice::<OciIndexDocument>(&m_bytes).is_ok();
        let (final_manifest_headers, final_manifest_bytes) = if looks_like_index {
            let idx: OciIndexDocument = serde_json::from_slice(&m_bytes)
                .map_err(|e| FabricError::InvalidState(format!("parse OCI index JSON: {e}")))?;
            let chosen = idx
                .manifests
                .iter()
                .find(|m| {
                    m.platform.as_ref().is_some_and(|p| {
                        p.os.eq_ignore_ascii_case(&want_os)
                            && norm_arch(&p.architecture).eq_ignore_ascii_case(want_arch)
                    })
                })
                .ok_or_else(|| {
                    FabricError::NotFound(format!(
                        "image '{image}' has no manifest matching {want_os}/{want_arch}"
                    ))
                })?;
            let plat_url = format!("{base_url}/v2/{repository}/manifests/{}", chosen.digest);
            let (ps, ph, pb) =
                reqwest_get(&http, &plat_url, &chosen.media_type, bearer.as_deref()).await?;
            if ps != 200 {
                return Err(FabricError::Transport(format!(
                    "OCI platform manifest '{}' failed with HTTP {ps} (-EIO)",
                    chosen.digest
                )));
            }
            let actual = sha256_digest_string(&pb);
            if actual != chosen.digest {
                return Err(FabricError::Denied(format!(
                    "OCI platform manifest digest mismatch: expected '{}', got '{actual}'",
                    chosen.digest
                )));
            }
            (ph, pb)
        } else {
            (m_headers, m_bytes)
        };

        let computed_digest = sha256_digest_string(&final_manifest_bytes);
        if let Some(hdr_digest) = final_manifest_headers.get("docker-content-digest") {
            if hdr_digest != &computed_digest {
                return Err(FabricError::Denied(format!(
                    "OCI manifest digest mismatch: header '{hdr_digest}' != computed '{computed_digest}'"
                )));
            }
        }

        let manifest: OciImageManifest = serde_json::from_slice(&final_manifest_bytes)
            .map_err(|e| FabricError::InvalidState(format!("invalid OCI manifest JSON: {e}")))?;

        let mut sig_verified = false;
        if let Some(sig_json) = final_manifest_headers
            .get("x-fabric-cosign-envelope")
            .or_else(|| manifest.annotations.get("dev.exadev.fabric.cosign"))
        {
            let env: CosignEd25519Envelope = serde_json::from_str(sig_json)
                .map_err(|e| FabricError::Denied(format!("malformed cosign envelope: {e}")))?;
            let vk = self.trusted_cosign_key.as_ref().ok_or_else(|| {
                FabricError::Denied("cosign envelope present but no trusted key configured".into())
            })?;
            env.verify(vk, &computed_digest)?;
            sig_verified = true;
        }
        if self.policy == OciPullPolicy::SignedDigestOnly && !sig_verified {
            return Err(FabricError::Denied(format!(
                "image '{image}' rejected by SignedDigestOnly policy"
            )));
        }

        // Fetch and verify config blob.
        let cfg_url = format!(
            "{base_url}/v2/{repository}/blobs/{}",
            manifest.config.digest
        );
        let (cs, _, cfg_bytes) = reqwest_get(
            &http,
            &cfg_url,
            "application/octet-stream",
            bearer.as_deref(),
        )
        .await?;
        if cs != 200 {
            return Err(FabricError::Transport(format!(
                "OCI config blob '{}' fetch failed with HTTP {cs} (-EIO)",
                manifest.config.digest
            )));
        }
        let actual_cfg_digest = sha256_digest_string(&cfg_bytes);
        if actual_cfg_digest != manifest.config.digest {
            return Err(FabricError::Denied(format!(
                "OCI config digest mismatch: expected '{}', got '{actual_cfg_digest}'",
                manifest.config.digest
            )));
        }
        let raw_cfg: RawOciConfigBlob = serde_json::from_slice(&cfg_bytes)
            .map_err(|e| FabricError::InvalidState(format!("invalid OCI config JSON: {e}")))?;
        let config = OciImageConfig {
            entrypoint: raw_cfg.config.entrypoint.unwrap_or_default(),
            cmd: raw_cfg.config.cmd.unwrap_or_default(),
            env: raw_cfg.config.env.unwrap_or_default(),
            working_dir: raw_cfg.config.working_dir.unwrap_or_default(),
            architecture: raw_cfg.architecture,
            os: raw_cfg.os,
        };

        // Fetch and verify every layer blob.
        let mut cas_chunks = BTreeMap::new();
        let mut toc = Vec::with_capacity(manifest.layers.len());
        let mut layer_blobs = Vec::with_capacity(manifest.layers.len());
        let mut root_hasher = blake3::Hasher::new();
        root_hasher.update(b"ocishim/erofs-estargz/v1");
        root_hasher.update(computed_digest.as_bytes());
        let mut total_size = 0u64;

        for layer in &manifest.layers {
            let blob_url = format!("{base_url}/v2/{repository}/blobs/{}", layer.digest);
            let (bs, _, blob) = reqwest_get(
                &http,
                &blob_url,
                "application/octet-stream",
                bearer.as_deref(),
            )
            .await?;
            if bs != 200 {
                return Err(FabricError::Transport(format!(
                    "OCI blob '{}' fetch failed with HTTP {bs} (-EIO)",
                    layer.digest
                )));
            }
            let actual_blob_digest = sha256_digest_string(&blob);
            if actual_blob_digest != layer.digest {
                return Err(FabricError::Denied(format!(
                    "OCI layer digest mismatch: expected '{}', got '{actual_blob_digest}'",
                    layer.digest
                )));
            }
            let estargz_lazy = layer.media_type.contains("estargz")
                || layer
                    .annotations
                    .contains_key("containerd.io/snapshot/stargz/toc.digest");
            let erofs_ro_dax = !layer.media_type.contains("rw");

            let mut chunk_digests = Vec::new();
            for chunk in blob.chunks(OCI_CAS_CHUNK_BYTES) {
                let d = *blake3::hash(chunk).as_bytes();
                root_hasher.update(&d);
                cas_chunks.insert(d, chunk.to_vec());
                chunk_digests.push(d);
            }
            total_size = total_size.saturating_add(blob.len() as u64);
            toc.push(EstargzTocEntry {
                layer_digest: layer.digest.clone(),
                media_type: layer.media_type.clone(),
                estargz_lazy,
                erofs_ro_dax,
                byte_len: blob.len() as u64,
                chunk_blake3_digests: chunk_digests,
            });
            layer_blobs.push(blob);
        }

        let root_hash = *root_hasher.finalize().as_bytes();
        let artifact_root = ArtifactRoot {
            root_hash,
            media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
            size_bytes: total_size,
            manifest_cbor: final_manifest_bytes,
            boot_payload: None,
            extra: BTreeMap::from([(
                "oci.manifest.digest".into(),
                computed_digest.as_bytes().to_vec(),
            )]),
        };
        let image_ref = format!("{repository}:{reference}");
        Ok(RealPulledOciImage {
            image_ref: image_ref.clone(),
            manifest_digest: computed_digest.clone(),
            config,
            layer_blobs,
            artifact: PulledOciArtifact {
                image_ref,
                manifest_digest: computed_digest,
                signature_verified: sig_verified,
                toc,
                cas_chunks,
                artifact_root,
            },
        })
    }

    async fn http_get(
        &self,
        path: &str,
        accept: &str,
    ) -> FabricResult<(u16, BTreeMap<String, String>, Vec<u8>)> {
        let addr = self
            .endpoint
            .strip_prefix("http://")
            .unwrap_or(&self.endpoint);
        let mut stream = TcpStream::connect(addr).await.map_err(|e| {
            FabricError::Transport(format!("OCI connect '{addr}' failed (-EIO): {e}"))
        })?;

        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: {accept}\r\nConnection: close\r\n"
        );
        if let Some(tok) = &self.bearer_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| FabricError::Transport(format!("OCI write failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| FabricError::Transport(format!("OCI flush failed: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .map_err(|e| FabricError::Transport(format!("OCI read status failed: {e}")))?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                FabricError::Transport(format!("malformed HTTP status line: '{status_line}'"))
            })?;

        let mut headers = BTreeMap::new();
        let mut content_length: Option<usize> = None;
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| FabricError::Transport(format!("OCI read header failed: {e}")))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_string();
                if key == "content-length" {
                    content_length = val.parse::<usize>().ok();
                }
                headers.insert(key, val);
            }
        }

        let mut body = Vec::new();
        if let Some(len) = content_length {
            body.resize(len, 0);
            reader
                .read_exact(&mut body)
                .await
                .map_err(|e| FabricError::Transport(format!("OCI read body failed: {e}")))?;
        } else {
            reader
                .read_to_end(&mut body)
                .await
                .map_err(|e| FabricError::Transport(format!("OCI read body EOF failed: {e}")))?;
        }

        Ok((status, headers, body))
    }
}

#[derive(Default)]
struct MockRegistryState {
    manifests: BTreeMap<(String, String), (Vec<u8>, Option<String>)>,
    blobs: BTreeMap<String, Vec<u8>>,
    online: bool,
}

/// Embedded pure-Rust HTTP/1.1 OCI Distribution v2 server for live integration tests.
pub struct MockOciRegistryServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockRegistryState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockOciRegistryServer {
    pub async fn start() -> FabricResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| FabricError::Transport(format!("bind mock OCI registry: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("mock OCI local_addr: {e}")))?;
        let state = Arc::new(Mutex::new(MockRegistryState {
            manifests: BTreeMap::new(),
            blobs: BTreeMap::new(),
            online: true,
        }));
        let st = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st_conn = Arc::clone(&st);
                tokio::spawn(async move {
                    let _ = handle_mock_registry_conn(stream, st_conn).await;
                });
            }
        });
        Ok(Self {
            addr,
            state,
            handle,
        })
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn set_online(&self, online: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.online = online;
        }
    }

    /// Publish a multi-layer OCI image (with optional Ed25519 cosign signature) into the server.
    pub fn publish_image(
        &self,
        repository: &str,
        reference: &str,
        layers: Vec<(String, Vec<u8>, bool)>,
        signing_key: Option<&SigningKey>,
    ) -> FabricResult<String> {
        let config_bytes = br#"{"architecture":"arm64","os":"linux"}"#.to_vec();
        let config_digest = sha256_digest_string(&config_bytes);

        let mut layer_descs = Vec::with_capacity(layers.len());
        let mut blobs_to_insert = vec![(config_digest.clone(), config_bytes.clone())];

        for (media_type, bytes, estargz_lazy) in layers {
            let d = sha256_digest_string(&bytes);
            let mut annotations = BTreeMap::new();
            if estargz_lazy {
                annotations.insert("containerd.io/snapshot/stargz/toc.digest".into(), d.clone());
            }
            layer_descs.push(OciDescriptor {
                media_type,
                digest: d.clone(),
                size: bytes.len() as u64,
                annotations,
            });
            blobs_to_insert.push((d, bytes));
        }

        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: MediaType::OCI_IMAGE_MANIFEST.into(),
            config: OciDescriptor {
                media_type: "application/vnd.oci.image.config.v1+json".into(),
                digest: config_digest,
                size: config_bytes.len() as u64,
                annotations: BTreeMap::new(),
            },
            layers: layer_descs,
            annotations: BTreeMap::new(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|e| FabricError::InvalidState(format!("encode manifest: {e}")))?;
        let manifest_digest = sha256_digest_string(&manifest_bytes);

        let cosign_hdr = signing_key.map(|sk| {
            let env = CosignEd25519Envelope::sign(
                sk,
                &format!("{repository}:{reference}"),
                &manifest_digest,
            );
            serde_json::to_string(&env).unwrap_or_default()
        });

        let mut g = self
            .state
            .lock()
            .map_err(|_| FabricError::InvalidState("mock registry lock poisoned".into()))?;
        for (d, b) in blobs_to_insert {
            g.blobs.insert(d, b);
        }
        g.manifests.insert(
            (repository.to_string(), reference.to_string()),
            (manifest_bytes, cosign_hdr),
        );
        Ok(manifest_digest)
    }
}

impl Drop for MockOciRegistryServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn handle_mock_registry_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockRegistryState>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(&mut stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
    let resp = {
        let g = state.lock().expect("registry lock");
        if !g.online {
            (
                503u16,
                Vec::<(String, String)>::new(),
                b"registry offline".to_vec(),
            )
        } else if let Some(rest) = path.strip_prefix("/v2/") {
            if let Some((repo, reference)) = rest.split_once("/manifests/") {
                if let Some((bytes, cosign)) =
                    g.manifests.get(&(repo.to_string(), reference.to_string()))
                {
                    let mut hdrs = vec![
                        ("Content-Type".into(), MediaType::OCI_IMAGE_MANIFEST.into()),
                        ("Docker-Content-Digest".into(), sha256_digest_string(bytes)),
                    ];
                    if let Some(c) = cosign {
                        hdrs.push(("X-Fabric-Cosign-Envelope".into(), c.clone()));
                    }
                    (200, hdrs, bytes.clone())
                } else {
                    (404, Vec::new(), b"manifest not found".to_vec())
                }
            } else if let Some((_repo, digest)) = rest.split_once("/blobs/") {
                if let Some(blob) = g.blobs.get(digest) {
                    (
                        200,
                        vec![("Content-Type".into(), "application/octet-stream".into())],
                        blob.clone(),
                    )
                } else {
                    (404, Vec::new(), b"blob not found".to_vec())
                }
            } else {
                (200, Vec::new(), b"{}".to_vec())
            }
        } else {
            (404, Vec::new(), b"not found".to_vec())
        }
    };

    let (status, hdrs, body) = resp;
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in hdrs {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}

pub fn sha256_digest_string(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("sha256:{}", encode_hex(&h.finalize()))
}

async fn reqwest_get(
    client: &reqwest::Client,
    url: &str,
    accept: &str,
    bearer: Option<&str>,
) -> FabricResult<(u16, BTreeMap<String, String>, Vec<u8>)> {
    let mut req = client.get(url).header("Accept", accept);
    if let Some(tok) = bearer {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| FabricError::Transport(format!("OCI GET '{url}' failed (-EIO): {e}")))?;
    let status = resp.status().as_u16();
    let mut headers = BTreeMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| FabricError::Transport(format!("OCI read body '{url}' failed: {e}")))?
        .to_vec();
    Ok((status, headers, body))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in 0..b.len() / 2 {
        let hi = (b[2 * i] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        let lo = (b[2 * i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}
