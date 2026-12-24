//! `StackRelease` bundles packaged as OCI artifacts.
//!
//! A bundle is an OCI manifest with exactly one layer of media type [`STACK_BUNDLE_MEDIA_TYPE`], whose blob is the JSON form of [`OciStackBundleSpec`]. Other layers (a readme, say) are ignored. The JSON is the shape `fabric-oci` reads, so one bundle file serves both.

use std::collections::BTreeMap;

use fabric_schema::lease::{
    SecretHandlingPolicy, StackEdgeSpec, StackNodeSpec, StackReleaseSpec, VolumeRollbackPolicy,
};
use fabric_schema::runtime::{ArtifactRoot, MediaType, RuntimeId};
use fabric_traits::FabricResult;
use serde::{Deserialize, Serialize};

/// Media type of the layer that holds an [`OciStackBundleSpec`] as JSON.
pub const STACK_BUNDLE_MEDIA_TYPE: &str = "application/vnd.fabric.stack-release.bundle.v1+json";

/// One workload of a packaged stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciStackNodeBundle {
    pub node_id: String,
    pub runtime_id: String,
    pub image_digest_hex: [u8; 32],
    pub replicas: u32,
    pub volume_rollback: VolumeRollbackPolicy,
    pub secret_policy: SecretHandlingPolicy,
    pub vault_secret_ref: Option<String>,
}

/// A packaged stack: its workloads and the `(from, to, ready condition)` edges between them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciStackBundleSpec {
    /// The name the author gave the bundle. A mirror serves the same bytes under another name, so this is not compared with the reference pulled.
    pub bundle_ref: String,
    pub stack_id: String,
    pub release_epoch: u64,
    pub membership_epoch: u64,
    pub nodes: Vec<OciStackNodeBundle>,
    pub edges: Vec<(String, String, String)>,
}

impl OciStackBundleSpec {
    /// Translate into the runtime-neutral release the control plane admits.
    ///
    /// Fails when a runtime id is malformed, a node id repeats, an edge names an unknown node, or the edges form a cycle.
    pub fn into_stack_release(self) -> FabricResult<StackReleaseSpec> {
        let nodes = self
            .nodes
            .into_iter()
            .map(|node| {
                let extra = node
                    .vault_secret_ref
                    .map(|secret| {
                        (
                            format!("{}.oci", StackReleaseSpec::VAULT_SECRET_REF_KEY_PREFIX),
                            secret.into_bytes(),
                        )
                    })
                    .into_iter()
                    .collect();
                Ok(StackNodeSpec {
                    node_id: node.node_id,
                    runtime_id: RuntimeId::new(node.runtime_id)?,
                    artifact_root: ArtifactRoot {
                        root_hash: node.image_digest_hex,
                        media_type: MediaType(MediaType::OCI_IMAGE_MANIFEST.into()),
                        size_bytes: 0,
                        // An empty CBOR map: the bundle names images by digest and carries no manifest.
                        manifest_cbor: vec![0xA0],
                        boot_payload: None,
                        extra: BTreeMap::new(),
                    },
                    replicas: node.replicas,
                    volume_rollback: node.volume_rollback,
                    secret_policy: node.secret_policy,
                    extra,
                })
            })
            .collect::<FabricResult<Vec<_>>>()?;
        let release = StackReleaseSpec {
            stack_id: self.stack_id,
            release_epoch: self.release_epoch,
            membership_epoch: self.membership_epoch,
            nodes,
            edges: self
                .edges
                .into_iter()
                .map(|(from_node, to_node, ready_condition)| StackEdgeSpec {
                    from_node,
                    to_node,
                    ready_condition,
                })
                .collect(),
        };
        release.validate_acyclic()?;
        Ok(release)
    }
}
