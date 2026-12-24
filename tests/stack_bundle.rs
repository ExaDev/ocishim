#![forbid(unsafe_code)]
#![cfg(unix)]
//! OCI-packaged `StackRelease` bundles, imported over HTTP from the embedded registry.

use fabric_schema::lease::{SecretHandlingPolicy, VolumeRollbackPolicy};
use fabric_schema::runtime::{MediaType, RuntimeId};
use fabric_traits::{ContainerRuntime, FabricError};
use ocishim::{FabricDaemonConfig, FabricDaemonRuntime, MockOciRegistryServer};

const LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const BUNDLE: &str = "application/vnd.fabric.stack-release.bundle.v1+json";

fn bundle(edges: &str) -> Vec<u8> {
    let digest = |b: u8| format!("[{}]", vec![b.to_string(); 32].join(","));
    format!(
        r#"{{"bundle_ref":"stacks/shop:v1","stack_id":"shop","release_epoch":7,"membership_epoch":3,
        "nodes":[
          {{"node_id":"db","runtime_id":"core.kvm","image_digest_hex":{},"replicas":1,
            "volume_rollback":"SnapshotBeforeCutover","secret_policy":"ForkStrip","vault_secret_ref":"kv/shop/db"}},
          {{"node_id":"web","runtime_id":"core.kvm","image_digest_hex":{},"replicas":4,
            "volume_rollback":"RollbackWithStack","secret_policy":"ExplicitRebind","vault_secret_ref":null}}],
        "edges":{edges}}}"#,
        digest(0x11),
        digest(0x22),
    )
    .into_bytes()
}

const DB_THEN_WEB: &str = r#"[["db","web","healthy"]]"#;

async fn registry_with(
    reference: &str,
    layers: Vec<(String, Vec<u8>, bool)>,
) -> MockOciRegistryServer {
    let registry = MockOciRegistryServer::start()
        .await
        .expect("start registry");
    registry
        .publish_image("stacks/shop", reference, layers, None)
        .expect("publish");
    registry
}

fn runtime(registry: &MockOciRegistryServer) -> FabricDaemonRuntime {
    // Importing a bundle reads the registry alone, so nothing listens on this socket.
    let mut cfg = FabricDaemonConfig::host_default("/nonexistent/fabricd.sock".into());
    cfg.registry_endpoint = Some(registry.endpoint());
    FabricDaemonRuntime::new(cfg)
}

#[tokio::test]
async fn a_bundle_becomes_a_stack_release() {
    let registry = registry_with(
        "v1",
        vec![
            (LAYER.into(), b"readme".to_vec(), false),
            (BUNDLE.into(), bundle(DB_THEN_WEB), false),
        ],
    )
    .await;
    let spec = runtime(&registry)
        .import_oci_stack_bundle("stacks/shop:v1")
        .await
        .expect("import bundle");

    assert_eq!(spec.stack_id, "shop");
    assert_eq!((spec.release_epoch, spec.membership_epoch), (7, 3));
    let [db, web] = spec.nodes.as_slice() else {
        panic!("two nodes, got {:?}", spec.nodes);
    };
    assert_eq!((db.node_id.as_str(), db.replicas), ("db", 1));
    assert_eq!(db.runtime_id, RuntimeId::new(RuntimeId::CORE_KVM).unwrap());
    assert_eq!(db.artifact_root.root_hash, [0x11; 32]);
    assert_eq!(db.artifact_root.media_type.0, MediaType::OCI_IMAGE_MANIFEST);
    assert_eq!(
        db.volume_rollback,
        VolumeRollbackPolicy::SnapshotBeforeCutover
    );
    assert_eq!(db.secret_policy, SecretHandlingPolicy::ForkStrip);
    assert_eq!(
        db.extra.get("vault_secret_ref.oci").map(Vec::as_slice),
        Some(b"kv/shop/db".as_slice())
    );
    assert_eq!((web.node_id.as_str(), web.replicas), ("web", 4));
    assert_eq!(web.secret_policy, SecretHandlingPolicy::ExplicitRebind);
    assert!(web.extra.is_empty());
    let [edge] = spec.edges.as_slice() else {
        panic!("one edge, got {:?}", spec.edges);
    };
    assert_eq!(
        (
            edge.from_node.as_str(),
            edge.to_node.as_str(),
            edge.ready_condition.as_str()
        ),
        ("db", "web", "healthy")
    );
}

#[tokio::test]
async fn a_cyclic_bundle_is_refused() {
    let cycle = r#"[["db","web","healthy"],["web","db","healthy"]]"#;
    let registry = registry_with("v1", vec![(BUNDLE.into(), bundle(cycle), false)]).await;
    let err = runtime(&registry)
        .import_oci_stack_bundle("stacks/shop:v1")
        .await
        .expect_err("a cycle has no start order");
    assert!(err.to_string().contains("cycle"), "{err}");
}

#[tokio::test]
async fn an_ordinary_image_is_not_a_bundle() {
    let registry = registry_with("v1", vec![(LAYER.into(), b"rootfs".to_vec(), false)]).await;
    let err = runtime(&registry)
        .import_oci_stack_bundle("stacks/shop:v1")
        .await
        .expect_err("no bundle layer");
    assert!(matches!(err, FabricError::InvalidState(_)), "{err}");
    assert!(err.to_string().contains(BUNDLE), "{err}");
}

#[tokio::test]
async fn two_bundle_layers_are_ambiguous() {
    let registry = registry_with(
        "v1",
        vec![
            (BUNDLE.into(), bundle(DB_THEN_WEB), false),
            (BUNDLE.into(), bundle("[]"), false),
        ],
    )
    .await;
    let err = runtime(&registry)
        .import_oci_stack_bundle("stacks/shop:v1")
        .await
        .expect_err("two bundles");
    assert!(matches!(err, FabricError::InvalidState(_)), "{err}");
}

#[tokio::test]
async fn a_missing_bundle_reports_the_registry_answer() {
    let registry = registry_with("v1", vec![(BUNDLE.into(), bundle(DB_THEN_WEB), false)]).await;
    let err = runtime(&registry)
        .import_oci_stack_bundle("stacks/shop:v2")
        .await
        .expect_err("no such tag");
    assert!(err.to_string().contains("404"), "{err}");
}
