#![forbid(unsafe_code)]
//! Digest-pinned OCI references, pulled over HTTP from the embedded registry.

use fabric_traits::FabricError;
use ocishim::{parse_image_ref, MockOciRegistryServer, OciPullPolicy, OciRegistryClient};

#[test]
fn a_digest_reference_drops_the_tag_beside_it() {
    let digest = format!("sha256:{}", "ab".repeat(32));
    for (image, registry, repository) in [
        (
            format!("127.0.0.1:5000/stacks/shop@{digest}"),
            "127.0.0.1:5000",
            "stacks/shop",
        ),
        (
            format!("127.0.0.1:5000/stacks/shop:v1@{digest}"),
            "127.0.0.1:5000",
            "stacks/shop",
        ),
        (
            format!("alpine:3.20@{digest}"),
            "registry-1.docker.io",
            "library/alpine",
        ),
    ] {
        assert_eq!(
            parse_image_ref(&image),
            (registry.to_string(), repository.to_string(), digest.clone()),
            "{image}"
        );
    }
}

/// The registry answers a digest reference with other content whose own digest header is consistent, so only a check against the requested digest can tell.
#[tokio::test]
async fn a_manifest_that_is_not_the_pinned_digest_is_denied() {
    let pinned = format!("sha256:{}", "00".repeat(32));
    let registry = MockOciRegistryServer::start()
        .await
        .expect("start registry");
    let layer = "application/vnd.oci.image.layer.v1.tar+gzip";
    registry
        .publish_image(
            "stacks/shop",
            &pinned,
            vec![(layer.into(), b"other".to_vec(), false)],
            None,
        )
        .expect("publish");
    let client = OciRegistryClient::new(registry.endpoint(), OciPullPolicy::Permissive);

    let real = client
        .pull_image_real(
            &format!("stacks/shop@{pinned}"),
            "linux",
            "arm64",
            Some(&registry.endpoint()),
        )
        .await
        .expect_err("pull_image_real must check the pinned digest");
    assert!(matches!(real, FabricError::Denied(_)), "{real}");

    let plain = client
        .pull_image("stacks/shop", &pinned)
        .await
        .expect_err("pull_image must check the pinned digest");
    assert!(matches!(plain, FabricError::Denied(_)), "{plain}");
}
