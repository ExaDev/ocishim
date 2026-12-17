#![forbid(unsafe_code)]
//! `ocishim` — containerd-shim-fabric-v2 Plugin & Kubernetes Adapters for Fabric
//!
//! Ships the `containerd-shim-fabric-v2` runtime plugin bridging `/var/run/docker.sock` and BuildKit (isolating `nlink==1` `tmpfs` secrets `nosuid,nodev,noexec` and O(1) Merkle `docker commit`), optional OCI-packaged `StackRelease` bundle translation (delegating Tier A DAG admission to `fabric-control`), and Kubernetes/K3s adapters (`fabric-csi`, `fabric-cni`, `fabric-vk` for `RuntimeClass` / Virtual Kubelet and `1 Pod = 1 microVM`) consuming `ContainerRuntime`.
//!
//! Instrumentation adheres strictly to the OpenTelemetry API boundary.

/// Crate scaffold version aligned with Track 0 contract freeze.
pub const CONTRACT_REVISION: &str = "track-0-scaffold";
