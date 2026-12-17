# `ocishim` — containerd-shim-fabric-v2 Plugin & Kubernetes Adapters for Fabric

Public, independently published pure-Rust component repository for **[Fabric](https://github.com/ExaDev/fabric)** (Workstream **W8**, Section 5, Tier C; tracked in [`ExaDev/fabric#11`](https://github.com/ExaDev/fabric/issues/11)).

## Scope & Strict Architectural Boundary

- **In Scope:** Ships the `containerd-shim-fabric-v2` runtime plugin bridging `/var/run/docker.sock` and BuildKit (isolating `nlink==1` `tmpfs` secrets `nosuid,nodev,noexec` and $O(1)$ Merkle `docker commit`), optional OCI-packaged `StackRelease` bundle translation (delegating Tier A DAG admission to `fabric-control`), and Kubernetes/K3s adapters (`fabric-csi`, `fabric-cni`, `fabric-vk` for `RuntimeClass` / Virtual Kubelet and `1 Pod = 1 microVM`) consuming `ContainerRuntime`.
- **Observability Boundary:** Instruments strictly against the **OpenTelemetry Rust API** (`traces`/`metrics`/`logs`) and W3C Trace Context—zero OTLP SDK or collector coupling.
- **Out of Scope:** Bespoke Docker/BuildKit REST rewrite, `etcd` WAN consensus, nested `dockerd`, and `/var/lib/docker`.
- **Language Policy:** 100% pure Rust in git (all bindings, eBPF, and tooling compiled/emitted from Rust).
