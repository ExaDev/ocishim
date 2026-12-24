# `ocishim` — containerd-shim-fabric-v2 Plugin & Kubernetes Adapters for Fabric

Public, independently published pure-Rust component repository for **[Fabric](https://github.com/ExaDev/fabric)** (Workstream **W8**, Section 5, Tier C; tracked in [`ExaDev/fabric#11`](https://github.com/ExaDev/fabric/issues/11)).

## Scope & Strict Architectural Boundary

- **In Scope:** Ships the `containerd-shim-fabric-v2` runtime plugin bridging `/var/run/docker.sock` and BuildKit (isolating `nlink==1` `tmpfs` secrets `nosuid,nodev,noexec` and $O(1)$ Merkle `docker commit`), optional OCI-packaged `StackRelease` bundle translation (delegating Tier A DAG admission to `fabric-control`), and Kubernetes/K3s adapters (`fabric-csi`, `fabric-cni`, `fabric-vk` for `RuntimeClass` / Virtual Kubelet and `1 Pod = 1 microVM`) consuming `ContainerRuntime`.
- **Observability Boundary:** Instruments strictly against the **OpenTelemetry Rust API** (`traces`/`metrics`/`logs`) and W3C Trace Context—zero OTLP SDK or collector coupling.
- **Out of Scope:** Bespoke Docker/BuildKit REST rewrite, `etcd` WAN consensus, nested `dockerd`, and `/var/lib/docker`.
- **Language Policy:** 100% pure Rust in git (all bindings, eBPF, and tooling compiled/emitted from Rust).

## Running containers with containerd

`containerd-shim-fabric-v2` is the program behind the containerd runtime `io.containerd.fabric.v2`. Put it on containerd's `PATH`, set these variables in containerd's environment, and run a container with `ctr run --runtime io.containerd.fabric.v2`.

| Variable | Meaning |
| --- | --- |
| `FABRIC_DAEMON_SOCK` | Control socket of `fabricd`, by default `/run/fabric/fabricd.sock` |
| `FABRIC_KERNEL_PATH` | Kernel the microVMs boot, with virtio-vsock built in |
| `FABRIC_GUEST_INIT_BIN` | Static `fabric-guest-init` binary |

It speaks ttrpc with the protobuf messages of `containerd.task.v3.Task`, and of `v2` for older versions of containerd. Each task is one microVM that runs on a copy of the container's root filesystem in its own memory, so nothing the container writes reaches the snapshot.

The guest agent decides what a container can ask for. These are refused:

- a user other than root
- bind mounts, host devices, hooks and namespaces to join, and with them pods created through the CRI
- signals to an exec, and signals to the container other than those that ask it to end, which stop the microVM
- overlay mounts whose options are longer than a memory page, which happens with many image layers
- pausing, checkpoints, resource updates and statistics

Capabilities, resource limits, seccomp profiles and similar settings have no effect inside the microVM. The shim names the ones it was given in containerd's log.

`fabricd` has no way to pass an environment to a streamed process, so one that has any is started through the image's own `env`. containerd sets at least `PATH` in most containers, and an image without an `env` program, such as one built from scratch, cannot start with it.
