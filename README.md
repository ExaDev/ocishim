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

It speaks ttrpc with the protobuf messages of `containerd.task.v3.Task`, and of `v2` for older versions of containerd. A container outside a pod is one microVM that runs on a copy of the container's root filesystem in its own memory, so nothing the container writes reaches the snapshot. A process gets the user, groups, umask, resource limits, capabilities and environment its configuration asks for, and `kill` delivers any signal to it.

The containers of a pod share the microVM of the pod's sandbox, which the `io.kubernetes.cri.sandbox-id` annotation names. The sandbox boots it, and each other container gets a copy of its root filesystem in a directory of the host that the microVM has as `/workspace`, and runs with that copy as its root. A Linux host needs `virtiofsd` for that directory. Stopping the sandbox kills every container of the pod and then stops the microVM; the end of any other container leaves it running. The containers have the network and IPC namespaces of the sandbox.

The microVM takes the place of the network namespace that CNI made for the sandbox: it has the interfaces, addresses and routes that are there when the sandbox is created, and what is sent to the address of the pod reaches it. What connects to a pod from inside the namespace on the host, as `kubectl port-forward` does, does not reach it. This needs `core.kvm`, the commands `ip` and `tc` on the host, and a kernel with IPv6 for a pod that has an IPv6 address. Such a pod cannot move to another host.

Each container has a PID namespace of its own, and an exec starts in that of its container. It sees the processes of the container and no others, and the end of the container's first process ends them all. The kernel protects that first process from signals it does not handle, except `SIGKILL` and `SIGSTOP`, as it does under other runtimes. The containers of a pod with `shareProcessNamespace` have the PID namespace of the sandbox instead, so what one of them leaves running when its first process ends, or has moved to another process group, runs until the pod ends. With `hostPID` the containers have that of the microVM. An ephemeral container that targets another (`kubectl debug --target`) gets that of its target. containerd names the container to join by its pid on the host, so the shim runs a process there for each container, which does nothing and ends with it.

A container has the bind mounts of its configuration before its first process starts, read-only ones included. Files the container changes in the others are changed on the host. A pod with one cannot move to another host until the last container that has any is deleted. The microVM has mounts of its own, so what is mounted later on one side does not appear on the other, and a container that asks for that with a shared or slave mount is refused.

This needs a `fabricd` that reports the capabilities `process_state`, `vm_signal`, `exec_root`, `pid_namespace` and `join_pid_namespace`, and the `fabric-guest-init` that belongs to it. The shim refuses to start a container with any other, which would run it as root, in the files of another container or among its processes. A container with bind mounts needs `vm_binds` too, and in a pod `vm_unbind`. A sandbox with a network namespace needs `vm_network_namespace`.

A pod that a program runs with `FabricDaemonRuntime` can be given more while it runs. These need the capabilities `vm_secrets`, `vm_binds` and `vm_publish` of `fabricd`, and each is refused without its own:

- `update_pod_secrets()` replaces all secrets of the pod at once. Each is a file in `/run/fabric/secrets`, on a `tmpfs` that is never swapped. Every user in the pod can read it.
- `attach_bind_mount()` mounts a file or directory of the host. The pod can write to it, and cannot move to another host from then on. The source `separate-sb://emptydir` is a new directory that goes with the pod.
- `publish_port()` offers a port of the pod on the same port of the host's `127.0.0.1`, and with `MeshShared` on that of every host of the fabric.

`fabric-docker-proxy` uses the last two for `docker run`: `--volume` and `--mount type=bind` mount a file or directory of the host, read-only if asked, and `--publish` offers a TCP port. That is on `127.0.0.1` unless the option names an address, and any other address is refused. Named volumes, UDP ports and `--publish-all` are refused too. The output of a container is shown when it ends.

The guest agent decides what a container can ask for. These are refused:

- ambient capabilities for a user other than root, since the guest agent only takes capabilities away
- shared and slave bind mounts, ID-mapped ones, bind mounts in the `/proc` of a container of a pod, host devices and hooks
- namespaces to join, except in a pod
- overlay mounts whose options are longer than a memory page, which happens with many image layers
- pausing, checkpoints, resource updates and statistics

Seccomp profiles, masked paths, `noNewPrivileges` and similar settings have no effect inside the microVM. The shim names the ones it was given in containerd's log.

`SIGKILL` for the process of a container outside a pod, or of a sandbox, stops its microVM. A signal sent with `--all` reaches the process group the process started in, not one that has moved to another group or session.
