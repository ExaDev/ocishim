#![forbid(unsafe_code)]
//! `fabric-docker-proxy`: drop-in `/var/run/docker.sock` (Linux) & `~/.fabric/docker.sock` (macOS)
//! backed by `fabricd` (`core.kvm` / `core.vz` microVMs) — zero nested `dockerd` and zero
//! `InMemoryContainerRuntime`.

use std::process::ExitCode;

#[cfg(unix)]
mod unix;

#[cfg(unix)]
fn main() -> ExitCode {
    unix::main()
}

/// Docker clients reach this proxy over an `AF_UNIX` socket, which the async runtime offers on Unix hosts only.
#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("fabric-docker-proxy needs AF_UNIX sockets and runs on Unix hosts only");
    ExitCode::FAILURE
}
