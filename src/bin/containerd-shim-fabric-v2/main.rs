#![forbid(unsafe_code)]
//! `containerd-shim-fabric-v2` executable serving framed `ttrpc` over `AF_UNIX`, backed by
//! `fabricd` (`FabricDaemonRuntime`) rather than `InMemoryContainerRuntime`.

use std::process::ExitCode;

#[cfg(unix)]
mod unix;

#[cfg(unix)]
fn main() -> ExitCode {
    unix::main()
}

/// containerd starts and calls this shim over an `AF_UNIX` socket, which the async runtime offers on Unix hosts only.
#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("containerd-shim-fabric-v2 needs AF_UNIX sockets and runs on Unix hosts only");
    ExitCode::FAILURE
}
