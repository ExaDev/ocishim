#![forbid(unsafe_code)]
//! The program containerd starts for the runtime `io.containerd.fabric.v2`. It runs each task as a microVM of `fabricd`.

use std::process::ExitCode;

#[cfg(unix)]
fn main() -> ExitCode {
    ocishim::containerd::launch::main()
}

/// containerd starts and calls this shim over an `AF_UNIX` socket, which the async runtime offers on Unix hosts only.
#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("containerd-shim-fabric-v2 needs AF_UNIX sockets and runs on Unix hosts only");
    ExitCode::FAILURE
}
