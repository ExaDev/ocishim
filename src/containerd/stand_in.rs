//! The processes of the host that stand for containers.
//!
//! A container's processes run in a microVM and have no pid on the host, but containerd names a container by the pid of its first one: the path `/proc/<pid>/ns/pid` in a container's configuration says whose PID namespace it is to join. So each container has a process of the host that does nothing and ends with it.

use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};

use super::proto::Status;
use super::ttrpc::Code;

/// Be such a process: wait until standard input ends, which it does with [`StandIn::end`] and with the shim.
pub fn wait() -> std::io::Result<()> {
    std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink()).map(drop)
}

/// A process that stands for a container until [`Self::end`]. No other process has its pid before this is dropped.
pub(super) struct StandIn {
    pid: u32,
    /// Reaped only when it is dropped, because the kernel may use the pid again after that.
    child: Mutex<Child>,
}

impl StandIn {
    /// Run `program` as one, which has to end with its standard input.
    pub fn start(mut program: Command) -> Result<Self, Status> {
        let child = program
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .current_dir("/")
            .spawn()
            .map_err(|e| {
                Status::new(
                    Code::Unknown,
                    format!("start {program:?} for the container: {e}"),
                )
            })?;
        Ok(Self {
            pid: child.id(),
            child: Mutex::new(child),
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// End the process.
    pub fn end(&self) {
        let mut child = self.child.lock().unwrap_or_else(PoisonError::into_inner);
        child.stdin.take();
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        let child = self.child.get_mut().unwrap_or_else(PoisonError::into_inner);
        // Neither fails for a child that has not been waited for.
        let _ = child.kill().and_then(|()| child.wait());
    }
}
