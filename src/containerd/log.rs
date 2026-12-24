//! The shim's own log.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Writes lines to the `log` pipe containerd makes in the bundle and copies into its own log.
///
/// A line is dropped while no one reads the pipe, as when containerd is restarting: the shim has to keep running then, and has nowhere else to write.
#[derive(Debug, Clone, Default)]
pub struct Log(Option<Arc<Mutex<File>>>);

impl Log {
    /// A log that keeps nothing.
    pub fn none() -> Self {
        Self(None)
    }

    /// Open the pipe at `path`. Fails when no one has it open for reading.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let nonblocking =
            i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).map_err(std::io::Error::other)?;
        let file = File::options()
            .write(true)
            .custom_flags(nonblocking)
            .open(path)?;
        Ok(Self(Some(Arc::new(Mutex::new(file)))))
    }

    pub fn error(&self, message: &str) {
        self.line("error", message);
    }

    pub fn warn(&self, message: &str) {
        self.line("warning", message);
    }

    fn line(&self, level: &str, message: &str) {
        let Some(file) = &self.0 else { return };
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // One write, so that lines from several tasks do not mix.
        let line =
            format!("time={time} level={level} runtime=io.containerd.fabric.v2 msg={message:?}\n");
        if let Ok(mut file) = file.lock() {
            let _ = file.write_all(line.as_bytes());
        }
    }
}
