//! The files containerd gives a process for its standard streams, usually FIFOs it reads and writes the other ends of.

use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::time::Duration;

use rustix::io::Errno;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::pipe;

use super::proto::Status;
use super::ttrpc::Code;

/// The `stdin`, `stdout`, `stderr` and `terminal` of a create or exec request. An empty path stands for no stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioPaths {
    pub stdin: String,
    pub stdout: String,
    pub stderr: String,
    pub terminal: bool,
}

/// Where one output stream goes.
#[derive(Debug)]
pub enum Output {
    Fifo(pipe::Sender),
    File(File),
    Discard,
}

impl Output {
    /// Open the target of an output stream: nothing, a path, or a `file://` URI. Fails with `Unimplemented` for the other logging URIs.
    pub async fn open(target: &str) -> Result<Self, Status> {
        if target.is_empty() {
            return Ok(Self::Discard);
        }
        let path = match target.split_once("://") {
            None => target,
            Some(("file" | "fifo", path)) => path,
            Some((scheme, _)) => {
                return Err(Status::new(
                    Code::Unimplemented,
                    format!("no output to a {scheme}:// target"),
                ))
            }
        };
        let path = Path::new(path);
        let failed = |e: std::io::Error| {
            Status::new(Code::Unknown, format!("open '{}': {e}", path.display()))
        };
        if is_fifo(path) {
            return open_sender(path).map(Self::Fifo).map_err(failed);
        }
        File::options()
            .create(true)
            .append(true)
            .open(path)
            .await
            .map(Self::File)
            .map_err(failed)
    }

    pub async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        async fn write(to: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> std::io::Result<()> {
            to.write_all(data).await?;
            to.flush().await
        }
        match self {
            Self::Fifo(fifo) => write(fifo, data).await,
            Self::File(file) => write(file, data).await,
            Self::Discard => Ok(()),
        }
    }
}

/// How often a FIFO whose end is expected is looked at. macOS does not wake a reader when the last writer closes.
const END_POLL: Duration = Duration::from_millis(50);

/// A process's standard input. It does not end while no client has the FIFO open, only after [`Input::release`].
#[derive(Debug)]
pub struct Input {
    reader: pipe::Receiver,
    /// A writing end of its own.
    hold: Option<pipe::Sender>,
}

impl Input {
    /// Open the FIFO at `path`, or return `None` if the path is empty.
    pub fn open(path: &str) -> Result<Option<Self>, Status> {
        if path.is_empty() {
            return Ok(None);
        }
        let failed = |e: std::io::Error| Status::new(Code::Unknown, format!("open '{path}': {e}"));
        let options = pipe::OpenOptions::new();
        let reader = options.open_receiver(path).map_err(failed)?;
        // Opening to write without blocking needs a reader, which is the line above.
        let hold = options.open_sender(path).map_err(failed)?;
        Ok(Some(Self {
            reader,
            hold: Some(hold),
        }))
    }

    /// Let the input end once every client has closed it and what they wrote is read.
    pub fn release(&mut self) {
        self.hold = None;
    }

    pub fn is_released(&self) -> bool {
        self.hold.is_none()
    }

    /// Read some input, or 0 bytes at its end. No input is lost when the returned future is dropped.
    pub async fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if !self.is_released() {
            return self.reader.read(buffer).await;
        }
        loop {
            match rustix::io::read(&self.reader, &mut *buffer) {
                Err(Errno::AGAIN) => tokio::time::sleep(END_POLL).await,
                result => return Ok(result?),
            }
        }
    }
}

fn is_fifo(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_fifo())
}

/// Open for writing, and on Linux also for reading, so that a client that detaches and comes back does not break the pipe in between.
fn open_sender(path: &Path) -> std::io::Result<pipe::Sender> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut options = pipe::OpenOptions::new();
    #[cfg(target_os = "linux")]
    options.read_write(true);
    options.open_sender(path)
}
