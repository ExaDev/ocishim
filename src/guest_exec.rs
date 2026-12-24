//! Processes the `fabricd` runtime starts inside a running pod: what the guest agent can honour, and the stream of a process that is still running.

use fabric_schema::exec::{SelfSyscallState, StdioMode};
use fabric_schema::guest_rpc::{ShellFrame, MAX_GUEST_RPC_FRAME_LEN};
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{ExecSpec, FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;

use crate::shim_v2::captured_process_state;

/// Standard input is sent in frames of this size, well inside the frame limit of the control socket and the guest agent.
const STDIN_CHUNK_BYTES: usize = 64 * 1024;

/// What a process that has ended left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    /// The exit status, or 128 plus the signal number for a process a signal ended.
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// A process started by `exec()`, as [`crate::FabricDaemonRuntime::take_exec`] hands it over.
#[derive(Debug)]
pub enum ExecProcess {
    /// It had no input and its output was collected, so it ended before `exec()` returned.
    Finished(ExecOutput),
    /// It has a terminal or live input, and runs for as long as the session is held.
    Running(ExecSession),
}

/// One thing a running process did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecEvent {
    Stdout(Vec<u8>),
    /// Never sent for a process with a terminal, whose output is all on the terminal.
    Stderr(Vec<u8>),
    /// The process ended with this status. Nothing follows.
    Exit(i32),
}

/// The stream of a running process.
#[derive(Debug)]
pub struct ExecSession {
    input: ExecInput,
    events: ExecEvents,
}

impl ExecSession {
    /// `stream` is a control socket on which `fabricd` has answered `StreamReady`.
    pub(crate) fn new(stream: UnixStream) -> Self {
        let (read, write) = stream.into_split();
        Self {
            input: ExecInput(write),
            events: ExecEvents(read),
        }
    }

    /// Separate the two directions so that one task can write while another reads.
    pub fn split(self) -> (ExecInput, ExecEvents) {
        (self.input, self.events)
    }
}

/// The writing direction of an [`ExecSession`].
#[derive(Debug)]
pub struct ExecInput(OwnedWriteHalf);

impl ExecInput {
    /// Write to the standard input or terminal of the process.
    pub async fn write(&mut self, data: &[u8]) -> FabricResult<()> {
        for chunk in data.chunks(STDIN_CHUNK_BYTES) {
            write_frame(&mut self.0, &ShellFrame::Stdin(chunk.to_vec())).await?;
        }
        Ok(())
    }

    /// Change the terminal size. A process without a terminal ignores it.
    pub async fn resize(&mut self, rows: u16, cols: u16) -> FabricResult<()> {
        write_frame(&mut self.0, &ShellFrame::Resize { rows, cols }).await
    }

    /// End the standard input. The guest reads nothing more from this direction, so writing or resizing afterwards has no effect.
    pub async fn close(&mut self) -> FabricResult<()> {
        write_frame(&mut self.0, &ShellFrame::Eof).await
    }
}

/// The reading direction of an [`ExecSession`].
#[derive(Debug)]
pub struct ExecEvents(OwnedReadHalf);

impl ExecEvents {
    /// Wait for the next event. Fails if the stream ends before the process reports its exit.
    ///
    /// Dropping the returned future part-way loses the frame it was reading, so give this its own task instead of racing it against other work.
    pub async fn next(&mut self) -> FabricResult<ExecEvent> {
        match read_frame(&mut self.0).await? {
            ShellFrame::Stdout(data) => Ok(ExecEvent::Stdout(data)),
            ShellFrame::Stderr(data) => Ok(ExecEvent::Stderr(data)),
            ShellFrame::Exit(code) => Ok(ExecEvent::Exit(code)),
            other @ (ShellFrame::Stdin(_) | ShellFrame::Eof | ShellFrame::Resize { .. }) => Err(
                FabricError::InvalidState(format!("the guest sent a host frame: {other:?}")),
            ),
        }
    }
}

/// How `fabricd` is asked to start a process.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ExecRoute {
    /// Run to the end with no input and return the collected output.
    Collect,
    /// Stream the process, on a terminal of this size if there is one.
    Stream(Option<TerminalSize>),
}

/// Rows and columns of a terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSize {
    pub rows: u16,
    pub cols: u16,
}

/// Choose the control request for `spec`, refusing what the guest agent has no way to reproduce.
///
/// The agent starts every process as root with the umask, groups, signal state, limits and capabilities of its own init. The foreground process group describes the caller's terminal, not the guest's, and is not compared.
pub(crate) fn route(spec: &ExecSpec) -> FabricResult<ExecRoute> {
    if spec.argv.is_empty() {
        return Err(FabricError::InvalidState("exec has no command".into()));
    }
    if (spec.uid, spec.gid) != (0, 0) {
        return Err(FabricError::Unsupported(format!(
            "the guest agent runs processes as root, not as {}:{}",
            spec.uid, spec.gid
        )));
    }
    let agent_state = SelfSyscallState {
        foreground_pgid: spec.state.foreground_pgid,
        stdin: spec.state.stdin,
        stdout: spec.state.stdout,
        stderr: spec.state.stderr,
        ..captured_process_state()
    };
    if spec.state != agent_state {
        return Err(FabricError::Unsupported(
            "the guest agent cannot set a umask, groups, signal state, limits or capabilities"
                .into(),
        ));
    }
    match (spec.pty, spec.state.stdin) {
        (true, StdioMode::Tty { rows, cols }) => {
            Ok(ExecRoute::Stream(Some(TerminalSize { rows, cols })))
        }
        (true, _) => Ok(ExecRoute::Stream(Some(DEFAULT_TERMINAL))),
        (false, StdioMode::Tty { .. }) => Err(FabricError::Unsupported(
            "standard input is a terminal but no pty was asked for".into(),
        )),
        (false, StdioMode::Closed | StdioMode::DevNull) => Ok(ExecRoute::Collect),
        (
            false,
            StdioMode::RegularFile { .. } | StdioMode::Pipe | StdioMode::Capture | StdioMode::Other,
        ) => Ok(ExecRoute::Stream(None)),
    }
}

/// The size a terminal has until its first resize.
pub(crate) const DEFAULT_TERMINAL: TerminalSize = TerminalSize { rows: 24, cols: 80 };

/// The environment of `spec` with its trace context added under the names W3C propagation gives them.
pub(crate) fn environment(spec: &ExecSpec) -> Vec<(String, String)> {
    let mut env = spec.env.clone();
    if let Some(trace) = &spec.trace {
        env.extend(trace_variables(trace));
    }
    env
}

fn trace_variables(trace: &W3cTraceContext) -> Vec<(String, String)> {
    let mut vars = vec![("TRACEPARENT".to_string(), trace.to_traceparent())];
    if let Some(state) = &trace.tracestate {
        vars.push(("TRACESTATE".into(), state.clone()));
    }
    if !trace.baggage.is_empty() {
        let members: Vec<String> = trace
            .baggage
            .iter()
            .map(|(name, value)| format!("{name}={}", baggage_value(value)))
            .collect();
        vars.push(("BAGGAGE".into(), members.join(",")));
    }
    vars
}

/// Percent-encode what W3C Baggage does not allow to stand for itself in a value, and the percent sign.
fn baggage_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'"' | b',' | b';' | b'\\' | b'%' => out.push_str(&format!("%{byte:02X}")),
            0x21..=0x7e => out.push(char::from(byte)),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// `argv` run by the image's `env`, which sets `vars` first.
///
/// `VmShell` has no environment field. The variables are therefore visible in the guest's process list until `env` has replaced itself with the command, and an image without `env` cannot run a streamed command that has any.
pub(crate) fn with_environment(
    argv: Vec<String>,
    vars: &[(String, String)],
) -> FabricResult<Vec<String>> {
    if vars.is_empty() {
        return Ok(argv);
    }
    if argv.first().is_some_and(|program| program.contains('=')) {
        return Err(FabricError::Unsupported(
            "a streamed command whose program name contains '=' cannot be given an environment"
                .into(),
        ));
    }
    let mut wrapped = vec!["env".to_string(), "--".to_string()];
    for (name, value) in vars {
        if name.is_empty() || name.contains('=') {
            return Err(FabricError::InvalidState(format!(
                "'{name}' is not an environment variable name"
            )));
        }
        wrapped.push(format!("{name}={value}"));
    }
    wrapped.extend(argv);
    Ok(wrapped)
}

/// Write one length-prefixed CBOR message, the framing of the control socket and of the stream it turns into.
pub(crate) async fn write_frame<T: Encode<()>>(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &T,
) -> FabricResult<()> {
    let mut frame = vec![0; 4];
    minicbor::encode(message, &mut frame)
        .map_err(|e| FabricError::InvalidState(format!("encode fabricd frame: {e}")))?;
    let len = frame.len() - 4;
    if len > MAX_GUEST_RPC_FRAME_LEN {
        return Err(FabricError::InvalidState(format!(
            "a fabricd frame of {len} bytes is over the limit of {MAX_GUEST_RPC_FRAME_LEN}"
        )));
    }
    let len = u32::try_from(len)
        .map_err(|_| FabricError::InvalidState("fabricd frame length exceeds u32".into()))?;
    frame[..4].copy_from_slice(&len.to_be_bytes());
    writer
        .write_all(&frame)
        .await
        .map_err(|e| FabricError::Transport(format!("write fabricd frame: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| FabricError::Transport(format!("flush fabricd frame: {e}")))
}

/// Read one message written as [`write_frame`] does.
pub(crate) async fn read_frame<T: for<'b> Decode<'b, ()>>(
    reader: &mut (impl AsyncRead + Unpin),
) -> FabricResult<T> {
    let len = reader
        .read_u32()
        .await
        .map_err(|e| FabricError::Transport(format!("read fabricd frame length: {e}")))?;
    let len = usize::try_from(len)
        .ok()
        .filter(|len| (1..=MAX_GUEST_RPC_FRAME_LEN).contains(len))
        .ok_or_else(|| FabricError::InvalidState(format!("invalid fabricd frame length {len}")))?;
    let mut frame = vec![0; len];
    reader
        .read_exact(&mut frame)
        .await
        .map_err(|e| FabricError::Transport(format!("read fabricd frame: {e}")))?;
    minicbor::decode(&frame)
        .map_err(|e| FabricError::InvalidState(format!("decode fabricd frame: {e}")))
}
