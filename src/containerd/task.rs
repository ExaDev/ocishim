//! The `containerd.task.v2.Task` and `containerd.task.v3.Task` services, which have the same methods and messages.
//!
//! A task is one microVM. Its first process and every exec are streams of the guest agent, and the microVM stops when the first process ends. Processes have no pid on the host, so the shim's own stands for all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use fabric_traits::{FabricError, FabricResult};
use prost::Message;
use tokio::sync::{watch, Mutex};

use super::events::Publisher;
use super::log::Log;
use super::proto::{
    CloseIoRequest, ConnectResponse, ContainerRequest, CreateTaskRequest, CreateTaskResponse,
    DeleteResponse, Empty, ExecProcessRequest, KillRequest, PidsResponse, ProcessInfo,
    ProcessRequest, ResizePtyRequest, StartResponse, StateResponse, Status, TaskCreate, TaskDelete,
    TaskExecAdded, TaskExecStarted, TaskExit, TaskIo, TaskStart, TaskStatus, WaitResponse,
};
use super::rootfs;
use super::spec::{self, Command};
use super::stdio::{Input, Output, StdioPaths};
use super::ttrpc::{Code, Service};
use crate::fabricd_runtime::FabricDaemonRuntime;
use crate::guest_exec::{ExecEvent, ExecEvents, ExecInput};

/// The service names this shim answers to. containerd uses the one of the version the shim reported when it was started.
pub const SERVICES: [&str; 2] = ["containerd.task.v3.Task", "containerd.task.v2.Task"];

/// The file in a bundle that names the task's microVM, for a shim started to clean up after one that died.
pub const VM_ID_FILE: &str = "fabric-vm";

/// What containerd reports for a process whose exit status is not known.
const UNKNOWN_EXIT: u32 = 255;
/// The status of a process a signal ended is the signal's number and this.
const SIGNAL_EXIT: u32 = 128;
const SIGKILL: u32 = 9;
/// The signals whose default action ends a process and which are sent to ask for exactly that: `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGKILL` and `SIGTERM`.
const ENDING_SIGNALS: [u32; 5] = [1, 2, 3, SIGKILL, 15];
/// The numbers of the signals Linux has.
const SIGNALS: std::ops::RangeInclusive<u32> = 1..=64;
/// How long to keep sending a signal that the guest refuses for a process that has not been seen to end.
const SIGNAL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait before each new attempt.
const SIGNAL_INTERVAL: Duration = Duration::from_millis(50);
/// How long output that was already on its way may take to arrive once the process has been killed.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Created,
    Running,
    Stopped { code: u32, at: SystemTime },
}

struct Process {
    container_id: String,
    /// Empty for the container's own process.
    exec_id: String,
    command: Command,
    stdio: StdioPaths,
    /// Held while the process starts.
    starting: Mutex<()>,
    /// What the guest knows the process by, once it has started.
    guest_id: OnceLock<[u8; 16]>,
    /// Whether the guest has sent it `SIGKILL`.
    killed: watch::Sender<bool>,
    state: watch::Sender<State>,
    /// The status to report if the guest reports none, for a process the shim is ending.
    ended_as: watch::Sender<Option<u32>>,
    input: Mutex<Option<ExecInput>>,
    /// Whether the client has said that it is done with standard input.
    stdin_closed: watch::Sender<bool>,
}

impl Process {
    fn new(container_id: String, exec_id: String, command: Command, stdio: StdioPaths) -> Self {
        Self {
            container_id,
            exec_id,
            command,
            stdio,
            starting: Mutex::new(()),
            guest_id: OnceLock::new(),
            killed: watch::Sender::new(false),
            state: watch::Sender::new(State::Created),
            ended_as: watch::Sender::new(None),
            input: Mutex::new(None),
            stdin_closed: watch::Sender::new(false),
        }
    }

    fn state(&self) -> State {
        *self.state.borrow()
    }
}

struct Task {
    bundle: PathBuf,
    init: Arc<Process>,
    execs: Mutex<BTreeMap<String, Arc<Process>>>,
    /// Whether the microVM has stopped, and with it every process.
    gone: watch::Sender<bool>,
}

impl Task {
    async fn running_execs(&self) -> Vec<Arc<Process>> {
        let execs = self.execs.lock().await;
        execs
            .values()
            .filter(|exec| exec.state() == State::Running)
            .cloned()
            .collect()
    }
}

#[derive(Default)]
struct Tasks {
    tasks: BTreeMap<String, Arc<Task>>,
    creating: BTreeSet<String>,
}

struct Shared {
    runtime: FabricDaemonRuntime,
    events: Publisher,
    log: Log,
    tasks: Mutex<Tasks>,
    stop: watch::Sender<bool>,
}

/// The task service, over the microVMs of one `fabricd`.
#[derive(Clone)]
pub struct TaskService(Arc<Shared>);

impl TaskService {
    pub fn new(runtime: FabricDaemonRuntime, events: Publisher, log: Log) -> Self {
        Self(Arc::new(Shared {
            runtime,
            events,
            log,
            tasks: Mutex::default(),
            stop: watch::Sender::new(false),
        }))
    }

    /// Becomes true when containerd asks a shim that has no tasks left to shut down.
    pub fn stopped(&self) -> watch::Receiver<bool> {
        self.0.stop.subscribe()
    }
}

fn decode<M: Message + Default>(payload: &[u8]) -> Result<M, Status> {
    M::decode(payload)
        .map_err(|e| Status::new(Code::InvalidArgument, format!("decode the request: {e}")))
}

fn encoded(message: impl Message) -> Result<Vec<u8>, Status> {
    Ok(message.encode_to_vec())
}

#[async_trait]
impl Service for TaskService {
    async fn call(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, Status> {
        if !SERVICES.contains(&service) {
            return Err(Status::new(
                Code::Unimplemented,
                format!("service {service}"),
            ));
        }
        let shared = &self.0;
        match method {
            "Create" => encoded(shared.create(decode(payload)?).await?),
            "Start" => encoded(shared.start(decode(payload)?).await?),
            "Exec" => encoded(shared.exec(decode(payload)?).await?),
            "State" => encoded(shared.state(decode(payload)?).await?),
            "Wait" => encoded(shared.wait(decode(payload)?).await?),
            "Kill" => encoded(shared.kill(decode(payload)?).await?),
            "Delete" => encoded(shared.delete(decode(payload)?).await?),
            "ResizePty" => encoded(shared.resize(decode(payload)?).await?),
            "CloseIO" => encoded(shared.close_io(decode(payload)?).await?),
            "Pids" => encoded(shared.pids(decode(payload)?).await?),
            "Connect" => encoded(shared.connect(decode(payload)?).await?),
            "Shutdown" => encoded(shared.shutdown().await),
            // `Pause`, `Resume`, `Checkpoint`, `Update` and `Stats` have nothing in `fabricd` to stand on.
            _ => Err(Status::new(
                Code::Unimplemented,
                format!("method {method} of {service}"),
            )),
        }
    }
}

fn pid() -> u32 {
    std::process::id()
}

fn not_found(what: impl std::fmt::Display) -> Status {
    Status::new(Code::NotFound, format!("{what} not found"))
}

fn exit_of(state: State) -> (u32, Option<prost_types::Timestamp>) {
    match state {
        State::Stopped { code, at } => (code, Some(at.into())),
        State::Created | State::Running => (0, None),
    }
}

impl Shared {
    async fn task(&self, id: &str) -> Result<Arc<Task>, Status> {
        let tasks = self.tasks.lock().await;
        tasks
            .tasks
            .get(id)
            .cloned()
            .ok_or_else(|| not_found(format_args!("task {id}")))
    }

    async fn process(&self, id: &str, exec_id: &str) -> Result<(Arc<Task>, Arc<Process>), Status> {
        let task = self.task(id).await?;
        let process = if exec_id.is_empty() {
            Arc::clone(&task.init)
        } else {
            let execs = task.execs.lock().await;
            execs
                .get(exec_id)
                .cloned()
                .ok_or_else(|| not_found(format_args!("process {exec_id} of task {id}")))?
        };
        Ok((task, process))
    }

    fn log_not_applied(&self, what: &str, settings: &[String]) {
        if !settings.is_empty() {
            self.log.warn(&format!(
                "{what}: no effect in the microVM: {}",
                settings.join(", ")
            ));
        }
    }

    async fn create(&self, request: CreateTaskRequest) -> Result<CreateTaskResponse, Status> {
        if !request.checkpoint.is_empty() {
            return Err(Status::new(
                Code::Unimplemented,
                "restoring a task from a checkpoint",
            ));
        }
        {
            let mut tasks = self.tasks.lock().await;
            if tasks.tasks.contains_key(&request.id) || !tasks.creating.insert(request.id.clone()) {
                return Err(Status::new(
                    Code::AlreadyExists,
                    format!("task {} already exists", request.id),
                ));
            }
        }
        let created = self.boot(&request).await;
        {
            let mut tasks = self.tasks.lock().await;
            tasks.creating.remove(&request.id);
            tasks.tasks.insert(request.id.clone(), Arc::new(created?));
        }
        self.events.publish(&TaskCreate {
            container_id: request.id,
            bundle: request.bundle,
            rootfs: request.rootfs,
            io: Some(TaskIo {
                stdin: request.stdin,
                stdout: request.stdout,
                stderr: request.stderr,
                terminal: request.terminal,
            }),
            checkpoint: String::new(),
            pid: pid(),
        });
        Ok(CreateTaskResponse { pid: pid() })
    }

    async fn boot(&self, request: &CreateTaskRequest) -> Result<Task, Status> {
        let bundle = PathBuf::from(&request.bundle);
        let mounts = request.rootfs.clone();
        let (container, tree) = {
            let bundle = bundle.clone();
            tokio::task::spawn_blocking(move || {
                let container = spec::load_container(&bundle)?;
                let tree = rootfs::read(&container.root, &mounts)?;
                Ok::<_, Status>((container, tree))
            })
            .await
            .map_err(|e| Status::new(Code::Unknown, format!("read the container: {e}")))??
        };
        self.log_not_applied(&format!("container {}", request.id), &container.not_applied);
        self.runtime
            .create_pod_from_rootfs(&request.id, tree)
            .await?;
        let vm_id = self.runtime.vm_of(&request.id).await?;
        if let Err(e) = std::fs::write(bundle.join(VM_ID_FILE), vm_id) {
            self.runtime.stop_container_vm(&request.id).await?;
            return Err(Status::new(
                Code::Unknown,
                format!("write '{VM_ID_FILE}' in the bundle: {e}"),
            ));
        }
        Ok(Task {
            bundle,
            init: Arc::new(Process::new(
                request.id.clone(),
                String::new(),
                container.command,
                StdioPaths {
                    stdin: request.stdin.clone(),
                    stdout: request.stdout.clone(),
                    stderr: request.stderr.clone(),
                    terminal: request.terminal,
                },
            )),
            execs: Mutex::default(),
            gone: watch::Sender::new(false),
        })
    }

    async fn exec(&self, request: ExecProcessRequest) -> Result<Empty, Status> {
        let task = self.task(&request.id).await?;
        let spec = request
            .spec
            .ok_or_else(|| Status::new(Code::InvalidArgument, "the exec has no process spec"))?;
        // containerd marshals the runtime specification's types as JSON inside the `Any`.
        let (command, not_applied) = spec::exec_command(&spec.value, &task.init.command)?;
        if request.exec_id.is_empty() {
            return Err(Status::new(Code::InvalidArgument, "the exec has no id"));
        }
        self.log_not_applied(
            &format!("exec {} in {}", request.exec_id, request.id),
            &not_applied,
        );
        {
            let mut execs = task.execs.lock().await;
            if execs.contains_key(&request.exec_id) {
                return Err(Status::new(
                    Code::AlreadyExists,
                    format!("process {} already exists", request.exec_id),
                ));
            }
            let process = Process::new(
                request.id.clone(),
                request.exec_id.clone(),
                command,
                StdioPaths {
                    stdin: request.stdin,
                    stdout: request.stdout,
                    stderr: request.stderr,
                    terminal: request.terminal,
                },
            );
            execs.insert(request.exec_id.clone(), Arc::new(process));
        }
        self.events.publish(&TaskExecAdded {
            container_id: request.id,
            exec_id: request.exec_id,
        });
        Ok(Empty {})
    }

    async fn start(self: &Arc<Self>, request: ProcessRequest) -> Result<StartResponse, Status> {
        let (task, process) = self.process(&request.id, &request.exec_id).await?;
        let _starting = process.starting.lock().await;
        if process.state() != State::Created {
            return Err(Status::new(
                Code::FailedPrecondition,
                "the process has already been started",
            ));
        }
        if !request.exec_id.is_empty() && task.init.state() != State::Running {
            return Err(Status::new(
                Code::FailedPrecondition,
                format!("task {} is not running", request.id),
            ));
        }
        let Command { guest, terminal } = process.command.clone();
        // The request says whether the client set the streams up for a terminal, and that is what counts.
        let terminal = process
            .stdio
            .terminal
            .then(|| terminal.unwrap_or(crate::guest_exec::DEFAULT_TERMINAL));
        let stdin = Input::open(&process.stdio.stdin)?;
        let stdout = Output::open(&process.stdio.stdout).await?;
        let stderr = Output::open(&process.stdio.stderr).await?;
        let (guest_id, session) = self
            .runtime
            .open_shell(&request.id, guest, terminal)
            .await?;
        process.guest_id.get_or_init(|| guest_id);
        let (mut input, output) = session.split();
        if stdin.is_none() && terminal.is_none() {
            // Fails when the process has already ended, which its output stream reports.
            let _ = input.close().await;
        }
        *process.input.lock().await = Some(input);
        process.state.send_replace(State::Running);
        if request.exec_id.is_empty() {
            self.events.publish(&TaskStart {
                container_id: request.id,
                pid: pid(),
            });
        } else {
            self.events.publish(&TaskExecStarted {
                container_id: request.id,
                exec_id: request.exec_id,
                pid: pid(),
            });
        }
        if let Some(stdin) = stdin {
            tokio::spawn(Arc::clone(self).feed(Arc::clone(&process), stdin));
        }
        tokio::spawn(Arc::clone(self).supervise(
            task,
            Arc::clone(&process),
            output,
            stdout,
            stderr,
        ));
        Ok(StartResponse { pid: pid() })
    }

    /// Copy standard input from the client to the guest until either is done.
    async fn feed(self: Arc<Self>, process: Arc<Process>, mut stdin: Input) {
        let mut state = process.state.subscribe();
        let mut closed = process.stdin_closed.subscribe();
        let copy = async {
            let mut buffer = vec![0; 32 * 1024];
            loop {
                let read = tokio::select! {
                    read = stdin.read(&mut buffer) => Some(read),
                    _ = closed.wait_for(|closed| *closed), if !stdin.is_released() => None,
                };
                let Some(read) = read else {
                    stdin.release();
                    continue;
                };
                let len = read.unwrap_or_else(|e| {
                    self.log.error(&format!("read standard input: {e}"));
                    0
                });
                // A terminal has no end of input: a client that is done with one closes it from the far side.
                if len == 0 && process.stdio.terminal {
                    return;
                }
                let mut input = process.input.lock().await;
                let Some(input) = input.as_mut() else { return };
                let sent = if len == 0 {
                    input.close().await
                } else {
                    input.write(&buffer[..len]).await
                };
                // The guest closes its side when the process ends, which `supervise` reports.
                if len == 0 || sent.is_err() {
                    return;
                }
            }
        };
        // A process that has stopped reads no more, so a write in progress may never finish.
        tokio::select! {
            _ = state.wait_for(|state| matches!(state, State::Stopped { .. })) => {}
            () = copy => {}
        }
    }

    /// Copy output from the guest to the client until the process ends, then record how it ended.
    async fn supervise(
        self: Arc<Self>,
        task: Arc<Task>,
        process: Arc<Process>,
        mut output: ExecEvents,
        mut stdout: Output,
        mut stderr: Output,
    ) {
        let exit = async {
            loop {
                let (stream, data) = match output.next().await? {
                    ExecEvent::Stdout(data) => (&mut stdout, data),
                    ExecEvent::Stderr(data) => (&mut stderr, data),
                    ExecEvent::Exit(code) => return Ok(code),
                };
                if let Err(e) = stream.write(&data).await {
                    // The process keeps running for a client that has gone, as it would with a terminal closed under it.
                    self.log.warn(&format!("write output: {e}"));
                    *stream = Output::Discard;
                }
            }
        };
        tokio::pin!(exit);
        let mut gone = task.gone.subscribe();
        let mut killed = process.killed.subscribe();
        let gone = async {
            tokio::select! {
                _ = gone.wait_for(|gone| *gone) => {}
                _ = killed.wait_for(|killed| *killed) => {}
            }
        };
        let exit: Result<i32, String> = tokio::select! {
            exit = &mut exit => exit.map_err(|e: FabricError| e.to_string()),
            () = gone => {
                match tokio::time::timeout(DRAIN_TIMEOUT, exit).await {
                    Ok(exit) => exit.map_err(|e| e.to_string()),
                    Err(_) => Err("the output did not end with the process".into()),
                }
            }
        };
        let ended_as = *process.ended_as.borrow();
        let code = match (ended_as, exit) {
            // It ended by itself, before anything the shim did.
            (_, Ok(code)) => u32::try_from(code).unwrap_or(UNKNOWN_EXIT),
            (Some(code), Err(_)) => code,
            (None, Err(e)) => {
                self.log
                    .error(&format!("lost process '{}': {e}", process.exec_id));
                UNKNOWN_EXIT
            }
        };
        if process.exec_id.is_empty() {
            self.end_task(&task, code).await;
        } else {
            self.finish(&process, code).await;
        }
    }

    /// Record the end of a process, once.
    async fn finish(&self, process: &Process, code: u32) {
        let at = SystemTime::now();
        let ended = process.state.send_if_modified(|state| {
            let ended = !matches!(state, State::Stopped { .. });
            if ended {
                *state = State::Stopped { code, at };
            }
            ended
        });
        if !ended {
            return;
        }
        self.events.publish(&TaskExit {
            container_id: process.container_id.clone(),
            id: if process.exec_id.is_empty() {
                process.container_id.clone()
            } else {
                process.exec_id.clone()
            },
            pid: pid(),
            exit_status: code,
            exited_at: Some(at.into()),
        });
        process.input.lock().await.take();
    }

    /// Stop the microVM, which ends the execs in it as `SIGKILL` does.
    async fn stop_vm(&self, task: &Task) -> FabricResult<()> {
        let execs = task.running_execs().await;
        // Set first, because their streams end before `fabricd` answers.
        for exec in &execs {
            exec.ended_as.send_replace(Some(SIGNAL_EXIT + SIGKILL));
        }
        let stopped = self
            .runtime
            .stop_container_vm(&task.init.container_id)
            .await;
        if stopped.is_err() {
            for exec in &execs {
                exec.ended_as.send_replace(None);
            }
        }
        stopped
    }

    /// Stop the microVM after the container's own process has ended, and record the end of all its processes.
    async fn end_task(&self, task: &Task, code: u32) {
        // Delete tries again, and tells containerd if that fails too.
        if let Err(e) = self.stop_vm(task).await {
            self.log.error(&format!("stop the microVM: {e}"));
        }
        task.gone.send_replace(true);
        for exec in task.running_execs().await {
            self.finish(&exec, SIGNAL_EXIT + SIGKILL).await;
        }
        self.finish(&task.init, code).await;
    }

    async fn state(&self, request: ProcessRequest) -> Result<StateResponse, Status> {
        let (task, process) = self.process(&request.id, &request.exec_id).await?;
        let state = process.state();
        let status = match state {
            State::Created => TaskStatus::Created,
            State::Running => TaskStatus::Running,
            State::Stopped { .. } => TaskStatus::Stopped,
        };
        let (exit_status, exited_at) = exit_of(state);
        Ok(StateResponse {
            id: request.id,
            bundle: task.bundle.display().to_string(),
            pid: pid(),
            status: status.into(),
            stdin: process.stdio.stdin.clone(),
            stdout: process.stdio.stdout.clone(),
            stderr: process.stdio.stderr.clone(),
            terminal: process.stdio.terminal,
            exit_status,
            exited_at,
            exec_id: request.exec_id,
        })
    }

    async fn wait(&self, request: ProcessRequest) -> Result<WaitResponse, Status> {
        let (_, process) = self.process(&request.id, &request.exec_id).await?;
        let mut state = process.state.subscribe();
        let stopped = *state
            .wait_for(|state| matches!(state, State::Stopped { .. }))
            .await
            .map_err(|e| Status::new(Code::Unknown, e.to_string()))?;
        let (exit_status, exited_at) = exit_of(stopped);
        Ok(WaitResponse {
            exit_status,
            exited_at,
        })
    }

    /// Send a signal to a process. A container that is not running yet, or is to be killed, ends with its microVM instead, which needs nothing from the guest.
    async fn kill(&self, request: KillRequest) -> Result<Empty, Status> {
        let (task, process) = self.process(&request.id, &request.exec_id).await?;
        if matches!(process.state(), State::Stopped { .. }) {
            return Err(Status::new(
                Code::NotFound,
                "the process has already finished",
            ));
        }
        if !SIGNALS.contains(&request.signal) {
            return Err(Status::new(
                Code::InvalidArgument,
                format!("{} is not a signal", request.signal),
            ));
        }
        let is_container = request.exec_id.is_empty();
        if !is_container || request.signal != SIGKILL {
            let started = {
                let _starting = process.starting.lock().await;
                process.guest_id.get().copied()
            };
            if let Some(guest_id) = started {
                return self.signal(&process, guest_id, &request).await;
            }
            if !is_container || !ENDING_SIGNALS.contains(&request.signal) {
                return Err(Status::new(
                    Code::FailedPrecondition,
                    "the process has not been started",
                ));
            }
        }
        self.end_container(&task, SIGNAL_EXIT + request.signal)
            .await
    }

    /// Have the guest signal a process that has started. The guest refuses it while it is still setting the process up, so it is asked again until the process is seen to end.
    async fn signal(
        &self,
        process: &Process,
        guest_id: [u8; 16],
        request: &KillRequest,
    ) -> Result<Empty, Status> {
        let mut state = process.state.subscribe();
        let give_up = tokio::time::Instant::now() + SIGNAL_TIMEOUT;
        while let Err(refused) = self
            .runtime
            .signal_exec(&request.id, guest_id, request.signal, request.all)
            .await
        {
            if !matches!(refused, FabricError::InvalidState(_))
                || tokio::time::Instant::now() >= give_up
            {
                return Err(refused.into());
            }
            let ended = async {
                state
                    .wait_for(|state| matches!(state, State::Stopped { .. }))
                    .await
                    .map(drop)
            };
            if tokio::time::timeout(SIGNAL_INTERVAL, ended).await.is_ok() {
                return Err(Status::new(
                    Code::NotFound,
                    "the process has already finished",
                ));
            }
        }
        if request.signal == SIGKILL {
            // Nothing survives it, but the guest reports the end only once someone has read all the output.
            process.ended_as.send_replace(Some(SIGNAL_EXIT + SIGKILL));
            process.killed.send_replace(true);
        }
        Ok(Empty {})
    }

    /// Stop the microVM of a container, whose process then has the exit status `code`.
    async fn end_container(&self, task: &Task, code: u32) -> Result<Empty, Status> {
        let process = &task.init;
        process.ended_as.send_replace(Some(code));
        if let Err(e) = self.stop_vm(task).await {
            process.ended_as.send_replace(None);
            return Err(e.into());
        }
        let started = {
            let _starting = process.starting.lock().await;
            process.state() != State::Created
        };
        if started {
            // `supervise` records the end once the last output is through.
            task.gone.send_replace(true);
        } else {
            self.end_task(task, code).await;
        }
        Ok(Empty {})
    }

    async fn delete(&self, request: ProcessRequest) -> Result<DeleteResponse, Status> {
        let (task, process) = self.process(&request.id, &request.exec_id).await?;
        // Taken so that nothing starts what is being deleted.
        let _starting = process.starting.lock().await;
        if process.state() == State::Running {
            return Err(Status::new(
                Code::FailedPrecondition,
                "a running process cannot be deleted",
            ));
        }
        if request.exec_id.is_empty() {
            self.runtime.stop_container_vm(&request.id).await?;
            if process.state() == State::Created {
                self.end_task(&task, SIGNAL_EXIT + SIGKILL).await;
            }
            std::fs::remove_file(task.bundle.join(VM_ID_FILE))
                .map_err(|e| Status::new(Code::Unknown, format!("remove '{VM_ID_FILE}': {e}")))?;
            self.tasks.lock().await.tasks.remove(&request.id);
        } else {
            task.execs.lock().await.remove(&request.exec_id);
            // Ends any wait on an exec that was never started.
            process.state.send_if_modified(|state| {
                let created = *state == State::Created;
                if created {
                    *state = State::Stopped {
                        code: SIGNAL_EXIT + SIGKILL,
                        at: SystemTime::now(),
                    };
                }
                created
            });
        }
        let (exit_status, exited_at) = exit_of(process.state());
        if request.exec_id.is_empty() {
            self.events.publish(&TaskDelete {
                container_id: request.id,
                pid: pid(),
                exit_status,
                exited_at,
                id: String::new(),
            });
        }
        Ok(DeleteResponse {
            pid: pid(),
            exit_status,
            exited_at,
        })
    }

    async fn resize(&self, request: ResizePtyRequest) -> Result<Empty, Status> {
        let (_, process) = self.process(&request.id, &request.exec_id).await?;
        let size = |value: u32| {
            u16::try_from(value).map_err(|_| {
                Status::new(
                    Code::InvalidArgument,
                    format!("{value} is not the size of a terminal"),
                )
            })
        };
        let (rows, cols) = (size(request.height)?, size(request.width)?);
        let mut input = process.input.lock().await;
        match input.as_mut() {
            Some(input) if process.stdio.terminal => {
                input.resize(rows, cols).await?;
                Ok(Empty {})
            }
            _ => Err(Status::new(
                Code::FailedPrecondition,
                "the process has no terminal, or is not running",
            )),
        }
    }

    async fn close_io(&self, request: CloseIoRequest) -> Result<Empty, Status> {
        let (_, process) = self.process(&request.id, &request.exec_id).await?;
        if request.stdin {
            process.stdin_closed.send_replace(true);
        }
        Ok(Empty {})
    }

    async fn pids(&self, request: ContainerRequest) -> Result<PidsResponse, Status> {
        self.task(&request.id).await?;
        Ok(PidsResponse {
            processes: vec![ProcessInfo {
                pid: pid(),
                info: None,
            }],
        })
    }

    async fn connect(&self, request: ContainerRequest) -> Result<ConnectResponse, Status> {
        // A shim that has no such task yet is still connected to.
        let known = self.task(&request.id).await.is_ok();
        Ok(ConnectResponse {
            shim_pid: pid(),
            task_pid: if known { pid() } else { 0 },
            version: String::new(),
        })
    }

    async fn shutdown(&self) -> Empty {
        let tasks = self.tasks.lock().await;
        if tasks.tasks.is_empty() && tasks.creating.is_empty() {
            self.stop.send_replace(true);
        }
        Empty {}
    }
}

/// Stop the microVM a bundle names, if it names one. Does nothing when `fabricd` no longer has it.
pub async fn stop_left_over(runtime: &FabricDaemonRuntime, bundle: &Path) -> Result<(), String> {
    let path = bundle.join(VM_ID_FILE);
    let vm_id = match std::fs::read_to_string(&path) {
        Ok(vm_id) => vm_id,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read '{}': {e}", path.display())),
    };
    runtime
        .stop_vm_by_id(&vm_id)
        .await
        .map_err(|e| format!("stop microVM {vm_id}: {e}"))
}
