"""Apply each mutation, run the test that must notice it, and undo it."""
import subprocess, sys
R = "src/fabricd_runtime.rs"
T = "src/containerd/task.rs"
S = "src/containerd/spec.rs"
MUTATIONS = [
    ("a refused signal is not sent again", T, "|| tokio::time::Instant::now() >= give_up", "|| true", 1, "shim_task", "a_signal_sent_straight_after_the_start_is_not_lost"),
    ("a killed process waits for its output", T, "_ = killed.wait_for(|killed| *killed) => {}", "() = std::future::pending() => {}", 1, "shim_task", "an_exec_can_be_killed_while_its_output_is_stuck"),
    ("VmShell without the state", R, "exec_id: GuestExecId(exec_id),\n            process: command.process,", "exec_id: GuestExecId(exec_id),\n            process: ProcessAttributes::default(),", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
    ("VmShell without the environment", R, "cols: terminal.map(|t| t.cols),\n            env: command.env,", "cols: terminal.map(|t| t.cols),\n            env: Vec::new(),", 1, "shim_task", "a_container_runs_from_create_to_shutdown"),
    ("VmExec without the state", R, "exec_id: GuestExecId(exec_id),\n                    process: command.process,", "exec_id: GuestExecId(exec_id),\n                    process: ProcessAttributes::default(),", 1, "exec", "the_whole_process_state_reaches_the_guest"),
    ("no check of the daemon, shim", R, "self.require_process_state().await?;", "", 1, "shim_task", "a_daemon_that_ignores_process_state_gets_no_container"),
    ("no check of the daemon, exec", R, "self.require_process_state().await?;", "", 1, "exec", "a_daemon_that_ignores_process_state_gets_no_pod"),
    ("a signal for another process", R, "exec_id: GuestExecId(exec_id),\n            signal,", "exec_id: GuestExecId([1; 16]),\n            signal,", 1, "shim_task", "a_signal_reaches_the_process_it_is_for_and_no_other"),
    ("a signal for the group sent to one process", R, "            signal,\n            all,\n        };", "            signal,\n            all: all && false,\n        };", 1, "shim_task", "a_signal_reaches_the_process_it_is_for_and_no_other"),
    ("another index for VmSignal", R, "#[n(36)]", "#[n(35)]", 1, "shim_task", "a_signal_reaches_the_process_it_is_for_and_no_other"),
    ("another index for the state of VmShell", R, "#[n(8)]\n        process: ProcessAttributes,", "#[n(9)]\n        process: ProcessAttributes,", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
    ("no check of the state", R, "command.validate()?;", "", 2, "exec", "state_no_process_can_have_is_refused_before_it_is_sent"),
    ("capabilities kept", S, "dropped_caps: process.capabilities.as_ref().map_or(without_list, dropped),", "dropped_caps: DroppedCapabilities::default(),", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
    ("limits left out", S, ".collect::<Result<_, Status>>()?,\n        dropped_caps", ".take(0).collect::<Result<_, Status>>()?,\n        dropped_caps", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
    ("umask left out", S, "umask: umask.unwrap_or(DEFAULT_UMASK)", "umask: DEFAULT_UMASK", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
]
survived = 0
for name, path, old, new, count, binary, test in MUTATIONS:
    original = open(path).read()
    if original.count(old) != count:
        print(f"MUTANT {name}: {original.count(old)} places, not {count}"); survived += 1; continue
    open(path, "w").write(original.replace(old, new))
    run = subprocess.run(["cargo", "test", "--test", binary, "--", "--exact", test], capture_output=True, text=True)
    open(path, "w").write(original)
    out = run.stdout + run.stderr
    if f"test {test} ... FAILED" in out: verdict = "caught by " + test
    else: verdict = "NOT CAUGHT\n" + out[-1500:]; survived += 1
    print(f"MUTANT {name}: {verdict}", flush=True)
sys.exit(survived)
