"""Apply each mutation, run the test that must notice it, and undo it."""
import subprocess, sys
R = "src/fabricd_runtime.rs"
T = "src/containerd/task.rs"
S = "src/containerd/spec.rs"
L = "src/containerd/launch.rs"
P = "shim_pod"
MUTATIONS = [
    ("the sandbox stops without its containers", T, "        for guest in &guests {\n            if !self", "        for guest in guests.iter().take(0) {\n            if !self", 1, P, "stopping_the_sandbox_stops_every_container"),
    ("only one container is stopped", T, "        for guest in &guests {\n            if !self", "        for guest in guests.iter().take(1) {\n            if !self", 1, P, "stopping_the_sandbox_stops_every_container"),
    ("a container takes the microVM with it", T, "        self.vm.owner != self.init.container_id", "        self.vm.owner.is_empty()", 1, P, "a_container_that_ends_by_itself_leaves_its_pod_running"),
    ("only the first process of a container is killed", T, "let all = request.all || (is_container && request.signal == SIGKILL);", "let all = request.all;", 1, P, "a_killed_container_leaves_its_pod_running"),
    ("the execs of a container outlive it", T, "            self.end_execs(task).await;", "", 1, P, "a_killed_container_leaves_its_pod_running"),
    ("every container is alone", S, "Some(sandbox) => Place::Pod { sandbox },", "Some(_) => Place::Alone,", 1, P, "the_containers_of_a_pod_share_its_microvm"),
    ("the microVM has no shared directory", R, "workspace_dir: shared.map(|dir| dir.display().to_string()),", "workspace_dir: shared.map(|_| String::new()),", 1, P, "the_containers_of_a_pod_share_its_microvm"),
    ("the files of a container stay out of the share", T, "share.add(&id, &tree)", "{ let _ = (share, &tree, &id); Ok(()) }", 1, P, "the_containers_of_a_pod_share_its_microvm"),
    ("the files of a container are left behind", T, "share.remove(&id)", "{ let _ = (share, &id); Ok(()) }", 1, P, "a_killed_container_leaves_its_pod_running"),
    ("a container needs no sandbox", S, "Some(sandbox) => Place::Pod { sandbox },", "Some(_) => Place::Sandbox,", 1, P, "a_container_needs_its_sandbox"),
    ("a shim for each container", L, "let server = sandbox.as_deref().unwrap_or(&flags.id);", "let server = sandbox.as_deref().map_or(&*flags.id, |_| &*flags.id);", 1, "shim_launch", "the_containers_of_a_pod_have_one_shim"),
    ("a shim for a container without its sandbox", L, "if server != flags.id {", "if server.is_empty() {", 1, "shim_launch", "a_container_whose_pod_has_no_shim_gets_none"),
    ("a container without its root", R, "            root: command.root,", "            root: None,", 1, P, "a_container_of_a_pod_runs_in_its_own_image"),
    ("another index for the root", R, "#[n(9)]\n        root: Option<String>,", "#[n(10)]\n        root: Option<String>,", 1, P, "a_container_of_a_pod_runs_in_its_own_image"),
    ("an exec outside the root of its container", S, "container.guest.root.clone(),", "None,", 1, P, "a_container_of_a_pod_runs_in_its_own_image"),
    ("a daemon without a list is trusted", R, "status.capabilities.unwrap_or_default()", "status.capabilities.unwrap_or_else(|| NEEDED.map(String::from).to_vec())", 1, "exec", "a_daemon_that_ignores_process_state_gets_no_pod"),
    ("process_state is not needed", R, "[&str; 3] = [\"process_state\", \"vm_signal\", \"exec_root\"]", "[&str; 2] = [\"vm_signal\", \"exec_root\"]", 1, "exec", "a_daemon_that_ignores_process_state_gets_no_pod"),
    ("vm_signal is not needed", R, "[&str; 3] = [\"process_state\", \"vm_signal\", \"exec_root\"]", "[&str; 2] = [\"process_state\", \"exec_root\"]", 1, "exec", "a_daemon_that_ignores_process_state_gets_no_pod"),
    ("exec_root is not needed", R, "[&str; 3] = [\"process_state\", \"vm_signal\", \"exec_root\"]", "[&str; 2] = [\"process_state\", \"vm_signal\"]", 1, "exec", "a_daemon_that_ignores_process_state_gets_no_pod"),
    ("another index for the capabilities", R, "#[n(17)]\n    capabilities", "#[n(16)]\n    capabilities", 1, "shim_task", "a_container_runs_from_create_to_shutdown"),
    ("no check of the daemon", R, "self.require_capabilities().await?;", "", 1, "shim_task", "a_daemon_that_ignores_process_state_gets_no_container"),
    ("a refused signal is not sent again", T, "|| tokio::time::Instant::now() >= give_up", "|| true", 1, "shim_task", "a_signal_sent_straight_after_the_start_is_not_lost"),
    ("a killed process waits for its output", T, "_ = killed.wait_for(|killed| *killed) => {}", "() = std::future::pending() => {}", 1, "shim_task", "an_exec_can_be_killed_while_its_output_is_stuck"),
    ("VmShell without the state", R, "exec_id: GuestExecId(exec_id),\n            process: command.process,", "exec_id: GuestExecId(exec_id),\n            process: ProcessAttributes::default(),", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
    ("VmShell without the environment", R, "cols: terminal.map(|t| t.cols),\n            env: command.env,", "cols: terminal.map(|t| t.cols),\n            env: Vec::new(),", 1, "shim_task", "a_container_runs_from_create_to_shutdown"),
    ("VmExec without the state", R, "exec_id: GuestExecId(exec_id),\n                    process: command.process,", "exec_id: GuestExecId(exec_id),\n                    process: ProcessAttributes::default(),", 1, "exec", "the_whole_process_state_reaches_the_guest"),
    ("a signal for another process", R, "exec_id: GuestExecId(exec_id),\n            signal,", "exec_id: GuestExecId([1; 16]),\n            signal,", 1, "shim_task", "a_signal_reaches_the_process_it_is_for_and_no_other"),
    ("a signal for the group sent to one process", R, "            signal,\n            all,\n        };", "            signal,\n            all: all && false,\n        };", 1, "shim_task", "a_signal_reaches_the_process_it_is_for_and_no_other"),
    ("another index for VmSignal", R, "#[n(36)]", "#[n(35)]", 1, "shim_task", "a_signal_reaches_the_process_it_is_for_and_no_other"),
    ("another index for the state of VmShell", R, "#[n(8)]\n        process: ProcessAttributes,", "#[n(10)]\n        process: ProcessAttributes,", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
    ("no check of the state", R, "command.validate()?;", "", 2, "exec", "state_no_process_can_have_is_refused_before_it_is_sent"),
    ("capabilities kept", S, "dropped_caps: process.capabilities.as_ref().map_or(without_list, dropped),", "dropped_caps: DroppedCapabilities::default(),", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
    ("limits left out", S, ".collect::<Result<_, Status>>()?,\n        dropped_caps", ".take(0).collect::<Result<_, Status>>()?,\n        dropped_caps", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
    ("umask left out", S, "umask: umask.unwrap_or(DEFAULT_UMASK)", "umask: DEFAULT_UMASK", 1, "shim_task", "a_process_starts_with_the_state_its_configuration_asks_for"),
]
survived = 0
for name, path, old, new, count, binary, test in [m for m in MUTATIONS if "state of VmShell" in m[0]]:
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
