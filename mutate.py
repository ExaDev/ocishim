"""Apply each mutation, run the test that must notice it, and undo it."""
import subprocess, sys
R = "src/fabricd_runtime.rs"
T = "src/containerd/task.rs"
S = "src/containerd/spec.rs"
P = "shim_pod"
APART = "each_container_of_a_pod_sees_its_own_processes"
SIGNAL = "an_exec_signals_the_processes_of_its_container_and_no_other"
SHARED = "containers_that_share_the_process_namespace_of_their_pod_see_each_other"
HOST = "a_pod_in_the_process_namespace_of_its_host_has_that_of_the_microvm"
OLD = "a_daemon_that_ignores_process_state_gets_no_pod"
OWN = "PidNamespace::Own => (Some(true), None),"
OF = "PidNamespace::Of(exec_id) => (None, Some(GuestExecId(exec_id))),"
EXEC = "            pids_with(&task.init)?"
SANDBOX = "Pids::Sandbox => pids_with(&self.task(&task.vm.owner).await?.init),"
MUTATIONS = [
    ("pid_namespace at another index", R, "#[n(10)]\n        pid_namespace", "#[n(12)]\n        pid_namespace", P, APART),
    ("join_pid_namespace at another index", R, "#[n(11)]\n        join_pid_namespace", "#[n(12)]\n        join_pid_namespace", P, APART),
    ("no namespace of its own", R, OWN, "PidNamespace::Own => (None, None),", P, APART),
    ("no namespace of its own, signals", R, OWN, "PidNamespace::Own => (None, None),", P, SIGNAL),
    ("no join", R, OF, "PidNamespace::Of(_) => (None, None),", P, SIGNAL),
    ("a namespace of its own and a join", R, OF, "PidNamespace::Of(exec_id) => (Some(true), Some(GuestExecId(exec_id))),", P, APART),
    ("an exec with a namespace of its own", T, EXEC, "            self.pids_of(&task).await?", P, SIGNAL),
    ("an exec with a namespace of its own, alone", T, EXEC, "            self.pids_of(&task).await?", "shim_task", "an_exec_has_its_own_streams_status_and_events"),
    ("an exec joins the sandbox", T, EXEC, "            pids_with(&self.task(&task.vm.owner).await?.init)?", P, APART),
    ("a container that shares has its own", T, SANDBOX, "Pids::Sandbox => Ok(PidNamespace::Own),", P, SHARED),
    ("a container that shares has that of the guest", T, SANDBOX, "Pids::Sandbox => Ok(PidNamespace::Guest),", P, SHARED),
    ("a container alone has that of the guest", T, "Pids::Own => Ok(PidNamespace::Own),", "Pids::Own => Ok(PidNamespace::Guest),", "shim_task", "a_container_runs_from_create_to_shutdown"),
    ("the path is not looked at", S, "                    Pids::Sandbox\n", "                    Pids::Own\n", P, SHARED),
    ("without a PID namespace it has its own", S, "let mut pids = Pids::Guest;", "let mut pids = Pids::Own;", P, HOST),
    ("a sandbox joins a namespace of the host", S, "Place::Sandbox if !is_pid => false,", "Place::Sandbox => false,", "lib", "containerd::spec::tests::what_the_container_cannot_do_without_is_refused"),
    ("the PID namespace is logged as without effect", S, "|| is_pid || r#type", "|| r#type", "lib", "containerd::spec::tests::a_container_of_a_pod_shares_the_namespaces_it_names"),
    ("pid_namespace is not required", R, '    "pid_namespace",\n    "join', '    "exec_root",\n    "join', "exec", OLD),
    ("join_pid_namespace is not required", R, '    "join_pid_namespace",\n', '    "exec_root",\n', "exec", OLD),
]
survived = 0
for name, path, old, new, binary, test in MUTATIONS:
    original = open(path).read()
    if original.count(old) != 1:
        print(f"MUTANT {name}: {original.count(old)} places"); survived += 1; continue
    open(path, "w").write(original.replace(old, new))
    target = ["--lib"] if binary == "lib" else ["--test", binary]
    run = subprocess.run(["cargo", "test", *target, "--", "--exact", test], capture_output=True, text=True)
    open(path, "w").write(original)
    out = run.stdout + run.stderr
    if f"test {test} ... FAILED" in out: verdict = "caught by " + test
    else: verdict = "NOT CAUGHT\n" + out[-1500:]; survived += 1
    print(f"MUTANT {name}: {verdict}", flush=True)
print(f"{len(MUTATIONS)} mutations, {survived} not caught")
sys.exit(survived)
