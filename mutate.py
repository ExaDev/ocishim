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
