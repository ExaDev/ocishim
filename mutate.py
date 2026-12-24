"""Apply each mutation, run the test that must notice it, and undo it."""
import subprocess, sys
R = "src/fabricd_runtime.rs"
T = "src/containerd/task.rs"
S = "src/containerd/spec.rs"
L = "src/containerd/launch.rs"
P = "shim_pod"
MUTATIONS = [("other users may enter", "src/containerd/share.rs", ".mode(0o700)", ".mode(0o755)", 1, "shim_pod", "other_users_of_the_host_cannot_reach_the_files_of_a_pod")]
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
