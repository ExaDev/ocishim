#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
//! A containerd of its own, started for this test, runs containers through the shim with `ctr`.
//!
//! Everything between `ctr` and the control socket is real: the launch, ttrpc, the snapshot mounted and read, the FIFOs, the events and the clean-up. The control socket is the stand-in, so no microVM runs.

mod common;

use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use common::task::soon;
use common::{FakeFabricd, Guest, Value, VM_BOOT_INTERACTIVE, VM_SHELL};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::process::{Child, Command};

const IMAGE: &str = "example.com/app:v1";

struct Containerd {
    dir: tempfile::TempDir,
    process: Child,
    fabricd: FakeFabricd,
}

fn guests(args: &[String]) -> Guest {
    match args.first().map(String::as_str) {
        Some("print") => Guest::Print {
            stdout: args[1..].join(" ").into_bytes(),
            stderr: b"warning".to_vec(),
            exit_code: 7,
        },
        Some("cat") => Guest::Echo { exit_code: 0 },
        Some("holds") => Guest::Holds {
            path: args[1].clone(),
            content: args[2].clone(),
        },
        _ => Guest::Stay,
    }
}

fn tar(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (path, data) in files {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(u64::try_from(data.len()).expect("size"));
        tar.append_data(&mut header, path, data.as_slice())
            .expect("append");
    }
    tar.into_inner().expect("tar")
}

/// An OCI image layout with one uncompressed layer, as a tar file `ctr images import` reads.
fn image() -> Vec<u8> {
    let mut files = vec![(
        "oci-layout".to_string(),
        br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec(),
    )];
    let mut blob = |media_type: &str, data: Vec<u8>| {
        let hex: String = Sha256::digest(&data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let descriptor = json!({
            "mediaType": media_type, "digest": format!("sha256:{hex}"), "size": data.len()
        });
        files.push((format!("blobs/sha256/{hex}"), data));
        descriptor
    };
    let layer = blob(
        "application/vnd.oci.image.layer.v1.tar",
        tar(&[("bin/app".into(), b"app-binary".to_vec())]),
    );
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let config = json!({
        "architecture": architecture,
        "os": "linux",
        "config": {"Env": ["LANG=C"], "WorkingDir": "/srv"},
        "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}
    });
    let config = blob(
        "application/vnd.oci.image.config.v1+json",
        config.to_string().into_bytes(),
    );
    let manifest_type = "application/vnd.oci.image.manifest.v1+json";
    let manifest = json!({
        "schemaVersion": 2, "mediaType": manifest_type, "config": config, "layers": [layer]
    });
    let mut manifest = blob(manifest_type, manifest.to_string().into_bytes());
    manifest["annotations"] = json!({"io.containerd.image.name": IMAGE});
    let index = json!({"schemaVersion": 2, "manifests": [manifest]});
    files.push(("index.json".into(), index.to_string().into_bytes()));
    tar(&files)
}

impl Containerd {
    async fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("vmlinux"), b"kernel").expect("kernel");
        std::fs::write(dir.path().join("init"), b"guest-init").expect("init");
        std::fs::write(dir.path().join("config.toml"), "version = 2\n").expect("config");
        let fabricd = FakeFabricd::start(dir.path(), Guest::Choose(guests));
        let shim = Path::new(env!("CARGO_BIN_EXE_containerd-shim-fabric-v2"));
        let mut path = vec![shim.parent().expect("directory").to_path_buf()];
        path.extend(std::env::split_paths(
            &std::env::var_os("PATH").expect("PATH"),
        ));
        let process = Command::new("containerd")
            .arg("--config")
            .arg(dir.path().join("config.toml"))
            .arg("--root")
            .arg(dir.path().join("root"))
            .arg("--state")
            .arg(dir.path().join("state"))
            .arg("--address")
            .arg(dir.path().join("containerd.sock"))
            .env("PATH", std::env::join_paths(path).expect("PATH"))
            .env("FABRIC_DAEMON_SOCK", &fabricd.socket)
            .env("FABRIC_KERNEL_PATH", dir.path().join("vmlinux"))
            .env("FABRIC_GUEST_INIT_BIN", dir.path().join("init"))
            .kill_on_drop(true)
            .spawn()
            .expect("start containerd");
        let containerd = Self {
            dir,
            process,
            fabricd,
        };
        soon(async {
            while !containerd.command(&["version"]).await.status.success() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        let tar = containerd.dir.path().join("image.tar");
        std::fs::write(&tar, image()).expect("image");
        containerd
            .ctr(&["images", "import", &tar.display().to_string()])
            .await;
        containerd
    }

    async fn command(&self, args: &[&str]) -> Output {
        let output = Command::new("ctr")
            .arg("--address")
            .arg(self.dir.path().join("containerd.sock"))
            .args(args)
            .output();
        soon(output).await.expect("run ctr")
    }

    /// Run `ctr`, which has to succeed, and return its standard output.
    async fn ctr(&self, args: &[&str]) -> String {
        let output = self.command(args).await;
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "ctr {args:?}: {errors}");
        String::from_utf8(output.stdout).expect("text")
    }

    fn mounts_below(&self) -> Vec<String> {
        std::fs::read_to_string("/proc/self/mountinfo")
            .expect("mountinfo")
            .lines()
            .filter(|line| line.contains(&self.dir.path().display().to_string()))
            .map(str::to_string)
            .collect()
    }

    fn bundles(&self) -> Vec<PathBuf> {
        let tasks = self
            .dir
            .path()
            .join("state/io.containerd.runtime.v2.task/default");
        std::fs::read_dir(tasks).map_or_else(
            |_| Vec::new(),
            |entries| entries.map(|entry| entry.expect("entry").path()).collect(),
        )
    }
}

#[tokio::test]
#[ignore = "needs containerd and ctr on the PATH, and root"]
async fn containerd_runs_containers_through_the_shim() {
    let mut containerd = Containerd::start().await;
    let runtime = "--runtime=io.containerd.fabric.v2";

    let output = containerd
        .command(&["run", "--rm", runtime, IMAGE, "one", "print", "a", "b"])
        .await;
    assert_eq!(
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).as_ref(),
            String::from_utf8_lossy(&output.stderr).as_ref(),
        ),
        (Some(7), "a b", "warning")
    );
    assert!(!containerd.fabricd.is_running());
    assert_eq!(containerd.bundles(), Vec::<PathBuf>::new());

    containerd
        .ctr(&["run", "-d", runtime, IMAGE, "two", "serve"])
        .await;
    assert!(containerd.ctr(&["tasks", "ls"]).await.contains("RUNNING"));
    // The snapshot was mounted by the shim, read, and let go.
    assert_eq!(containerd.mounts_below(), Vec::<String>::new());
    let boot = containerd
        .fabricd
        .requests(VM_BOOT_INTERACTIVE)
        .pop()
        .expect("a boot");
    let Value::Text(initrd) = boot.field(1) else {
        panic!("no initramfs in {boot:?}");
    };
    let initramfs = std::fs::read(initrd).expect("initramfs");
    for expected in [&b"bin/app\0"[..], b"app-binary", b"guest-init"] {
        assert!(initramfs.windows(expected.len()).any(|w| w == expected));
    }
    let shell = containerd
        .fabricd
        .requests(VM_SHELL)
        .pop()
        .expect("a shell");
    assert_eq!(shell.field(2), &common::text("/srv"));
    assert_eq!(shell.field(1), &common::texts(&["serve"]));
    let Value::Array(env) = shell.field(6) else {
        panic!("no environment in {shell:?}");
    };
    let lang = Value::Array(vec![common::text("LANG"), common::text("C")]);
    assert!(env.contains(&lang), "{env:?}");

    let output = containerd
        .command(&["tasks", "exec", "--exec-id", "side", "two", "print", "c"])
        .await;
    assert_eq!(
        (output.status.code(), output.stdout.as_slice()),
        (Some(7), b"c".as_slice())
    );
    let exec = containerd
        .fabricd
        .requests(VM_SHELL)
        .pop()
        .expect("an exec");
    assert_eq!(exec.field(11), shell.field(7));
    assert!(containerd.fabricd.is_running());

    containerd
        .ctr(&["tasks", "kill", "-s", "SIGKILL", "two"])
        .await;
    soon(async {
        while !containerd.ctr(&["tasks", "ls"]).await.contains("STOPPED") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(!containerd.fabricd.is_running());
    // `ctr` says how the task ended when that was not with 0.
    let deleted = containerd.command(&["tasks", "delete", "two"]).await;
    let errors = String::from_utf8_lossy(&deleted.stderr);
    assert!(deleted.status.success(), "{errors}");
    assert!(errors.contains("exit code 137"), "{errors}");
    containerd.ctr(&["containers", "delete", "two"]).await;
    assert_eq!(containerd.bundles(), Vec::<PathBuf>::new());

    containerd
        .ctr(&["run", "-d", runtime, "--user=1000", IMAGE, "user", "serve"])
        .await;
    let shell = containerd
        .fabricd
        .requests(VM_SHELL)
        .pop()
        .expect("a shell");
    let Value::Map(process) = shell.field(8) else {
        panic!("no process state in {shell:?}");
    };
    assert_eq!(process[0], (Value::Int(1), Value::Int(1000)));
    // `ctr` limits the open files of every container.
    assert_ne!(process[5], (Value::Int(6), Value::Array(Vec::new())));
    // The process itself gets the signal, and its end is what stops the microVM.
    containerd
        .ctr(&["tasks", "kill", "-s", "SIGTERM", "user"])
        .await;
    soon(async {
        while !containerd.ctr(&["tasks", "ls"]).await.contains("STOPPED") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(!containerd.fabricd.is_running());
    assert_eq!(containerd.fabricd.signals().len(), 1);
    let deleted = containerd.command(&["tasks", "delete", "user"]).await;
    let errors = String::from_utf8_lossy(&deleted.stderr);
    assert!(deleted.status.success(), "{errors}");
    assert!(errors.contains("exit code 143"), "{errors}");
    containerd.ctr(&["containers", "delete", "user"]).await;

    let boots = containerd.fabricd.requests(VM_BOOT_INTERACTIVE).len();
    let shells = containerd.fabricd.requests(VM_SHELL).len();
    for id in ["pod", "web", "db"] {
        let annotation = "--annotation=io.kubernetes.cri.sandbox-id=pod";
        let mut run = vec!["run", "-d", runtime, annotation];
        let tasks = containerd.ctr(&["tasks", "ls"]).await;
        let pid = tasks.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some("pod")).then(|| fields.next().expect("a pid"))
        });
        let join = pid.map(|pid| format!("--with-ns=pid:/proc/{pid}/ns/pid"));
        if id == "db" {
            run.push(join.as_deref().expect("the sandbox runs"));
        }
        run.extend([IMAGE, id, "serve", id]);
        containerd.ctr(&run).await;
    }
    assert_eq!(
        containerd.fabricd.requests(VM_BOOT_INTERACTIVE).len(),
        boots + 1
    );
    let shells = &containerd.fabricd.requests(VM_SHELL)[shells..];
    let commands: Vec<Value> = shells.iter().map(|shell| shell.field(1).clone()).collect();
    // One of its own for each, except for the one that was told to join.
    let pids: Vec<_> = shells
        .iter()
        .map(|shell| (shell.field(10), shell.field(11)))
        .collect();
    let own = (&Value::Bool(true), &Value::Null);
    assert_eq!(pids, [own, own, (&Value::Null, shells[0].field(7))]);
    assert_eq!(
        commands,
        ["pod", "web", "db"].map(|id| common::texts(&["serve", id]))
    );
    containerd
        .ctr(&["tasks", "kill", "-s", "SIGKILL", "web"])
        .await;
    soon(async {
        while !containerd.ctr(&["tasks", "ls"]).await.contains("STOPPED") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(containerd.fabricd.is_running());
    containerd.command(&["tasks", "delete", "web"]).await;
    containerd
        .ctr(&["tasks", "kill", "-s", "SIGKILL", "pod"])
        .await;
    soon(async {
        while containerd.ctr(&["tasks", "ls"]).await.contains("RUNNING") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(!containerd.fabricd.is_running());
    for id in ["db", "pod"] {
        let deleted = containerd.command(&["tasks", "delete", id]).await;
        let errors = String::from_utf8_lossy(&deleted.stderr);
        assert!(errors.contains("exit code 137"), "{errors}");
    }
    containerd
        .ctr(&["containers", "delete", "web", "db", "pod"])
        .await;
    assert_eq!(containerd.bundles(), Vec::<PathBuf>::new());

    let host = containerd.dir.path().join("host");
    std::fs::create_dir(&host).expect("directory");
    std::fs::write(host.join("conf"), "of the host").expect("write");
    let mount = |options: &str| {
        format!(
            "--mount=type=bind,src={},dst=/data,options={options}",
            host.display()
        )
    };
    let run = ["holds", "/data/conf", "of the host"];
    let mounted = mount("rbind:ro");
    let args = [
        &["run", "--rm", runtime, &mounted, IMAGE, "mounts"],
        &run[..],
    ]
    .concat();
    containerd.ctr(&args).await;
    // Refused by the shim, and reported by containerd with the shim's own words.
    let shared = mount("rbind:rshared");
    let args = [&["run", "--rm", runtime, &shared, IMAGE, "three"], &run[..]].concat();
    let refused = containerd.command(&args).await;
    assert!(!refused.status.success());
    let errors = String::from_utf8_lossy(&refused.stderr);
    assert!(errors.contains("the option 'rshared'"), "{errors}");
    containerd.process.kill().await.expect("stop containerd");
}
