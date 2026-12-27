//! A containerd of its own for a test, which runs containers through the shim with `ctr`.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::process::{Child, Command};

use super::task::soon;

/// A file or a symbolic link of an image.
pub struct Entry {
    pub path: String,
    pub data: Vec<u8>,
    pub link: Option<String>,
    pub owner: (u64, u64),
}

impl Entry {
    /// A program of root.
    pub fn file(path: &str, data: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            data: data.into(),
            link: None,
            owner: (0, 0),
        }
    }

    pub fn link(path: &str, target: &str) -> Self {
        Self {
            link: Some(target.into()),
            ..Self::file(path, "")
        }
    }
}

fn tar(entries: &[Entry]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_uid(entry.owner.0);
        header.set_gid(entry.owner.1);
        header.set_size(u64::try_from(entry.data.len()).expect("size"));
        if let Some(target) = &entry.link {
            header.set_entry_type(tar::EntryType::Symlink);
            tar.append_link(&mut header, &entry.path, target)
        } else {
            tar.append_data(&mut header, &entry.path, entry.data.as_slice())
        }
        .expect("append");
    }
    tar.into_inner().expect("tar")
}

/// An OCI image layout of the image `name` with one uncompressed layer, as a tar file `ctr images import` reads.
fn image(name: &str, entries: &[Entry]) -> Vec<u8> {
    let mut files = vec![Entry::file(
        "oci-layout",
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )];
    let mut blob = |media_type: &str, data: Vec<u8>| {
        let hex: String = Sha256::digest(&data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let descriptor = json!({
            "mediaType": media_type, "digest": format!("sha256:{hex}"), "size": data.len()
        });
        files.push(Entry::file(&format!("blobs/sha256/{hex}"), data));
        descriptor
    };
    let layer = blob("application/vnd.oci.image.layer.v1.tar", tar(entries));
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
    manifest["annotations"] = json!({"io.containerd.image.name": name});
    let index = json!({"schemaVersion": 2, "manifests": [manifest]});
    files.push(Entry::file("index.json", index.to_string()));
    tar(&files)
}

/// What the shim needs of its host.
pub struct Host<'a> {
    pub fabricd: &'a Path,
    pub kernel: &'a Path,
    pub guest_init: &'a Path,
}

pub struct Containerd {
    pub dir: tempfile::TempDir,
    pub process: Child,
}

impl Containerd {
    /// Start one that has `images`, each a name and its entries.
    pub async fn start(host: Host<'_>, images: &[(&str, &[Entry])]) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("config.toml"), "version = 2\n").expect("config");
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
            .env("FABRIC_DAEMON_SOCK", host.fabricd)
            .env("FABRIC_KERNEL_PATH", host.kernel)
            .env("FABRIC_GUEST_INIT_BIN", host.guest_init)
            .kill_on_drop(true)
            .spawn()
            .expect("start containerd");
        let containerd = Self { dir, process };
        soon(async {
            while !containerd.command(&["version"]).await.status.success() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        for (name, entries) in images {
            let tar = containerd.dir.path().join("image.tar");
            std::fs::write(&tar, image(name, entries)).expect("image");
            containerd
                .ctr(&["images", "import", &tar.display().to_string()])
                .await;
        }
        containerd
    }

    pub async fn command(&self, args: &[&str]) -> Output {
        let output = Command::new("ctr")
            .arg("--address")
            .arg(self.dir.path().join("containerd.sock"))
            .args(args)
            .output();
        soon(output).await.expect("run ctr")
    }

    /// Run `ctr`, which has to succeed, and return its standard output.
    pub async fn ctr(&self, args: &[&str]) -> String {
        let output = self.command(args).await;
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "ctr {args:?}: {errors}");
        String::from_utf8(output.stdout).expect("text")
    }

    pub fn mounts_below(&self) -> Vec<String> {
        std::fs::read_to_string("/proc/self/mountinfo")
            .expect("mountinfo")
            .lines()
            .filter(|line| line.contains(&self.dir.path().display().to_string()))
            .map(str::to_string)
            .collect()
    }

    pub fn bundles(&self) -> Vec<PathBuf> {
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
