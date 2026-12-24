//! The directory of the host that the microVM of a pod has as `/workspace`. The files of the pod's containers go through it, since they are created while the microVM runs.

use std::io::ErrorKind;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use super::proto::Status;
use super::ttrpc::Code;
use crate::initramfs::Rootfs;

/// Where the guest agent mounts the directory.
const GUEST_DIR: &str = "/workspace";

/// A directory with one subdirectory for each container of a pod, named after it.
#[derive(Debug)]
pub struct Share {
    dir: PathBuf,
    /// The directory around it, which only this user may enter: containers can leave set-user-ID programs in theirs, and those must not be within reach of the host's other users.
    private: PathBuf,
}

/// Where the files of `container` are in the guest.
pub fn guest_root(container: &str) -> String {
    format!("{GUEST_DIR}/{container}")
}

impl Share {
    /// Make the directory for the pod whose sandbox has the bundle `sandbox`. containerd removes it together with the bundle.
    pub fn new(sandbox: &Path) -> Result<Self, Status> {
        // Where containerd keeps what belongs to the sandbox on disk. The bundle itself is usually in memory.
        let private = sandbox.join("work/fabric");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&private)
            .map_err(|e| failed("create", &private, &e))?;
        let dir = private.join("pod");
        std::fs::create_dir(&dir).map_err(|e| failed("create", &dir, &e))?;
        Ok(Self { dir, private })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Give the microVM a copy of a container's files, which the container may change without reaching its snapshot.
    pub fn add(&self, container: &str, rootfs: &Rootfs) -> Result<(), Status> {
        // Written out of the guest's reach, since it could put a symbolic link where a file is about to be written.
        let staging = self.private.join(format!("new-{container}"));
        let target = self.dir.join(container);
        let added = rootfs
            .write_to(&staging)
            .map_err(Status::from)
            .and_then(|()| {
                std::fs::rename(&staging, &target).map_err(|e| failed("create", &target, &e))
            });
        if added.is_err() {
            remove(&staging)?;
        }
        added
    }

    /// Remove a container's files, unless they have gone with the pod.
    pub fn remove(&self, container: &str) -> Result<(), Status> {
        remove(&self.dir.join(container))
    }
}

fn failed(what: &str, path: &Path, e: &std::io::Error) -> Status {
    Status::new(Code::Unknown, format!("{what} '{}': {e}", path.display()))
}

fn remove(dir: &Path) -> Result<(), Status> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(failed("remove", dir, &e)),
        _ => Ok(()),
    }
}
