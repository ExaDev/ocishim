//! Mounting a container's root filesystem on the host for long enough to read it.

use std::path::Path;

use super::proto::{Mount, Status};
use super::ttrpc::Code;
use crate::initramfs::Rootfs;

/// Read the root filesystem at `root`, on which `mounts` are mounted first and unmounted afterwards.
///
/// The microVM runs on a copy in its own memory, so the snapshot is not in use once this returns, and nothing the container writes reaches it.
pub fn read(root: &Path, mounts: &[Mount]) -> Result<Rootfs, Status> {
    if mounts.is_empty() {
        return Ok(Rootfs::from_dir(root)?);
    }
    let mounted = Mounted::new(root, mounts)?;
    let rootfs = Rootfs::from_dir(root);
    mounted.unmount()?;
    Ok(rootfs?)
}

/// Unmounts what is left when it is dropped.
struct Mounted<'a> {
    root: &'a Path,
    count: usize,
}

impl<'a> Mounted<'a> {
    fn new(root: &'a Path, mounts: &[Mount]) -> Result<Self, Status> {
        std::fs::create_dir_all(root)
            .map_err(|e| Status::new(Code::Unknown, format!("create '{}': {e}", root.display())))?;
        let mut mounted = Self { root, count: 0 };
        for mount in mounts {
            sys::mount(root, mount)?;
            mounted.count += 1;
        }
        Ok(mounted)
    }

    fn unmount(mut self) -> Result<(), Status> {
        while self.count > 0 {
            sys::unmount(self.root).map_err(|e| {
                Status::new(
                    Code::Unknown,
                    format!("unmount '{}': {e}", self.root.display()),
                )
            })?;
            self.count -= 1;
        }
        Ok(())
    }
}

impl Drop for Mounted<'_> {
    fn drop(&mut self) {
        for _ in 0..self.count {
            let _ = sys::unmount(self.root);
        }
    }
}

/// Unmount everything a shim that died may have left mounted at `root`.
pub fn clean_up(root: &Path) -> std::io::Result<()> {
    sys::unmount_all(root)
}

#[cfg(target_os = "linux")]
mod sys {
    use std::ffi::CString;
    use std::path::Path;

    use rustix::io::Errno;
    use rustix::mount::{MountFlags, UnmountFlags};

    use super::{Code, Mount, Status};

    /// Mount options that are flags of the system call; the rest are data for the filesystem. `Some(true)` sets a flag, `Some(false)` clears it.
    fn flag(option: &str) -> Option<(MountFlags, bool)> {
        Some(match option {
            "ro" => (MountFlags::RDONLY, true),
            "rw" => (MountFlags::RDONLY, false),
            "bind" => (MountFlags::BIND, true),
            "rbind" => (MountFlags::BIND.union(MountFlags::REC), true),
            "nosuid" => (MountFlags::NOSUID, true),
            "suid" => (MountFlags::NOSUID, false),
            "nodev" => (MountFlags::NODEV, true),
            "dev" => (MountFlags::NODEV, false),
            "noexec" => (MountFlags::NOEXEC, true),
            "exec" => (MountFlags::NOEXEC, false),
            "noatime" => (MountFlags::NOATIME, true),
            "relatime" => (MountFlags::RELATIME, true),
            _ => return None,
        })
    }

    pub fn mount(root: &Path, mount: &Mount) -> Result<(), Status> {
        if !mount.target.is_empty() {
            return Err(Status::new(
                Code::Unimplemented,
                format!(
                    "a root filesystem mount below the root, at '{}'",
                    mount.target
                ),
            ));
        }
        let mut flags = MountFlags::empty();
        let mut data = Vec::new();
        for option in &mount.options {
            match flag(option) {
                Some((bits, on)) => flags.set(bits, on),
                None => data.push(option.as_str()),
            }
        }
        let data = data.join(",");
        // The kernel reads one page of data and ignores the rest, or fails without saying why.
        let page = rustix::param::page_size();
        if data.len() >= page {
            return Err(Status::new(
                Code::Unimplemented,
                format!(
                    "{} bytes of mount options, over the kernel's {page}",
                    data.len()
                ),
            ));
        }
        let data = CString::new(data)
            .map_err(|e| Status::new(Code::InvalidArgument, format!("mount options: {e}")))?;
        rustix::mount::mount(
            mount.source.as_str(),
            root,
            mount.r#type.as_str(),
            flags,
            data.as_c_str(),
        )
        .map_err(|e| {
            Status::new(
                Code::Unknown,
                format!("mount {} on '{}': {e}", mount.r#type, root.display()),
            )
        })
    }

    pub fn unmount(root: &Path) -> std::io::Result<()> {
        Ok(rustix::mount::unmount(root, UnmountFlags::NOFOLLOW)?)
    }

    pub fn unmount_all(root: &Path) -> std::io::Result<()> {
        loop {
            match rustix::mount::unmount(root, UnmountFlags::NOFOLLOW | UnmountFlags::DETACH) {
                Ok(()) => {}
                // Not a mount point, or not there at all, or no right to unmount, without which nothing could have been mounted either.
                Err(Errno::INVAL | Errno::NOENT | Errno::PERM) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// containerd gives a runtime mounts on Linux; elsewhere a root filesystem has to be a plain directory.
#[cfg(not(target_os = "linux"))]
mod sys {
    use std::path::Path;

    use super::{Code, Mount, Status};

    pub fn mount(_: &Path, mount: &Mount) -> Result<(), Status> {
        Err(Status::new(
            Code::Unimplemented,
            format!("a {} mount needs a Linux host", mount.r#type),
        ))
    }

    pub fn unmount(_: &Path) -> std::io::Result<()> {
        Ok(())
    }

    pub fn unmount_all(_: &Path) -> std::io::Result<()> {
        Ok(())
    }
}
