//! Pure-Rust root filesystem reader (OCI tar.gz layers, or a directory) -> deterministic `cpio` `newc` initramfs builder,
//! plus serial log framing decoder for `fabric-guest-init`'s `FABRIC_STDOUT:` / `FABRIC_STDERR:`
//! / `FABRIC_EXIT:` lines.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use fabric_schema::runtime::{
    GuestRunSpec, GUEST_RUN_EXIT_PREFIX, GUEST_RUN_SPEC_PATH, GUEST_RUN_STDERR_PREFIX,
    GUEST_RUN_STDOUT_PREFIX,
};
use fabric_traits::{FabricError, FabricResult};
use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

const CPIO_MAGIC: &[u8; 6] = b"070701";
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

#[derive(Debug, Clone)]
struct FsEntry {
    mode: u32,
    uid: u32,
    gid: u32,
    node: FsNode,
}

impl FsEntry {
    fn of_root(mode: u32, node: FsNode) -> Self {
        Self {
            mode,
            uid: 0,
            gid: 0,
            node,
        }
    }
}

#[derive(Debug, Clone)]
enum FsNode {
    Dir,
    File(Vec<u8>),
    /// The path the link holds.
    Symlink(Vec<u8>),
}

/// Decoded output captured from a guest microVM serial console after running a [`GuestRunSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestRunOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
}

/// Normalize a tar/initramfs entry path into a clean relative path without leading `./` or `/`.
/// Returns `None` for root (`.`, `./`, `/`, empty) or paths attempting `..` traversal.
fn normalize_rel_path(raw: &str) -> Option<String> {
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn ensure_parent_dirs(tree: &mut BTreeMap<String, FsEntry>, rel_path: &str) {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return;
    }
    let mut cur = String::new();
    for seg in &parts[..parts.len() - 1] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        tree.entry(cur.clone())
            .or_insert(FsEntry::of_root(0o755, FsNode::Dir));
    }
}

fn remove_path_and_children(tree: &mut BTreeMap<String, FsEntry>, rel_path: &str) {
    let prefix = format!("{rel_path}/");
    tree.retain(|k, _| k != rel_path && !k.starts_with(&prefix));
}

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn apply_oci_layer(tree: &mut BTreeMap<String, FsEntry>, layer_bytes: &[u8]) -> FabricResult<()> {
    let reader: Box<dyn Read> = if is_gzip(layer_bytes) {
        Box::new(GzDecoder::new(Cursor::new(layer_bytes)))
    } else {
        Box::new(Cursor::new(layer_bytes))
    };
    let mut archive = Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| FabricError::InvalidState(format!("read OCI layer tar entries: {e}")))?;

    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| FabricError::InvalidState(format!("read OCI layer tar entry: {e}")))?;
        let path = entry
            .path()
            .map_err(|e| FabricError::InvalidState(format!("read OCI tar entry path: {e}")))?
            .to_string_lossy()
            .into_owned();
        let Some(rel) = normalize_rel_path(&path) else {
            continue;
        };

        let (dir_part, base_name) = match rel.rsplit_once('/') {
            Some((d, b)) => (Some(d), b),
            None => (None, rel.as_str()),
        };

        // Handle OCI whiteouts before extracting regular content.
        if base_name == ".wh..wh..opq" {
            match dir_part {
                Some(d) => {
                    let prefix = format!("{d}/");
                    tree.retain(|k, _| !k.starts_with(&prefix));
                }
                None => tree.clear(),
            }
            continue;
        }
        if let Some(target_name) = base_name.strip_prefix(".wh.") {
            let target_rel = match dir_part {
                Some(d) => format!("{d}/{target_name}"),
                None => target_name.to_string(),
            };
            remove_path_and_children(tree, &target_rel);
            continue;
        }

        let header_mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
        let kind = entry.header().entry_type();
        let numeric = entry.header().as_old();
        let owner = |what: &str, field: &[u8], id: std::io::Result<u64>| {
            // An empty number is 0 to other runtimes and an error to the `tar` crate.
            if field.iter().all(|byte| matches!(byte, 0 | b' ')) {
                return Ok(0);
            }
            id.ok()
                .and_then(|id| u32::try_from(id).ok())
                .ok_or_else(|| {
                    FabricError::InvalidState(format!(
                        "'{rel}' in an OCI layer has no valid {what}"
                    ))
                })
        };
        let uid = owner("uid", &numeric.uid, entry.header().uid())?;
        let gid = owner("gid", &numeric.gid, entry.header().gid())?;
        let entry_of = |mode: u32, node: FsNode| FsEntry {
            mode,
            uid,
            gid,
            node,
        };

        match kind {
            EntryType::Directory => {
                ensure_parent_dirs(tree, &rel);
                tree.insert(rel, entry_of(header_mode, FsNode::Dir));
            }
            EntryType::Regular | EntryType::GNUSparse | EntryType::Continuous => {
                let mut data = Vec::new();
                entry.read_to_end(&mut data).map_err(|e| {
                    FabricError::InvalidState(format!("read tar file '{rel}': {e}"))
                })?;
                ensure_parent_dirs(tree, &rel);
                tree.insert(rel, entry_of(header_mode, FsNode::File(data)));
            }
            EntryType::Symlink => {
                if let Some(link) = entry
                    .link_name()
                    .map_err(|e| FabricError::InvalidState(format!("read symlink '{rel}': {e}")))?
                {
                    let target = link.to_string_lossy().into_owned().into_bytes();
                    ensure_parent_dirs(tree, &rel);
                    tree.insert(
                        rel,
                        entry_of(header_mode.max(0o777), FsNode::Symlink(target)),
                    );
                }
            }
            EntryType::Link => {
                if let Some(link) = entry
                    .link_name()
                    .map_err(|e| FabricError::InvalidState(format!("read hardlink '{rel}': {e}")))?
                {
                    let target_str = link.to_string_lossy();
                    if let Some(target_rel) = normalize_rel_path(&target_str) {
                        if let Some(existing) = tree.get(&target_rel).cloned() {
                            ensure_parent_dirs(tree, &rel);
                            tree.insert(rel, existing);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn pad4(buf: &mut Vec<u8>) {
    let rem = buf.len() % 4;
    if rem != 0 {
        buf.resize(buf.len() + (4 - rem), 0);
    }
}

/// Write one entry. `mode` includes the file type.
fn write_cpio_entry(
    out: &mut Vec<u8>,
    ino: u32,
    name: &str,
    mode: u32,
    (uid, gid): (u32, u32),
    nlink: u32,
    data: &[u8],
) {
    let name_bytes = name.as_bytes();
    let namesize = name_bytes.len() + 1;
    let filesize = data.len();
    let header = format!(
        "{magic}{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}{mtime:08x}{filesize:08x}{devmajor:08x}{devminor:08x}{rdevmajor:08x}{rdevminor:08x}{namesize:08x}{check:08x}",
        magic = std::str::from_utf8(CPIO_MAGIC).unwrap_or("070701"),
        ino = ino,
        mode = mode,
        uid = uid,
        gid = gid,
        nlink = nlink,
        mtime = 0u32,
        filesize = filesize,
        devmajor = 0u32,
        devminor = 0u32,
        rdevmajor = 0u32,
        rdevminor = 0u32,
        namesize = namesize,
        check = 0u32,
    );
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name_bytes);
    out.push(0);
    pad4(out);
    out.extend_from_slice(data);
    pad4(out);
}

/// A container's root filesystem, held in memory.
#[derive(Debug, Clone, Default)]
pub struct Rootfs(BTreeMap<String, FsEntry>);

impl Rootfs {
    /// Apply ordered OCI layer blobs (tar or tar.gz).
    pub fn from_layers(layer_blobs: &[Vec<u8>]) -> FabricResult<Self> {
        let mut tree = BTreeMap::new();
        for layer in layer_blobs {
            apply_oci_layer(&mut tree, layer)?;
        }
        Ok(Self(tree))
    }

    /// Read the tree under `dir`, following no symbolic links in it.
    ///
    /// Devices, FIFOs and sockets are left out, as [`Self::from_layers`] leaves them out: the guest makes its own `/dev`.
    #[cfg(unix)]
    pub fn from_dir(dir: &std::path::Path) -> FabricResult<Self> {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let failed = |what: &str, path: &std::path::Path, e: std::io::Error| {
            FabricError::Transport(format!("{what} '{}': {e}", path.display()))
        };
        let mut tree = BTreeMap::new();
        let mut pending = vec![(dir.to_path_buf(), String::new())];
        while let Some((dir, prefix)) = pending.pop() {
            for entry in std::fs::read_dir(&dir).map_err(|e| failed("read directory", &dir, e))? {
                let entry = entry.map_err(|e| failed("read directory", &dir, e))?;
                let path = entry.path();
                let name = entry.file_name().into_string().map_err(|_| {
                    FabricError::Unsupported(format!("the name '{}' is not UTF-8", path.display()))
                })?;
                let name = format!("{prefix}{name}");
                let metadata = entry.metadata().map_err(|e| failed("stat", &path, e))?;
                let mode = metadata.permissions().mode() & 0o7777;
                let entry_of = |node: FsNode| FsEntry {
                    mode,
                    uid: metadata.uid(),
                    gid: metadata.gid(),
                    node,
                };
                if metadata.is_dir() {
                    pending.push((path, format!("{name}/")));
                    tree.insert(name, entry_of(FsNode::Dir));
                } else if metadata.is_symlink() {
                    let target = std::fs::read_link(&path)
                        .map_err(|e| failed("read link", &path, e))?
                        .into_os_string()
                        .into_vec();
                    tree.insert(name, entry_of(FsNode::Symlink(target)));
                } else if metadata.is_file() {
                    let data = std::fs::read(&path).map_err(|e| failed("read", &path, e))?;
                    tree.insert(name, entry_of(FsNode::File(data)));
                }
            }
        }
        Ok(Self(tree))
    }

    /// Write the tree to `dir`, a directory that must not exist yet, with the owner and mode of each file.
    ///
    /// Giving a file to another user needs the rights of root.
    #[cfg(unix)]
    pub fn write_to(&self, dir: &std::path::Path) -> FabricResult<()> {
        use std::ffi::OsStr;
        use std::io::Write;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{lchown, symlink, DirBuilderExt, MetadataExt, PermissionsExt};

        let failed = |path: &std::path::Path, e: std::io::Error| {
            FabricError::Transport(format!("write '{}': {e}", path.display()))
        };
        let set_mode = |path: &std::path::Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .map_err(|e| failed(path, e))
        };
        // Closed to everyone else until the files have their own modes.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| failed(dir, e))?;
        let Self(tree) = self;
        for (name, entry) in tree {
            // A path through a symbolic link of the image could lead out of `dir`.
            if let Some((parent, _)) = name.rsplit_once('/') {
                if !matches!(tree.get(parent), Some(parent) if matches!(parent.node, FsNode::Dir)) {
                    return Err(FabricError::InvalidState(format!(
                        "'{name}' is not in a directory"
                    )));
                }
            }
            let path = dir.join(name);
            match &entry.node {
                FsNode::Dir => std::fs::create_dir(&path),
                FsNode::File(data) => {
                    std::fs::File::create_new(&path).and_then(|mut file| file.write_all(data))
                }
                FsNode::Symlink(target) => symlink(OsStr::from_bytes(target), &path),
            }
            .map_err(|e| failed(&path, e))?;
            let made = std::fs::symlink_metadata(&path).map_err(|e| failed(&path, e))?;
            if (made.uid(), made.gid()) != (entry.uid, entry.gid) {
                lchown(&path, Some(entry.uid), Some(entry.gid)).map_err(|e| failed(&path, e))?;
            }
        }
        // After the owners, since a change of owner clears the set-user-ID bit, and from the inside out, since a mode can close a directory.
        for (name, entry) in tree.iter().rev() {
            if !matches!(entry.node, FsNode::Symlink(_)) {
                set_mode(&dir.join(name), entry.mode)?;
            }
        }
        set_mode(dir, 0o755)
    }

    /// Build a deterministic `cpio` `newc` initramfs image, embedding `guest_init_bin` at `/init` and any `run_spec` at [`GUEST_RUN_SPEC_PATH`].
    pub fn into_initramfs(
        self,
        guest_init_bin: &[u8],
        run_spec: Option<&GuestRunSpec>,
    ) -> FabricResult<Vec<u8>> {
        if guest_init_bin.is_empty() {
            return Err(FabricError::InvalidState(
                "guest init binary is empty".into(),
            ));
        }
        let Self(mut tree) = self;

        // Standard mountpoint directories required by Linux PID 1.
        for d in ["proc", "sys", "dev", "tmp", "run", "fabric"] {
            tree.entry(d.to_string())
                .or_insert(FsEntry::of_root(0o755, FsNode::Dir));
        }
        // Embed guest PID 1 at /init (overwrite any image /init).
        tree.insert(
            "init".to_string(),
            FsEntry::of_root(0o755, FsNode::File(guest_init_bin.to_vec())),
        );
        if let Some(run_spec) = run_spec {
            let spec_rel = normalize_rel_path(GUEST_RUN_SPEC_PATH)
                .ok_or_else(|| FabricError::InvalidState("invalid GUEST_RUN_SPEC_PATH".into()))?;
            ensure_parent_dirs(&mut tree, &spec_rel);
            let spec_json = serde_json::to_vec(run_spec)
                .map_err(|e| FabricError::InvalidState(format!("serialize GuestRunSpec: {e}")))?;
            tree.insert(spec_rel, FsEntry::of_root(0o644, FsNode::File(spec_json)));
        }

        let mut out = Vec::new();
        let mut ino = 1u32;
        for (name, entry) in &tree {
            let (file_type, nlink, data): (u32, u32, &[u8]) = match &entry.node {
                FsNode::Dir => (S_IFDIR, 2, &[]),
                FsNode::File(data) => {
                    if u32::try_from(data.len()).is_err() {
                        return Err(FabricError::Unsupported(format!(
                            "'{name}' is larger than an initramfs entry can be"
                        )));
                    }
                    (S_IFREG, 1, data.as_slice())
                }
                FsNode::Symlink(target) => (S_IFLNK, 1, target.as_slice()),
            };
            let mode = file_type | (entry.mode & !S_IFMT);
            let owner = (entry.uid, entry.gid);
            write_cpio_entry(&mut out, ino, name, mode, owner, nlink, data);
            ino = ino.saturating_add(1);
        }
        write_cpio_entry(&mut out, 0, "TRAILER!!!", 0, (0, 0), 1, &[]);
        Ok(out)
    }
}

/// [`Rootfs::from_layers`] and [`Rootfs::into_initramfs`] in one step.
pub fn build_oci_initramfs(
    layer_blobs: &[Vec<u8>],
    guest_init_bin: &[u8],
    run_spec: Option<&GuestRunSpec>,
) -> FabricResult<Vec<u8>> {
    Rootfs::from_layers(layer_blobs)?.into_initramfs(guest_init_bin, run_spec)
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let s = hex.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in 0..bytes.len() / 2 {
        let hi = (bytes[2 * i] as char).to_digit(16)? as u8;
        let lo = (bytes[2 * i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Decode `FABRIC_STDOUT:`, `FABRIC_STDERR:`, and `FABRIC_EXIT:` lines emitted by
/// `fabric-guest-init` from a captured microVM serial console log.
pub fn decode_guest_run_serial(serial: &str) -> GuestRunOutput {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = None;
    for raw_line in serial.lines() {
        let line = raw_line.trim_end_matches('\r');
        // Kernel printk prefixes or console banners may precede the marker on serial lines.
        if let Some(pos) = line.find(GUEST_RUN_STDOUT_PREFIX) {
            let hex = &line[pos + GUEST_RUN_STDOUT_PREFIX.len()..];
            if let Some(bytes) = decode_hex_bytes(hex) {
                stdout.extend_from_slice(&bytes);
            }
        } else if let Some(pos) = line.find(GUEST_RUN_STDERR_PREFIX) {
            let hex = &line[pos + GUEST_RUN_STDERR_PREFIX.len()..];
            if let Some(bytes) = decode_hex_bytes(hex) {
                stderr.extend_from_slice(&bytes);
            }
        } else if let Some(pos) = line.find(GUEST_RUN_EXIT_PREFIX) {
            let raw = line[pos + GUEST_RUN_EXIT_PREFIX.len()..].trim();
            if let Ok(code) = raw.parse::<i32>() {
                exit_code = Some(code);
            }
        }
    }
    GuestRunOutput {
        stdout,
        stderr,
        exit_code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tar::{Builder, Header};

    type TarFixtureEntry<'a> = (&'a str, EntryType, u32, &'a [u8], Option<&'a str>);

    fn make_tar_gz(entries: &[TarFixtureEntry<'_>]) -> Vec<u8> {
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(enc);
        for (path, kind, mode, data, link) in entries {
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(*kind);
            hdr.set_mode(*mode);
            hdr.set_size(if *kind == EntryType::Regular {
                data.len() as u64
            } else {
                0
            });
            hdr.set_cksum();
            match kind {
                EntryType::Symlink | EntryType::Link => {
                    builder
                        .append_link(&mut hdr, *path, link.unwrap_or(""))
                        .unwrap();
                }
                _ => {
                    builder.append_data(&mut hdr, *path, *data).unwrap();
                }
            }
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn builds_initramfs_with_whiteouts_symlinks_init_and_run_spec() {
        let layer1 = make_tar_gz(&[
            ("bin", EntryType::Directory, 0o755, &[], None),
            ("bin/busybox", EntryType::Regular, 0o755, b"BB", None),
            ("bin/echo", EntryType::Symlink, 0o777, &[], Some("busybox")),
            ("etc/old", EntryType::Regular, 0o644, b"old", None),
        ]);
        let layer2 = make_tar_gz(&[
            ("etc/.wh.old", EntryType::Regular, 0o644, &[], None),
            ("etc/new", EntryType::Regular, 0o644, b"new", None),
        ]);
        let spec = GuestRunSpec {
            argv: vec!["/bin/echo".into(), "hello".into()],
            env: vec![("PATH".into(), "/bin".into())],
            cwd: "/".into(),
        };
        let cpio = build_oci_initramfs(&[layer1, layer2], b"\x7fELFinit", Some(&spec)).unwrap();
        assert!(cpio.starts_with(b"070701"));
        assert!(cpio
            .windows(b"TRAILER!!!\0".len())
            .any(|w| w == b"TRAILER!!!\0"));
        assert!(cpio
            .windows(b"fabric/run.json\0".len())
            .any(|w| w == b"fabric/run.json\0"));
        assert!(cpio.windows(b"init\0".len()).any(|w| w == b"init\0"));
        assert!(cpio
            .windows(b"\x7fELFinit".len())
            .any(|w| w == b"\x7fELFinit"));
        assert!(!cpio.windows(b"etc/old\0".len()).any(|w| w == b"etc/old\0"));
        assert!(cpio.windows(b"etc/new\0".len()).any(|w| w == b"etc/new\0"));
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_and_a_layer_with_the_same_files_make_the_same_initramfs() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("rootfs");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(root.join("bin/tool"), b"tool").unwrap();
        // Links lead out of the tree and round in a circle, so following either would fail or change the result.
        symlink("/etc/hostname", root.join("bin/outside")).unwrap();
        symlink("..", root.join("bin/up")).unwrap();
        for (path, mode) in [("bin", 0o755), ("bin/tool", 0o4755)] {
            let permissions = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(root.join(path), permissions).unwrap();
        }
        let link_mode = std::fs::symlink_metadata(root.join("bin/up"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        let mut from_dir = Rootfs::from_dir(&root).unwrap();
        let owner = std::fs::metadata(&root).unwrap();
        for entry in from_dir.0.values_mut() {
            // The layer below belongs to root, and what a test may create belongs to its user.
            assert_eq!((entry.uid, entry.gid), (owner.uid(), owner.gid()));
            (entry.uid, entry.gid) = (0, 0);
            // A symbolic link's own mode means nothing and differs between hosts.
            if let FsNode::Symlink(_) = entry.node {
                assert_eq!(entry.mode, link_mode);
                entry.mode = 0o777;
            }
        }
        let layer = make_tar_gz(&[
            ("bin", EntryType::Directory, 0o755, &[], None),
            ("bin/tool", EntryType::Regular, 0o4755, b"tool", None),
            (
                "bin/outside",
                EntryType::Symlink,
                0o777,
                &[],
                Some("/etc/hostname"),
            ),
            ("bin/up", EntryType::Symlink, 0o777, &[], Some("..")),
        ]);
        assert_eq!(
            from_dir.into_initramfs(b"init", None).unwrap(),
            build_oci_initramfs(&[layer], b"init", None).unwrap()
        );
    }

    /// `newc` has the user and group in hexadecimal after the inode number and the mode.
    #[test]
    fn a_file_keeps_its_owner() {
        let mut header = Header::new_gnu();
        header.set_mode(0o700);
        header.set_uid(1000);
        header.set_gid(1001);
        header.set_size(0);
        let mut layer = Builder::new(Vec::new());
        layer
            .append_data(&mut header, "home", std::io::empty())
            .unwrap();
        let cpio = build_oci_initramfs(&[layer.into_inner().unwrap()], b"init", None).unwrap();
        let name = cpio.windows(5).position(|w| w == b"home\0").unwrap();
        let fields = &cpio[name - 110 + 6..name];
        assert_eq!(&fields[8..32], b"000081c0000003e8000003e9");
        let init = cpio.windows(5).position(|w| w == b"init\0").unwrap();
        assert_eq!(&cpio[init - 110 + 22..init - 110 + 38], b"0000000000000000");
    }

    #[test]
    fn an_owner_that_is_no_number_is_refused() {
        let mut header = Header::new_gnu();
        header.set_size(0);
        header.as_old_mut().uid = *b"nobody\0\0";
        let mut layer = Builder::new(Vec::new());
        layer
            .append_data(&mut header, "home", std::io::empty())
            .unwrap();
        let refused = Rootfs::from_layers(&[layer.into_inner().unwrap()]);
        assert!(matches!(refused, Err(FabricError::InvalidState(_))));
    }

    #[cfg(unix)]
    #[test]
    fn a_tree_written_to_a_directory_reads_back_the_same() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("rootfs");
        std::fs::create_dir_all(root.join("closed/inner")).unwrap();
        std::fs::write(root.join("closed/inner/tool"), b"tool").unwrap();
        symlink("/etc/hostname", root.join("closed/outside")).unwrap();
        for (path, mode) in [
            ("closed/inner/tool", 0o4755),
            ("closed/inner", 0o555),
            ("closed", 0o700),
        ] {
            let permissions = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(root.join(path), permissions).unwrap();
        }
        let copy = dir.path().join("copy");
        let tree = Rootfs::from_dir(&root).unwrap();
        tree.write_to(&copy).unwrap();
        let read = Rootfs::from_dir(&copy).unwrap();
        assert_eq!(
            read.into_initramfs(b"init", None).unwrap(),
            tree.clone().into_initramfs(b"init", None).unwrap()
        );
        assert!(tree.write_to(&copy).is_err(), "the directory exists");
        for root in [&root, &copy] {
            // Only root could remove what is in it otherwise.
            let permissions = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(root.join("closed/inner"), permissions).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn no_file_is_written_through_a_link_of_the_image() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let link = outside.to_str().unwrap();
        let layer = make_tar_gz(&[
            ("way", EntryType::Symlink, 0o777, &[], Some(link)),
            ("way/out", EntryType::Regular, 0o644, b"out", None),
        ]);
        let tree = Rootfs::from_layers(&[layer]).unwrap();
        assert!(tree.write_to(&dir.path().join("copy")).is_err());
        assert!(!outside.join("out").exists());
    }

    #[test]
    fn decodes_framed_guest_serial_output() {
        let log = "booting\r\nFABRIC_GUEST_INIT_READY\r\nFABRIC_STDOUT:68656c6c6f0a\r\n[0.1] FABRIC_STDERR:6572720a\r\nFABRIC_EXIT:0\r\n";
        let out = decode_guest_run_serial(log);
        assert_eq!(out.stdout, b"hello\n");
        assert_eq!(out.stderr, b"err\n");
        assert_eq!(out.exit_code, Some(0));
    }
}
