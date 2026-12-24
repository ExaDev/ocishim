//! Pure-Rust OCI tar.gz layer extractor -> deterministic `cpio` `newc` initramfs builder,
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
enum FsEntry {
    Dir { mode: u32 },
    File { mode: u32, data: Vec<u8> },
    Symlink { mode: u32, target: Vec<u8> },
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
            .or_insert(FsEntry::Dir { mode: 0o755 });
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

        match kind {
            EntryType::Directory => {
                ensure_parent_dirs(tree, &rel);
                tree.insert(rel, FsEntry::Dir { mode: header_mode });
            }
            EntryType::Regular | EntryType::GNUSparse | EntryType::Continuous => {
                let mut data = Vec::new();
                entry.read_to_end(&mut data).map_err(|e| {
                    FabricError::InvalidState(format!("read tar file '{rel}': {e}"))
                })?;
                ensure_parent_dirs(tree, &rel);
                tree.insert(
                    rel,
                    FsEntry::File {
                        mode: header_mode,
                        data,
                    },
                );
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
                        FsEntry::Symlink {
                            mode: header_mode.max(0o777),
                            target,
                        },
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

fn write_cpio_entry(out: &mut Vec<u8>, ino: u32, name: &str, mode: u32, nlink: u32, data: &[u8]) {
    let name_bytes = name.as_bytes();
    let namesize = name_bytes.len() + 1;
    let filesize = data.len();
    let header = format!(
        "{magic}{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}{mtime:08x}{filesize:08x}{devmajor:08x}{devminor:08x}{rdevmajor:08x}{rdevminor:08x}{namesize:08x}{check:08x}",
        magic = std::str::from_utf8(CPIO_MAGIC).unwrap_or("070701"),
        ino = ino,
        mode = mode,
        uid = 0u32,
        gid = 0u32,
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

/// Build a deterministic `cpio` `newc` initramfs image from ordered OCI layer blobs (tar or
/// tar.gz), embedding `guest_init_bin` at `/init` and any `run_spec` at [`GUEST_RUN_SPEC_PATH`].
pub fn build_oci_initramfs(
    layer_blobs: &[Vec<u8>],
    guest_init_bin: &[u8],
    run_spec: Option<&GuestRunSpec>,
) -> FabricResult<Vec<u8>> {
    if guest_init_bin.is_empty() {
        return Err(FabricError::InvalidState(
            "guest init binary is empty".into(),
        ));
    }
    let mut tree: BTreeMap<String, FsEntry> = BTreeMap::new();
    for layer in layer_blobs {
        apply_oci_layer(&mut tree, layer)?;
    }

    // Standard mountpoint directories required by Linux PID 1.
    for d in ["proc", "sys", "dev", "tmp", "run", "fabric"] {
        tree.entry(d.to_string())
            .or_insert(FsEntry::Dir { mode: 0o755 });
    }
    // Embed guest PID 1 at /init (overwrite any image /init).
    tree.insert(
        "init".to_string(),
        FsEntry::File {
            mode: 0o755,
            data: guest_init_bin.to_vec(),
        },
    );
    if let Some(run_spec) = run_spec {
        let spec_rel = normalize_rel_path(GUEST_RUN_SPEC_PATH)
            .ok_or_else(|| FabricError::InvalidState("invalid GUEST_RUN_SPEC_PATH".into()))?;
        ensure_parent_dirs(&mut tree, &spec_rel);
        let spec_json = serde_json::to_vec(run_spec)
            .map_err(|e| FabricError::InvalidState(format!("serialize GuestRunSpec: {e}")))?;
        tree.insert(
            spec_rel,
            FsEntry::File {
                mode: 0o644,
                data: spec_json,
            },
        );
    }

    let mut out = Vec::new();
    let mut ino = 1u32;
    for (name, entry) in &tree {
        match entry {
            FsEntry::Dir { mode } => {
                write_cpio_entry(&mut out, ino, name, S_IFDIR | (*mode & !S_IFMT), 2, &[]);
            }
            FsEntry::File { mode, data } => {
                write_cpio_entry(&mut out, ino, name, S_IFREG | (*mode & !S_IFMT), 1, data);
            }
            FsEntry::Symlink { mode, target } => {
                write_cpio_entry(&mut out, ino, name, S_IFLNK | (*mode & !S_IFMT), 1, target);
            }
        }
        ino = ino.saturating_add(1);
    }
    write_cpio_entry(&mut out, 0, "TRAILER!!!", 0, 1, &[]);
    Ok(out)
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

    #[test]
    fn decodes_framed_guest_serial_output() {
        let log = "booting\r\nFABRIC_GUEST_INIT_READY\r\nFABRIC_STDOUT:68656c6c6f0a\r\n[0.1] FABRIC_STDERR:6572720a\r\nFABRIC_EXIT:0\r\n";
        let out = decode_guest_run_serial(log);
        assert_eq!(out.stdout, b"hello\n");
        assert_eq!(out.stderr, b"err\n");
        assert_eq!(out.exit_code, Some(0));
    }
}
