//! Treat the unpacker's entire output tree as untrusted, including ownership.
//! Copy /app/** into a fresh, launcher-owned rootfs without reusing inodes,
//! rejecting special files and escaping symlinks, and verifying the pinned entry.
use super::CODE_LIMIT;
use anyhow::{Context, Result, ensure};
use rustix::fs::{self as unix, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags};
use std::{
    collections::BTreeSet,
    fs::{self, File, Permissions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
};

const ALIASES: [&str; 4] = ["bin", "sbin", "lib", "lib64"];
const MAX_APP_ENTRIES: usize = 65536;
const MAX_APP_DEPTH: usize = 64;

fn relative_link_stays_in_app(target: &str, depth: usize) -> bool {
    if target.is_empty() || target.starts_with('/') {
        return false;
    }
    let mut cur = depth;
    for part in Path::new(target).components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(_) => cur = cur.saturating_add(1),
            std::path::Component::ParentDir => {
                if cur == 0 {
                    return false;
                }
                cur -= 1;
            }
            _ => return false,
        }
    }
    true
}

fn copy_app_dir(
    src_dir: &File,
    dst_dir: &Path,
    owner: u32,
    depth: usize,
    skip_entry: Option<&str>,
    entries: &mut usize,
    total_bytes: &mut u64,
) -> Result<()> {
    ensure!(depth <= MAX_APP_DEPTH, "Guest /app tree too deep");
    let mut names = Vec::new();
    for item in Dir::read_from(src_dir)? {
        let item = item?;
        let name = item
            .file_name()
            .to_str()
            .context("non-UTF-8 Guest /app entry")?;
        if matches!(name, "." | "..") {
            continue;
        }
        if depth == 0 && skip_entry == Some(name) {
            continue;
        }
        *entries = entries
            .checked_add(1)
            .filter(|n| *n <= MAX_APP_ENTRIES)
            .context("too many Guest /app entries")?;
        names.push(name.to_owned());
    }
    names.sort();
    for name in names {
        let stat = unix::statat(src_dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
        let dst = dst_dir.join(&name);
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                ensure!(stat.st_uid == owner, "untrusted Guest /app directory owner");
                let child = directory(src_dir, &name)?;
                fs::create_dir(&dst)?;
                copy_app_dir(
                    &child,
                    &dst,
                    owner,
                    depth + 1,
                    None,
                    entries,
                    total_bytes,
                )?;
                fs::set_permissions(&dst, Permissions::from_mode(0o755))?;
                File::open(&dst)?.sync_all()?;
            }
            FileType::RegularFile => {
                let file = File::from(unix::openat(
                    src_dir,
                    name.as_str(),
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                    Mode::empty(),
                )?);
                let md = file.metadata()?;
                ensure!(
                    md.is_file() && md.uid() == owner,
                    "invalid unpacked Guest /app file"
                );
                let size = md.len();
                *total_bytes = total_bytes
                    .checked_add(size)
                    .filter(|n| *n <= CODE_LIMIT)
                    .context("Guest /app tree exceeds size limit")?;
                let mut sealed = File::create_new(&dst)?;
                ensure!(
                    io::copy(&mut file.take(size + 1), &mut sealed)? == size,
                    "changed Guest /app file length"
                );
                let mode = if md.mode() & 0o111 != 0 { 0o755 } else { 0o644 };
                sealed.set_permissions(Permissions::from_mode(mode))?;
                sealed.sync_all()?;
            }
            FileType::Symlink => {
                ensure!(stat.st_uid == owner, "untrusted Guest /app symlink owner");
                let raw = unix::readlinkat(src_dir, name.as_str(), Vec::new())?;
                let target = std::str::from_utf8(raw.as_bytes())
                    .context("non-UTF-8 Guest /app symlink target")?;
                ensure!(
                    relative_link_stays_in_app(target, depth),
                    "escaping Guest /app symlink"
                );
                symlink(target, &dst)?;
            }
            _ => anyhow::bail!("unsupported file type in Guest /app"),
        }
    }
    Ok(())
}

fn directory(parent: &File, name: &str) -> Result<File> {
    Ok(File::from(unix::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY,
        Mode::empty(),
    )?))
}

fn executable(output: &File, owner: u32, entry: &str) -> Result<File> {
    let root = directory(output, "rootfs")?;
    let app = directory(&root, "app")?;
    let stat = unix::statat(&app, entry, AtFlags::SYMLINK_NOFOLLOW)?;
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile,
        "non-regular Guest"
    );
    let file = File::from(unix::openat(
        &app,
        entry,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let md = file.metadata()?;
    ensure!(
        md.is_file()
            && md.nlink() == 1
            && md.uid() == owner
            && md.mode() & 0o7100 == 0o100
            && md.mode() & 0o022 == 0
            && (1..=CODE_LIMIT).contains(&md.len()),
        "invalid unpacked Guest"
    );
    Ok(file)
}

fn publish(
    output: &File,
    owner: u32,
    bundle: &Path,
    entry: &str,
    digest: [u8; 32],
    mut check: impl FnMut() -> Result<()>,
) -> Result<()> {
    check()?;
    let name = entry
        .strip_prefix("/app/")
        .filter(|n| crate::spec::component(n))
        .ok_or_else(|| anyhow::anyhow!("invalid Guest entry"))?;
    let guest = executable(output, owner, name)?;
    let size = guest.metadata()?.len();
    let staging = tempfile::Builder::new()
        .prefix(".entry-")
        .tempdir_in(bundle)?;
    let tree = staging.path().join("rootfs");
    let app = tree.join("app");
    let entry = app.join(name);
    fs::create_dir(&tree)?;
    fs::create_dir(&app)?;
    for alias in ALIASES {
        symlink(format!("usr/{alias}"), tree.join(alias))?;
    }
    // Discard all metadata, xattrs and remaining write handles from umoci.
    let mut sealed = File::create_new(&entry)?;
    ensure!(
        io::copy(&mut guest.take(size + 1), &mut sealed)? == size,
        "changed Guest length"
    );
    sealed.set_permissions(Permissions::from_mode(0o755))?;
    sealed.sync_all()?;
    drop(sealed);
    let uid = rustix::process::geteuid().as_raw();
    ensure!(
        nahwa_integrity::tree::trusted_file_digest(&entry, uid)? == digest,
        "signed Guest hash mismatch"
    );
    let src_root = directory(output, "rootfs")?;
    let src_app = directory(&src_root, "app")?;
    let mut entries = 1usize;
    let mut total_bytes = size;
    copy_app_dir(
        &src_app,
        &app,
        owner,
        0,
        Some(name),
        &mut entries,
        &mut total_bytes,
    )?;
    for dir in [&app, &tree] {
        fs::set_permissions(dir, Permissions::from_mode(0o755))?;
        File::open(dir)?.sync_all()?;
    }
    check()?;
    let parent = File::open(bundle)?;
    unix::renameat_with(
        File::open(staging.path())?,
        "rootfs",
        &parent,
        "rootfs",
        RenameFlags::NOREPLACE,
    )?;
    parent.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub struct Unpack {
    pub uid: u32,
    pub gid: u32,
    pub bwrap_sha256: [u8; 32],
    pub umoci_sha256: [u8; 32],
}

#[cfg(target_os = "linux")]
fn allow_read(dir: &Path) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let kind = item.file_type()?;
        if kind.is_dir() {
            allow_read(&item.path())?;
        } else {
            ensure!(kind.is_file(), "unexpected layout member");
            fs::set_permissions(item.path(), Permissions::from_mode(0o444))?;
        }
    }
    fs::set_permissions(dir, Permissions::from_mode(0o555))?;
    Ok(())
}

fn is_layout_file(name: &str) -> bool {
    matches!(name, "index.json" | "oci-layout")
        || name.strip_prefix("blobs/sha256/").is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn extract_oci_layout(
    archive: &mut zip::ZipArchive<File>,
    entry_name: &str,
    expected_size: u64,
    target: &Path,
) -> Result<()> {
    ensure!(expected_size <= CODE_LIMIT, "OCI image tar exceeds limit");
    let zip_entry = archive.by_name(entry_name)?;
    ensure!(
        zip_entry.name_raw() == entry_name.as_bytes() && zip_entry.size() == expected_size,
        "unexpected OCI image tar ZIP entry"
    );
    fs::create_dir(target)?;
    fs::create_dir_all(target.join("blobs/sha256"))?;
    let mut tar = tar::Archive::new(zip_entry.take(CODE_LIMIT.saturating_add(1)));
    let mut seen = BTreeSet::new();
    let mut total_written = 0u64;
    for (i, item) in tar.entries()?.enumerate() {
        ensure!(
            i < actr_pack::DEFAULT_MAX_VERIFIED_ENTRIES,
            "too many OCI image tar entries"
        );
        let entry = item?;
        let path = entry.path_bytes();
        let path = std::str::from_utf8(&path).context("invalid OCI tar path")?;
        let name = path.strip_prefix("./").unwrap_or(path);
        if entry.header().entry_type().is_dir() {
            ensure!(
                entry.size() == 0
                    && matches!(
                        name.trim_end_matches('/'),
                        "" | "." | "blobs" | "blobs/sha256"
                    )
                    && !name.starts_with('/'),
                "unexpected OCI image tar directory"
            );
            continue;
        }
        ensure!(
            entry.header().entry_type().is_file() && is_layout_file(name),
            "unexpected OCI image tar file"
        );
        ensure!(
            seen.insert(name.to_owned()),
            "duplicate OCI image tar file"
        );
        let size = entry.size();
        total_written = total_written
            .checked_add(size)
            .filter(|n| *n <= CODE_LIMIT)
            .context("OCI image layout exceeds byte limit")?;
        let mut out = File::options()
            .create_new(true)
            .write(true)
            .open(target.join(name))?;
        ensure!(
            io::copy(&mut entry.take(size.saturating_add(1)), &mut out)? == size,
            "truncated OCI image tar file"
        );
    }
    ensure!(seen.contains("index.json"), "missing OCI index.json");
    Ok(())
}

#[cfg(target_os = "linux")]
fn prepare_image(package: &super::Package, image: &Path) -> Result<()> {
    use actr_protocol::signed_json;
    use serde_json::json;
    let expected_size = package
        .manifest
        .files
        .iter()
        .find(|e| e.path == package.spec.oci)
        .context("missing signed OCI image entry")?
        .size;
    let mut archive = package
        .archive
        .lock()
        .map_err(|_| anyhow::anyhow!("archive lock poisoned"))?;
    extract_oci_layout(&mut archive, &package.spec.oci, expected_size, image)?;
    drop(archive);
    let index = image.join("index.json");
    let mut metadata = signed_json::parse(&fs::read(&index)?)?;
    let blob = |desc: &serde_json::Value| -> Result<serde_json::Value> {
        let name = desc["digest"]
            .as_str()
            .and_then(|s| s.strip_prefix("sha256:"))
            .context("invalid layout digest")?;
        ensure!(
            actr_protocol::verifier::decode_digest(name).is_some(),
            "invalid blob name"
        );
        let path = image.join("blobs/sha256").join(name);
        ensure!(
            fs::metadata(&path)?.len() <= 1 << 20,
            "oversized image config"
        );
        Ok(signed_json::parse(&fs::read(path)?)?)
    };
    let primary = &mut metadata["manifests"][0];
    let expected_digest = format!("sha256:{}", hex::encode(package.oci_sha256));
    ensure!(
        primary["digest"].as_str() == Some(expected_digest.as_str()),
        "OCI manifest digest mismatch"
    );
    let descriptor = blob(primary)?;
    let _cfg = blob(&descriptor["config"])?;
    ensure!(
        descriptor["layers"]
            .as_array()
            .is_some_and(|v| !v.is_empty()),
        "missing OCI image layers"
    );
    primary["annotations"] = json!({"org.opencontainers.image.ref.name":"approved"});
    fs::write(index, serde_json::to_vec(&metadata)?)?;
    allow_read(image)
}

#[cfg(target_os = "linux")]
impl super::Package {
    /// Run only the pinned unprivileged unpacker with a private output mount.
    /// The caller supplies a dedicated uid and gid distinct from Guest and Hyper.
    pub async fn unpack(&self, tools: Unpack, mut check: impl FnMut() -> Result<()>) -> Result<()> {
        use super::trusted_dir;
        use nahwa_integrity::tree::trusted_file_digest;
        use std::{os::unix::fs::chown, process::Stdio, time::Duration};
        check()?;
        self.revalidate()?;
        ensure!(
            rustix::process::geteuid().is_root()
                && (1..u32::MAX).contains(&tools.uid)
                && (1..u32::MAX).contains(&tools.gid),
            "dedicated unprivileged unpack identity required"
        );
        let bundle = self.run.join("bundle");
        let before = trusted_dir(&bundle)?;
        ensure!(
            before.mode() & 0o7777 == 0o755
                && bundle
                    .join("rootfs")
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
            "expected fresh bundle"
        );
        let tool_dir = self.run.parent().context("missing root")?.join("tools");
        trusted_dir(&tool_dir)?;
        let bwrap = tool_dir.join("bwrap");
        let umoci = Path::new("/usr/bin/umoci");
        super::trusted_ancestors(Path::new("/usr/bin"))?;
        ensure!(
            trusted_file_digest(&bwrap, 0)? == tools.bwrap_sha256
                && trusted_file_digest(umoci, 0)? == tools.umoci_sha256,
            "unapproved unpack tool"
        );
        let work = tempfile::Builder::new()
            .prefix(".unpack-")
            .tempdir_in(&self.run)?;
        let image = work.path().join("image");
        prepare_image(self, &image)?;
        let output = work.path().join("output");
        fs::create_dir(&output)?;
        fs::set_permissions(&output, Permissions::from_mode(0o700))?;
        let output_fd = File::open(&output)?;
        chown(&output, Some(tools.uid), Some(tools.gid))?;
        fs::set_permissions(work.path(), Permissions::from_mode(0o711))?;
        check()?;
        let mut child = tokio::process::Command::new(&bwrap)
            .env_clear()
            .uid(tools.uid)
            .gid(tools.gid)
            .current_dir(work.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args([
                "--die-with-parent",
                "--unshare-all",
                "--new-session",
                "--ro-bind",
                "/usr/lib",
                "/usr/lib",
                "--ro-bind",
                "/usr/lib64",
                "/usr/lib64",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--ro-bind",
                "/usr/bin/umoci",
                "/umoci",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--ro-bind",
            ])
            .arg(image)
            .args(["/image", "--bind"])
            .arg(&output)
            .args([
                "/output",
                "--chdir",
                "/",
                "/umoci",
                "raw",
                "unpack",
                "--rootless",
                "--image",
                "/image:approved",
                "/output/rootfs",
            ])
            .kill_on_drop(true)
            .spawn()
            .context("starting isolated umoci")?;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        let until = tokio::time::sleep(Duration::from_secs(90));
        tokio::pin!(until);
        let status = loop {
            tokio::select! {
                status=child.wait()=>break status?,
                _=&mut until=>anyhow::bail!("isolated unpack timeout"),
                _=tick.tick()=>check()?,
            }
        };
        ensure!(status.success(), "rootless OCI unpack failed: {status}");
        fs::set_permissions(work.path(), Permissions::from_mode(0o700))?;
        publish(
            &output_fd,
            tools.uid,
            &bundle,
            &self.spec.entry,
            self.guest,
            || {
                check()?;
                self.revalidate()?;
                let now = trusted_dir(&bundle)?;
                ensure!(
                    (now.ino(), now.dev(), now.mode())
                        == (before.ino(), before.dev(), before.mode()),
                    "bundle directory replaced"
                );
                Ok(())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::hash_bytes;

    const ENTRY: &str = "/app/standalone";
    fn output(dir: &Path) -> Result<File> {
        let tree = dir.join("rootfs");
        fs::create_dir_all(tree.join("app"))?;
        let entry = tree.join(&ENTRY[1..]);
        fs::write(&entry, b"entry")?;
        fs::set_permissions(&entry, Permissions::from_mode(0o755))?;
        for alias in ALIASES {
            symlink(format!("usr/{alias}"), tree.join(alias))?;
        }
        Ok(File::open(dir)?)
    }

    #[test]
    fn publish_checks_exact_bytes_and_never_reuses_the_source_inode() -> Result<()> {
        let uid = rustix::process::geteuid().as_raw();
        let source = tempfile::tempdir()?;
        let out = output(source.path())?;
        let target = tempfile::tempdir()?;
        let bundle = target.path().canonicalize()?;
        assert!(publish(&out, uid, &bundle, ENTRY, [1; 32], || Ok(())).is_err());
        assert!(!bundle.join("rootfs").exists());
        let mut count = 0;
        assert!(
            publish(&out, uid, &bundle, ENTRY, hash_bytes(b"entry"), || {
                count += 1;
                ensure!(count < 2, "stale");
                Ok(())
            })
            .is_err()
        );
        assert!(!bundle.join("rootfs").exists());
        publish(&out, uid, &bundle, ENTRY, hash_bytes(b"entry"), || Ok(()))?;
        let fresh = bundle.join("rootfs").join(&ENTRY[1..]);
        let original = source.path().join("rootfs").join(&ENTRY[1..]);
        assert_ne!(fresh.metadata()?.ino(), original.metadata()?.ino());
        assert_eq!(fresh.metadata()?.mode() & 0o7777, 0o755);
        assert!(publish(&out, uid, &bundle, ENTRY, hash_bytes(b"entry"), || Ok(())).is_err());
        fs::write(original, b"changed")?;
        assert_eq!(fs::read(fresh)?, b"entry");
        Ok(())
    }

    #[test]
    fn publish_copies_extra_app_files_and_rejects_escaping_symlinks() -> Result<()> {
        let uid = rustix::process::geteuid().as_raw();
        let source = tempfile::tempdir()?;
        let out = output(source.path())?;
        let app = source.path().join("rootfs/app");
        fs::write(app.join("helper"), b"helper")?;
        fs::set_permissions(app.join("helper"), Permissions::from_mode(0o4755))?;
        fs::write(app.join("world"), b"world")?;
        fs::set_permissions(app.join("world"), Permissions::from_mode(0o777))?;
        fs::hard_link(app.join("helper"), app.join("helper-hard"))?;
        fs::create_dir(app.join("sub"))?;
        fs::write(app.join("sub/data.bin"), b"data")?;
        symlink("../helper", app.join("sub/helper-link"))?;
        let target = tempfile::tempdir()?;
        let bundle = target.path().canonicalize()?;
        publish(&out, uid, &bundle, ENTRY, hash_bytes(b"entry"), || Ok(()))?;
        let dst_app = bundle.join("rootfs/app");
        assert_eq!(fs::read(dst_app.join("helper"))?, b"helper");
        assert_eq!(fs::read(dst_app.join("world"))?, b"world");
        assert_eq!(fs::read(dst_app.join("helper-hard"))?, b"helper");
        assert_eq!(
            dst_app.join("helper").symlink_metadata()?.mode() & 0o7777,
            0o755
        );
        assert_eq!(
            dst_app.join("world").symlink_metadata()?.mode() & 0o7777,
            0o755
        );
        assert_ne!(
            dst_app.join("helper").symlink_metadata()?.ino(),
            app.join("helper").symlink_metadata()?.ino()
        );
        assert_eq!(fs::read(dst_app.join("sub/data.bin"))?, b"data");
        assert_eq!(
            fs::read_link(dst_app.join("sub/helper-link"))?,
            Path::new("../helper")
        );

        let bad_src = tempfile::tempdir()?;
        let bad_out = output(bad_src.path())?;
        symlink("../../etc/passwd", bad_src.path().join("rootfs/app/escape"))?;
        let bad_target = tempfile::tempdir()?;
        let bad_bundle = bad_target.path().canonicalize()?;
        assert!(publish(&bad_out, uid, &bad_bundle, ENTRY, hash_bytes(b"entry"), || Ok(())).is_err());
        Ok(())
    }
    #[test]
    fn allows_extra_files_and_rejects_symlinked_entry() -> Result<()> {
        let uid = rustix::process::geteuid().as_raw();
        let source = tempfile::tempdir()?;
        let out = output(source.path())?;
        let root = source.path().join("rootfs");
        fs::write(root.join("extra"), b"extra")?;
        fs::write(root.join("app/helper"), b"helper")?;
        assert!(executable(&out, uid, "standalone").is_ok());
        fs::remove_file(root.join("bin"))?;
        symlink("/usr/bin", root.join("bin"))?;
        assert!(executable(&out, uid, "standalone").is_ok());
        let entry = root.join(&ENTRY[1..]);
        fs::remove_file(&entry)?;
        symlink("/usr/bin/true", entry)?;
        assert!(executable(&out, uid, "standalone").is_err());
        Ok(())
    }

    #[test]
    fn extract_oci_layout_validates_paths_and_types() -> Result<()> {
        use std::io::Write;
        use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

        let make_zip = |tar_bytes: &[u8]| -> Result<(tempfile::NamedTempFile, u64)> {
            let tmp = tempfile::NamedTempFile::new()?;
            let mut zip = ZipWriter::new(tmp.reopen()?);
            zip.start_file(
                "bin/app.oci.tar",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )?;
            zip.write_all(tar_bytes)?;
            zip.finish()?;
            Ok((tmp, tar_bytes.len() as u64))
        };

        let digest = "a".repeat(64);
        let mut good_tar = tar::Builder::new(Vec::new());
        for (name, body) in [
            ("index.json", br#"{"schemaVersion":2,"manifests":[]}"#.as_slice()),
            (
                "oci-layout",
                br#"{"imageLayoutVersion":"1.0.0"}"#.as_slice(),
            ),
            (&format!("blobs/sha256/{digest}"), b"blob".as_slice()),
        ] {
            let mut h = tar::Header::new_ustar();
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            good_tar.append_data(&mut h, name, body)?;
        }
        let (good_zip, good_len) = make_zip(&good_tar.into_inner()?)?;
        let out = tempfile::tempdir()?;
        let image = out.path().join("image");
        let mut archive = zip::ZipArchive::new(good_zip.reopen()?)?;
        extract_oci_layout(&mut archive, "bin/app.oci.tar", good_len, &image)?;
        assert!(image.join("index.json").is_file());
        assert!(image.join("blobs/sha256").join(&digest).is_file());

        // Reject path traversal
        let mut raw_header = [0u8; 512];
        let name_bytes = b"../evil";
        raw_header[..name_bytes.len()].copy_from_slice(name_bytes);
        raw_header[100..107].copy_from_slice(b"0000644");
        raw_header[124..135].copy_from_slice(b"00000000001");
        raw_header[156] = b'0';
        raw_header[257..263].copy_from_slice(b"ustar\0");
        raw_header[263..265].copy_from_slice(b"00");
        raw_header[148..156].fill(b' ');
        let cksum: u32 = raw_header.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        raw_header[148..156].copy_from_slice(cksum_str.as_bytes());
        let mut evil_bytes = Vec::new();
        evil_bytes.extend_from_slice(&raw_header);
        evil_bytes.push(b'x');
        evil_bytes.resize(evil_bytes.len() + 511, 0);
        evil_bytes.extend_from_slice(&[0u8; 1024]);
        let (evil_zip, evil_len) = make_zip(&evil_bytes)?;
        let mut archive = zip::ZipArchive::new(evil_zip.reopen()?)?;
        assert!(
            extract_oci_layout(
                &mut archive,
                "bin/app.oci.tar",
                evil_len,
                &out.path().join("evil"),
            )
            .is_err()
        );
        Ok(())
    }
}
