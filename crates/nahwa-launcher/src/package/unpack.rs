//! Treat the unpacker's entire output tree as untrusted, including ownership.
//! Only copy the pinned executable into a fresh, launcher-owned rootfs.
use super::CODE_LIMIT;
#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{Result, ensure};
use rustix::fs::{self as unix, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags};
use std::{
    fs::{self, File, Permissions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
};

const ALIASES: [&str; 4] = ["bin", "sbin", "lib", "lib64"];

fn exact(dir: &File, mut names: std::collections::BTreeSet<&str>) -> Result<()> {
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_str()?;
        if !matches!(name, "." | "..") {
            ensure!(names.remove(name), "unexpected unpacked image member");
        }
    }
    ensure!(names.is_empty(), "incomplete unpacked image");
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
    exact(output, ["rootfs"].into())?;
    let root = directory(output, "rootfs")?;
    exact(&root, ALIASES.into_iter().chain(["app"]).collect())?;
    for alias in ALIASES {
        let target = unix::readlinkat(&root, alias, Vec::new())?;
        ensure!(
            target.as_bytes() == format!("usr/{alias}").as_bytes(),
            "unexpected usr-merge link"
        );
    }
    let app = directory(&root, "app")?;

    exact(&app, [entry].into())?;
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

#[cfg(target_os = "linux")]
fn prepare_image(package: &super::Package, image: &Path) -> Result<()> {
    use actr_protocol::signed_json;
    use serde_json::json;
    package.archive.package().extract_image_layout(image)?;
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
    let descriptor = blob(primary)?;
    let cfg = blob(&descriptor["config"])?;
    ensure!(
        descriptor["layers"]
            .as_array()
            .is_some_and(|v| v.len() == 1)
            && cfg["config"] == json!({"Entrypoint":[package.spec.entry]}),
        "unexpected Guest layer or entrypoint"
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
    fn rejects_extra_files_symlinked_entry_and_unexpected_alias() -> Result<()> {
        let uid = rustix::process::geteuid().as_raw();
        let source = tempfile::tempdir()?;
        let out = output(source.path())?;
        let root = source.path().join("rootfs");
        fs::write(root.join("extra"), b"extra")?;
        assert!(executable(&out, uid, "standalone").is_err());
        fs::remove_file(root.join("extra"))?;
        fs::remove_file(root.join("bin"))?;
        symlink("/usr/bin", root.join("bin"))?;
        assert!(executable(&out, uid, "standalone").is_err());
        fs::remove_file(root.join("bin"))?;
        symlink("usr/bin", root.join("bin"))?;
        let entry = root.join(&ENTRY[1..]);
        fs::remove_file(&entry)?;
        symlink("/usr/bin/true", entry)?;
        assert!(executable(&out, uid, "standalone").is_err());
        Ok(())
    }
}
