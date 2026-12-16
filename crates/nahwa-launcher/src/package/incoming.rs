//! Import an Agent download into the private, content-addressed spool.
//! Presence is not authorization: Package::open authenticates every launch.
use super::{MAX_ARCHIVE_BYTES, Mode, OFlags, Source, Stamp, trusted_dir, unix};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
};
use uuid::Uuid;

const CHUNK: usize = 1 << 20;

fn name(digest: [u8; 32], size: u64) -> Result<String> {
    ensure!(
        digest != [0; 32] && (1..=MAX_ARCHIVE_BYTES).contains(&size),
        "invalid approved archive"
    );
    Ok(format!("{}.actr", hex::encode(digest)))
}

fn child(parent: &File, component: &str, flags: OFlags) -> Result<File> {
    use unix::ResolveFlags as Resolve;
    Ok(File::from(unix::openat2(
        parent,
        component,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        Resolve::BENEATH | Resolve::NO_XDEV | Resolve::NO_SYMLINKS,
    )?))
}

fn id(file: &File) -> Result<(u64, u64)> {
    let md = file.metadata()?;
    Ok((md.dev(), md.ino()))
}

struct Spool {
    root: File,
    dir: File,
}

impl Spool {
    fn open(root: &Path) -> Result<Self> {
        let md = trusted_dir(root)?;
        let dir = File::from(unix::open(
            root,
            OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
        ensure!(
            id(&dir)? == (md.dev(), md.ino()),
            "deployment root replaced"
        );
        let spool = child(&dir, "spool", OFlags::DIRECTORY)?;
        let m = spool.metadata()?;
        ensure!(
            m.uid() == 0 && m.mode() & 0o7777 == 0o700,
            "untrusted spool"
        );
        Ok(Self {
            root: dir,
            dir: spool,
        })
    }

    fn check(&self, root: &Path) -> Result<()> {
        let current = Self::open(root)?;
        ensure!(
            id(&self.root)? == id(&current.root)? && id(&self.dir)? == id(&current.dir)?,
            "deployment spool replaced"
        );
        Ok(())
    }

    fn cached(&self, root: &Path, digest: [u8; 32], size: u64) -> Result<bool> {
        let filename = name(digest, size)?;
        match unix::statat(
            &self.dir,
            filename.as_str(),
            unix::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Err(rustix::io::Errno::NOENT) => {
                self.check(root)?;
                return Ok(false);
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let pinned = child(&self.dir, &filename, OFlags::PATH)?;
        let stamp = Stamp::file(pinned.metadata()?, 0, size)?;
        let (source, _) = Source::open(root, digest, size)?;
        ensure!(
            source.spool == id(&self.dir)? && source.stamp == stamp,
            "cached archive changed"
        );
        source.check()?;
        self.check(root)?;
        Ok(true)
    }
}

/// Keep all three directory descriptors pinned so renames and replacements
/// cannot recycle an inode between the first and last inspection.
struct Incoming {
    dirs: [File; 3],
    file: File,
    stamp: Stamp,
}

impl Incoming {
    fn open(root: &File, operation: Uuid, uid: u32, size: u64) -> Result<Self> {
        let agent = child(root, "agent", OFlags::DIRECTORY)?;
        let md = agent.metadata()?;
        ensure!(
            md.uid() == root.metadata()?.uid() && md.mode() & 0o022 == 0,
            "untrusted Agent parent"
        );
        let private = |parent: &File, name: &str| -> Result<File> {
            let dir = child(parent, name, OFlags::DIRECTORY)?;
            let md = dir.metadata()?;
            ensure!(
                md.uid() == uid && md.mode() & 0o7777 == 0o700,
                "untrusted Agent state"
            );
            Ok(dir)
        };
        let state = private(&agent, "state")?;
        let packages = private(&state, "packages")?;
        // O_PATH lets us reject devices and pipes by metadata before attempting
        // any read. The procfs link refers only to our pinned descriptor.
        let pin = child(&packages, &format!("{operation}.actr"), OFlags::PATH)?;
        let md = pin.metadata()?;
        ensure!(md.mode() & 0o7777 == 0o400, "unsealed Agent download");
        let stamp = Stamp::file(md, uid, size)?;
        let file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))?;
        ensure!(
            Stamp::file(file.metadata()?, uid, size)? == stamp,
            "Agent download changed"
        );
        Ok(Self {
            dirs: [agent, state, packages],
            file,
            stamp,
        })
    }

    fn check(&self, root: &File, operation: Uuid, uid: u32) -> Result<()> {
        let current = Self::open(root, operation, uid, self.stamp.size)?;
        for (before, after) in self.dirs.iter().zip(&current.dirs) {
            ensure!(id(before)? == id(after)?, "Agent directory replaced");
        }
        ensure!(
            self.stamp == current.stamp
                && self.stamp == Stamp::file(self.file.metadata()?, uid, self.stamp.size)?,
            "Agent download replaced"
        );
        Ok(())
    }
}

fn transfer(
    mut from: &File,
    mut to: impl Write,
    digest: [u8; 32],
    mut size: u64,
    mut check: impl FnMut() -> Result<()>,
) -> Result<()> {
    let mut buf = vec![0; CHUNK];
    let mut hash = Sha256::new();
    while size > 0 {
        check()?;
        let part = &mut buf[..size.min(CHUNK as u64) as usize];
        from.read_exact(part)?;
        hash.update(&*part);
        to.write_all(part)?;
        size -= part.len() as u64;
    }
    ensure!(
        from.read(&mut [0])? == 0 && <[u8; 32]>::from(hash.finalize()) == digest,
        "download length or digest mismatch"
    );
    Ok(())
}

fn snapshot(
    spool: &File,
    source: &File,
    digest: [u8; 32],
    size: u64,
    mut check: impl FnMut() -> Result<()>,
) -> Result<(tempfile::TempPath, File)> {
    let available = unix::fstatvfs(spool)?;
    let free = available.f_bavail.saturating_mul(available.f_frsize);
    ensure!(
        free > 0 && (available.f_files == 0 || available.f_favail > 0),
        "no spool capacity"
    );
    let tmp = tempfile::Builder::new()
        .prefix(".incoming-")
        .tempfile_in(format!("/proc/self/fd/{}", spool.as_raw_fd()))?;
    let cloned = match unix::ioctl_ficlone(tmp.as_file(), source) {
        Ok(()) => true,
        Err(
            rustix::io::Errno::NOTSUP
            | rustix::io::Errno::NOTTY
            | rustix::io::Errno::XDEV
            | rustix::io::Errno::INVAL,
        ) => {
            ensure!(free >= size, "insufficient spool space for private copy");
            tmp.as_file().set_len(0)?;
            transfer(source, tmp.as_file(), digest, size, &mut check)?;
            false
        }
        Err(e) => return Err(e.into()),
    };
    tmp.as_file()
        .set_permissions(Permissions::from_mode(0o400))?;
    tmp.as_file().sync_all()?;
    let owner = spool.metadata()?.uid();
    let expected = Stamp::file(tmp.as_file().metadata()?, owner, size)?;
    // Close the writable handle before validating the immutable snapshot.
    let path = tmp.into_temp_path();
    let entry = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid scratch name")?;
    let file = child(spool, entry, OFlags::RDONLY | OFlags::NONBLOCK)?;
    ensure!(
        Stamp::file(file.metadata()?, owner, size)? == expected,
        "spool snapshot replaced"
    );
    if cloned {
        transfer(&file, io::sink(), digest, size, check)?;
    }
    ensure!(
        Stamp::file(file.metadata()?, owner, size)? == expected,
        "spool snapshot changed"
    );
    Ok((path, file))
}

pub(crate) fn present(root: &Path, digest: [u8; 32], size: u64) -> Result<bool> {
    Spool::open(root)?.cached(root, digest, size)
}

pub(crate) fn import(
    root: &Path,
    operation: Uuid,
    uid: u32,
    digest: [u8; 32],
    size: u64,
    mut check: impl FnMut() -> Result<()>,
) -> Result<()> {
    check()?;
    let spool = Spool::open(root)?;
    if spool.cached(root, digest, size)? {
        return Ok(());
    }
    ensure!(
        !operation.is_nil() && uid != 0 && uid != u32::MAX && rustix::process::geteuid().is_root(),
        "invalid Agent import identity"
    );
    let incoming = Incoming::open(&spool.root, operation, uid, size)?;
    let (mut path, file) = snapshot(&spool.dir, &incoming.file, digest, size, &mut check)?;
    let stamp = Stamp::file(file.metadata()?, 0, size)?;
    check()?;
    incoming.check(&spool.root, operation, uid)?;
    spool.check(root)?;
    let tmp = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid scratch name")?;
    ensure!(
        Stamp::file(child(&spool.dir, tmp, OFlags::PATH)?.metadata()?, 0, size)? == stamp,
        "staged archive replaced"
    );
    unix::renameat_with(
        &spool.dir,
        tmp,
        &spool.dir,
        name(digest, size)?,
        unix::RenameFlags::NOREPLACE,
    )?;
    // The scratch name is now free. Never remove a later file using it.
    path.disable_cleanup(true);
    spool.dir.sync_all()?;
    let (published, _) = Source::open(root, digest, size)?;
    ensure!(
        published.spool == id(&spool.dir)?
            && published.stamp == Stamp::file(file.metadata()?, 0, size)?,
        "published archive replaced"
    );
    published.check()?;
    spool.check(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, symlink},
    };

    #[test]
    fn rejects_unapproved_limits_before_allocating() {
        assert!(name([0; 32], 1).is_err());
        assert!(name([1; 32], 0).is_err());
        assert!(name([1; 32], (128 << 30) + 1).is_err());
        assert_eq!(
            name([0xab; 32], 128 << 30).unwrap(),
            format!("{}.actr", "ab".repeat(32))
        );
    }

    #[test]
    fn exact_stream_rejects_short_extra_corrupt_and_cancelled() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("input");
        let bytes = vec![13; CHUNK + 3];
        let sha = Sha256::digest(&bytes).into();
        let n = bytes.len() as u64;
        fs::write(&path, &bytes)?;
        let mut buffer = Vec::new();
        let mut calls = 0;
        transfer(&File::open(&path)?, &mut buffer, sha, n, || {
            calls += 1;
            Ok(())
        })?;
        assert_eq!(calls, 2);
        assert_eq!(buffer, bytes);
        for (digest, size) in [(sha, n - 1), (sha, n + 1), ([3; 32], n)] {
            assert!(transfer(&File::open(&path)?, io::sink(), digest, size, || Ok(())).is_err());
        }
        assert!(
            transfer(&File::open(&path)?, io::sink(), sha, n, || anyhow::bail!(
                "cancel"
            ))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn rejects_replaced_parent_even_when_the_file_itself_survives() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = File::open(dir.path())?;
        let uid = root.metadata()?.uid();
        let op = Uuid::new_v4();
        let state = dir.path().join("agent/state");
        let pkgs = state.join("packages");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&pkgs)?;
        let path = pkgs.join(format!("{op}.actr"));
        fs::write(&path, b"abc")?;
        fs::set_permissions(&path, Permissions::from_mode(0o400))?;
        let pin = Incoming::open(&root, op, uid, 3)?;
        pin.check(&root, op, uid)?;
        let old = state.join("old");
        fs::rename(&pkgs, &old)?;
        symlink(&old, &pkgs)?;
        assert!(Incoming::open(&root, op, uid, 3).is_err());
        fs::remove_file(&pkgs)?;
        fs::DirBuilder::new().mode(0o700).create(&pkgs)?;
        fs::rename(old.join(path.file_name().unwrap()), &path)?;
        assert!(pin.check(&root, op, uid).is_err());
        let before = Incoming::open(&root, op, uid, 3)?;
        fs::rename(&path, state.join("saved"))?;
        fs::write(&path, b"abc")?;
        fs::set_permissions(&path, Permissions::from_mode(0o400))?;
        assert!(before.check(&root, op, uid).is_err());
        fs::hard_link(&path, state.join("alias"))?;
        assert!(Incoming::open(&root, op, uid, 3).is_err());
        Ok(())
    }

    #[test]
    fn isolated_copy_survives_old_writer_and_cannot_replace_cache() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let spool = File::open(dir.path())?;
        let input = dir.path().join("input");
        let mut writer = File::create(&input)?;
        writer.write_all(b"abc")?;
        writer.set_permissions(Permissions::from_mode(0o400))?;
        let source = File::open(&input)?;
        let digest = Sha256::digest(b"abc").into();
        let (path, file) = snapshot(&spool, &source, digest, 3, || Ok(()))?;
        assert_ne!(id(&file)?, id(&source)?);
        assert_eq!(file.metadata()?.mode() & 0o7777, 0o400);
        writer.write_all(b"d")?;
        assert_eq!(fs::read(&input)?, b"abcd");
        assert_eq!(fs::read(&path)?, b"abc");
        let target = name(digest, 3)?;
        fs::write(dir.path().join(&target), b"old")?;
        assert!(
            unix::renameat_with(
                &spool,
                path.file_name().unwrap(),
                &spool,
                &target,
                unix::RenameFlags::NOREPLACE
            )
            .is_err()
        );
        assert_eq!(fs::read(dir.path().join(&target))?, b"old");
        drop(path);
        assert!(snapshot(&spool, &File::open(&input)?, digest, 4, || Ok(())).is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 2);
        Ok(())
    }
}
