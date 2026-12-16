//! Keep the runtime private until both the archive stream and a read-only
//! descriptor for the staged bytes have passed independent digest checks.
use super::{RUNTIME_LIMIT, Stamp};
use anyhow::{Result, ensure};
use rustix::fs::{self as unix, Mode, OFlags, RenameFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Permissions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

const NAME: &str = "runtime.squashfs";
const CHUNK: usize = 1 << 20;

#[derive(Clone, Copy)]
pub(super) struct Runtime {
    pub size: u64,
    pub digest: [u8; 32],
}

pub(super) struct Stage {
    run: File,
    scratch: tempfile::TempDir,
    dir: File,
    image: Runtime,
}

fn directory(path: &Path) -> Result<File> {
    Ok(File::from(unix::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )?))
}

impl Stage {
    pub fn new(run: &Path, image: Runtime) -> Result<Self> {
        ensure!(
            (1..=RUNTIME_LIMIT).contains(&image.size),
            "invalid runtime size"
        );
        let parent = directory(run)?;
        let space = unix::fstatvfs(&parent)?;
        ensure!(
            space.f_bavail.saturating_mul(space.f_frsize) >= image.size,
            "insufficient runtime disk space"
        );
        let scratch = tempfile::Builder::new()
            .prefix(".runtime-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(run)?;
        let dir = directory(scratch.path())?;
        Ok(Self {
            run: parent,
            scratch,
            dir,
            image,
        })
    }

    pub fn copy(
        &mut self,
        size: u64,
        reader: &mut dyn Read,
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        ensure!(size == self.image.size, "runtime size mismatch");
        let mut out = File::from(unix::openat(
            &self.dir,
            NAME,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        chunks(reader, size, |part| {
            check()?;
            out.write_all(part)?;
            Ok(())
        })?;
        out.set_permissions(Permissions::from_mode(0o400))?;
        out.sync_all()?;
        Ok(())
    }

    fn open(&self, dir: &File) -> Result<(File, Stamp)> {
        let file = File::from(unix::openat(
            dir,
            NAME,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        let stamp = self.verify(&file)?;
        Ok((file, stamp))
    }

    fn verify(&self, file: &File) -> Result<Stamp> {
        let md = file.metadata()?;
        ensure!(
            md.mode() & 0o7777 == 0o400 && md.gid() == rustix::process::getegid().as_raw(),
            "unexpected runtime permissions"
        );
        Stamp::file(md, rustix::process::geteuid().as_raw(), self.image.size)
    }

    pub fn publish(self, mut check: impl FnMut() -> Result<()>) -> Result<()> {
        let (mut input, before) = self.open(&self.dir)?;
        let mut sha = Sha256::new();
        chunks(&mut input, self.image.size, |part| {
            check()?;
            sha.update(part);
            Ok(())
        })?;
        ensure!(
            sha.finalize()[..] == self.image.digest,
            "runtime readback mismatch"
        );
        check()?;
        ensure!(
            self.verify(&input)? == before && self.open(&self.dir)?.1 == before,
            "staged runtime changed"
        );
        unix::renameat_with(&self.dir, NAME, &self.run, NAME, RenameFlags::NOREPLACE)?;
        self.run.sync_all()?;
        let (_, published) = self.open(&self.run)?;
        // A rename can advance ctime. The open, verified inode must survive.
        ensure!(
            (published.dev, published.ino) == (before.dev, before.ino)
                && self.verify(&input)? == published,
            "runtime replacement during publication"
        );
        self.scratch.close()?;
        Ok(())
    }
}

fn chunks(
    reader: &mut dyn Read,
    mut size: u64,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut buffer = vec![0; CHUNK];
    while size > 0 {
        let count = size.min(CHUNK as u64) as usize;
        reader.read_exact(&mut buffer[..count])?;
        consume(&buffer[..count])?;
        size -= count as u64;
    }
    ensure!(reader.read(&mut [0])? == 0, "unexpected runtime data");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::hash_bytes;
    use anyhow::bail;
    use std::{fs, os::unix::fs::symlink};

    fn sample(data: &[u8]) -> Runtime {
        Runtime {
            size: data.len() as u64,
            digest: hash_bytes(data),
        }
    }

    #[test]
    fn streams_into_a_sealed_file_checked_again_on_disk() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join(NAME);
        let data = vec![42; CHUNK * 2 + 1];
        let image = sample(&data);
        let mut stage = Stage::new(dir.path(), image)?;
        let mut copies = 0;
        stage.copy(image.size, &mut &data[..], || {
            copies += 1;
            Ok(())
        })?;
        assert_eq!(copies, 3);
        assert!(!file.exists());
        let mut checks = 0;
        stage.publish(|| {
            checks += 1;
            Ok(())
        })?;
        assert_eq!(checks, 4);
        let md = file.symlink_metadata()?;
        assert_eq!(md.mode() & 0o7777, 0o400);
        assert_eq!(md.nlink(), 1);
        assert_eq!(fs::read(&file)?, data);
        let mut next = Stage::new(dir.path(), sample(b"new"))?;
        next.copy(3, &mut &b"new"[..], || Ok(()))?;
        assert!(next.publish(|| Ok(())).is_err());
        assert_eq!(fs::read(file)?, data);
        Ok(())
    }

    #[test]
    fn failed_or_cancelled_staging_does_not_publish() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = sample(b"signed");
        for data in [&b"short"[..], &b"too-long"[..]] {
            let mut s = Stage::new(dir.path(), image)?;
            assert!(s.copy(6, &mut &data[..], || Ok(())).is_err());
        }
        let mut s = Stage::new(dir.path(), image)?;
        assert!(s.copy(6, &mut &b"signed"[..], || bail!("expired")).is_err());
        drop(s);
        let mut s = Stage::new(dir.path(), image)?;
        s.copy(6, &mut &b"signed"[..], || Ok(()))?;
        let mut calls = 0;
        assert!(
            s.publish(|| {
                calls += 1;
                ensure!(calls == 1, "revoked");
                Ok(())
            })
            .is_err()
        );
        assert_eq!(calls, 2);
        let mut s = Stage::new(dir.path(), image)?;
        s.copy(6, &mut &b"forged"[..], || Ok(()))?;
        assert!(s.publish(|| Ok(())).is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn rejects_aliases_and_replacement_during_readback() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let other = dir.path().join("other");
        let image = sample(b"signed");
        let mut s = Stage::new(dir.path(), image)?;
        s.copy(6, &mut &b"signed"[..], || Ok(()))?;
        fs::hard_link(s.scratch.path().join(NAME), &other)?;
        assert!(s.publish(|| Ok(())).is_err());
        assert_eq!(fs::read(&other)?, b"signed");
        let mut s = Stage::new(dir.path(), image)?;
        s.copy(6, &mut &b"signed"[..], || Ok(()))?;
        let path = s.scratch.path().join(NAME);
        let mut switched = false;
        assert!(
            s.publish(|| {
                if !switched {
                    fs::remove_file(&path)?;
                    symlink(&other, &path)?;
                    switched = true;
                }
                Ok(())
            })
            .is_err()
        );
        assert!(switched);
        assert!(!dir.path().join(NAME).exists());
        assert_eq!(fs::read(&other)?, b"signed");
        Ok(())
    }
}
