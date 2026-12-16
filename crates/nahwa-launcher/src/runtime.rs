//! Per-launch read-only SquashFS. Only an operator-authorized runtime may
//! reach the kernel parser. The verified file stays open through teardown.
mod checks;
mod driver;

use anyhow::{Context, Result, ensure};
use linux_raw_sys::loop_device::{
    LO_FLAGS_AUTOCLEAR, LO_FLAGS_READ_ONLY, LOOP_CONFIGURE, LOOP_CTL_GET_FREE, LOOP_GET_STATUS64,
    loop_config, loop_info64,
};
use rustix::{
    fs::{major, minor},
    mount::{MountFlags, UnmountFlags, mount, unmount},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

const FLAGS: u32 = LO_FLAGS_AUTOCLEAR as u32 | LO_FLAGS_READ_ONLY as u32;
const MAX_RUNTIME: u64 = 32 << 30;
const NAME: &str = "runtime.squashfs";

#[derive(Eq, PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    ctime: i64,
    nanos: i64,
}

impl Stamp {
    fn read(md: Metadata) -> Result<Self> {
        ensure!(
            md.is_file()
                && md.uid() == 0
                && md.gid() == 0
                && md.nlink() == 1
                && md.mode() & 0o7777 == 0o400
                && (4096..=MAX_RUNTIME).contains(&md.len())
                && md.len().is_multiple_of(4096),
            "invalid runtime inode"
        );
        Ok(Self {
            dev: md.dev(),
            ino: md.ino(),
            len: md.len(),
            ctime: md.ctime(),
            nanos: md.ctime_nsec(),
        })
    }
}

fn open(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?)
}

fn verify_image(image: &File, expected: [u8; 32]) -> Result<Stamp> {
    let stamp = Stamp::read(image.metadata()?)?;
    let mut header = [0; 96];
    image.read_exact_at(&mut header, 0)?;
    checks::superblock(&header, stamp.len)?;
    let mut sha = Sha256::new();
    let len = io::copy(&mut image.take(stamp.len + 1), &mut sha)?;
    ensure!(
        len == stamp.len
            && sha.finalize()[..] == expected
            && Stamp::read(image.metadata()?)? == stamp,
        "runtime bytes changed"
    );
    Ok(stamp)
}

struct Device {
    handle: File,
    path: PathBuf,
    number: u64,
}

impl Device {
    fn attach(image: &File) -> Result<Self> {
        let ctl = open(Path::new("/dev/loop-control"))?;
        let md = ctl.metadata()?;
        ensure!(
            md.file_type().is_char_device()
                && md.uid() == 0
                && (major(md.rdev()), minor(md.rdev())) == (10, 237),
            "unexpected loop control node"
        );
        // SAFETY: LOOP_CTL_GET_FREE takes no pointer and returns a device index.
        let index = unsafe { libc::ioctl(ctl.as_raw_fd(), LOOP_CTL_GET_FREE as _, 0) };
        if index < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let path = PathBuf::from(format!("/dev/loop{index}"));
        let handle = open(&path)?;
        let md = handle.metadata()?;
        ensure!(
            md.file_type().is_block_device() && md.uid() == 0 && major(md.rdev()) == 7,
            "unexpected loop device"
        );
        // SAFETY: Linux loop_config consists solely of integers and byte arrays.
        // All reserved and unused fields must be zero.
        let mut cfg: loop_config = unsafe { std::mem::zeroed() };
        cfg.fd = image.as_raw_fd().try_into()?;
        cfg.info.lo_flags = FLAGS;
        // SAFETY: the kernel consumes the C-layout input during this call.
        // Atomic configuration fails if the selected node became busy.
        if unsafe { libc::ioctl(handle.as_raw_fd(), LOOP_CONFIGURE as _, &cfg) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self {
            handle,
            path,
            number: md.rdev(),
        })
    }

    fn check(&self, stamp: &Stamp) -> Result<()> {
        // SAFETY: the output buffer is an initialized C-layout loop_info64.
        let mut info: loop_info64 = unsafe { std::mem::zeroed() };
        // SAFETY: LOOP_GET_STATUS64 writes at most one loop_info64 to this buffer.
        if unsafe { libc::ioctl(self.handle.as_raw_fd(), LOOP_GET_STATUS64 as _, &mut info) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let md = self.path.symlink_metadata()?;
        ensure!(
            md.file_type().is_block_device()
                && md.rdev() == self.number
                && info.lo_device == stamp.dev
                && info.lo_inode == stamp.ino
                && info.lo_flags == FLAGS
                && info.lo_offset == 0
                && info.lo_sizelimit == 0,
            "loop mapping changed"
        );
        Ok(())
    }
}

pub(crate) fn verify_mount(root: &Path) -> Result<()> {
    let md = root.symlink_metadata()?;
    ensure!(
        md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0 && major(md.dev()) == 7,
        "unexpected runtime directory"
    );
    let mut raw = String::new();
    const MAX: u64 = 8 << 20;
    File::open("/proc/self/mountinfo")?
        .take(MAX + 1)
        .read_to_string(&mut raw)?;
    ensure!(raw.len() as u64 <= MAX, "oversized mount table");
    checks::mounted(
        &raw,
        root.to_str().context("invalid mount path")?,
        &format!("7:{}", minor(md.dev())),
    )
}

/// Explicitly unmount after the sandbox has drained. The loop automatically
/// detaches after the final close, without clearing any other user's device.
pub struct Runtime {
    root: PathBuf,
    image: File,
    stamp: Stamp,
    device: Device,
    mounted: bool,
    view: Option<driver::View>,
}

impl Runtime {
    pub fn mount(run: &Path, digest: [u8; 32]) -> Result<Self> {
        ensure!(
            digest != [0; 32]
                && run.starts_with("/data")
                && run != Path::new("/data")
                && run.canonicalize()? == run
                && run
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(b)),
            "untrusted runtime directory"
        );
        for path in run.ancestors() {
            let md = path.symlink_metadata()?;
            ensure!(
                md.uid() == 0 && md.is_dir() && md.mode() & 0o022 == 0,
                "writable runtime ancestor"
            );
        }
        let image = open(&run.join(NAME))?;
        let stamp = verify_image(&image, digest)?;
        let device = Device::attach(&image)?;
        device.check(&stamp)?;
        let root = run.join("runtime");
        fs::create_dir(&root)?;
        let flags = MountFlags::RDONLY | MountFlags::NODEV | MountFlags::NOSUID;
        mount(&device.path, &root, "squashfs", flags, None)?;
        let mut runtime = Self {
            root,
            image,
            stamp,
            device,
            mounted: true,
            view: None,
        };
        verify_mount(&runtime.root)?;
        runtime.view = Some(driver::View::mount(&runtime.root)?);
        runtime.check()?;
        Ok(runtime)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn check(&self) -> Result<()> {
        ensure!(
            self.mounted
                && self.root.symlink_metadata()?.dev() == self.device.number
                && Stamp::read(self.image.metadata()?)? == self.stamp
                && Stamp::read(self.root.with_file_name(NAME).symlink_metadata()?)? == self.stamp,
            "runtime source replaced"
        );
        self.device.check(&self.stamp)?;
        verify_mount(&self.root)?;
        self.view.as_ref().context("missing driver view")?.check()
    }

    fn detach(&mut self) -> Result<()> {
        if let Some(view) = self.view.as_mut() {
            view.detach()?;
            self.view = None;
        }
        if self.mounted {
            ensure!(
                self.root.symlink_metadata()?.dev() == self.device.number,
                "refusing to unmount a substituted runtime"
            );
            unmount(&self.root, UnmountFlags::NOFOLLOW)?;
            self.mounted = false;
        }
        Ok(())
    }

    pub fn unmount(mut self) -> Result<()> {
        self.detach()
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Use a fresh private directory and an independently approved digest.
    /// This test does not run the Guest or acquire a device grant.
    #[test]
    #[ignore = "requires an isolated root-owned run directory, loop support and an approved image"]
    fn mount_approved_runtime() -> Result<()> {
        let dir = PathBuf::from(
            std::env::var_os("NAHWA_RUNTIME_TEST_ROOT")
                .context("missing runtime test directory")?,
        );
        let digest = hex::decode(std::env::var("NAHWA_RUNTIME_SHA256")?)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("expected a SHA-256 digest"))?;
        let parent = dir.symlink_metadata()?;
        ensure!(
            parent.uid() == 0
                && parent.gid() == 0
                && parent.is_dir()
                && parent.mode() & 0o7777 == 0o700,
            "runtime test directory must be private"
        );
        let mountpoint = dir.join("runtime");
        ensure!(
            mountpoint
                .symlink_metadata()
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
            "runtime test requires a fresh directory"
        );
        let image = dir.join(NAME);
        let before = Stamp::read(image.symlink_metadata()?)?;
        let runtime = Runtime::mount(&dir, digest)?;
        ensure!(runtime.root() == mountpoint, "incorrect runtime target");
        runtime.check()?;
        crate::bundle::check_runtime(runtime.root())?;
        ensure!(
            !crate::bundle::driver_files()?.is_empty(),
            "missing host driver"
        );
        runtime.check()?;
        runtime.unmount()?;
        ensure!(
            mountpoint.symlink_metadata()?.dev() == parent.dev()
                && fs::read_dir(&mountpoint)?.next().is_none()
                && Stamp::read(image.symlink_metadata()?)? == before,
            "runtime cleanup or input identity check failed"
        );
        fs::remove_dir(mountpoint)?;
        Ok(())
    }
}
