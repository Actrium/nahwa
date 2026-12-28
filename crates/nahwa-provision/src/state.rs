//! The image builder creates the filesystem. Never initialize guest disks here.
use anyhow::{Result, ensure};
use std::path::{Path, PathBuf};

pub(super) const MOUNT: &str = "/var/lib/actrium";
pub(super) const POOL: &str = "/var/lib/actrium/pool";

fn device_path(raw: &str) -> Result<PathBuf> {
    let dev = Path::new(raw.trim_end_matches('\n'));
    ensure!(
        dev.parent() == Some(Path::new("/dev"))
            && dev
                .file_name()
                .is_some_and(|n| n.as_encoded_bytes().iter().all(u8::is_ascii_alphanumeric)),
        "invalid state device"
    );
    Ok(dev.to_owned())
}

#[cfg(target_os = "linux")]
pub(super) fn mount() -> Result<()> {
    use rustix::mount::MountFlags;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt},
    };
    let path = Path::new(MOUNT);
    // The measured initramfs selected partition 5 on the verified root disk.
    let dev = device_path(&fs::read_to_string("/run/actrium/state-device")?)?;
    let node = dev.symlink_metadata()?;
    ensure!(
        node.file_type().is_block_device() && node.uid() == 0 && dev.canonicalize()? == dev,
        "unexpected state partition node"
    );
    let sys = Path::new("/sys/class/block").join(dev.file_name().unwrap());
    let meta = fs::read_to_string(sys.join("uevent"))?;
    ensure!(
        meta.lines().any(|s| s == "PARTNAME=actrium-state")
            && fs::read_to_string(sys.join("partition"))?.trim() == "5"
            && fs::read_to_string(sys.join("size"))?.trim() == "2097152"
            && fs::read_to_string(sys.join("dev"))?.trim()
                == format!(
                    "{}:{}",
                    rustix::fs::major(node.rdev()),
                    rustix::fs::minor(node.rdev())
                ),
        "unexpected system state partition"
    );
    if !path.try_exists()? {
        fs::DirBuilder::new().mode(0o755).create(path)?;
    }
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0 && path.canonicalize()? == path,
        "unsafe state mountpoint"
    );
    if md.dev() == fs::metadata("/var/lib")?.dev() {
        ensure!(
            fs::read_dir(path)?.next().is_none(),
            "state mountpoint occupied"
        );
        rustix::mount::mount(
            &dev,
            path,
            "ext4",
            MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC | MountFlags::NOATIME,
            c"errors=remount-ro",
        )?;
    }
    let mounted = path.symlink_metadata()?;
    ensure!(
        mounted.dev() == node.rdev()
            && mounted.uid() == 0
            && mounted.gid() == 0
            && mounted.mode() & 0o7022 == 0
            && mounted.mode() & 1 == 1,
        "wrong system state mount"
    );
    validate_mount(&fs::read_to_string("/proc/self/mountinfo")?, &dev)?;
    Ok(())
}

fn validate_mount(table: &str, device: &Path) -> Result<()> {
    let mut seen = false;
    for line in table.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            anyhow::bail!("invalid mount table")
        };
        let mut fields = left.split_ascii_whitespace().skip(3);
        let root = fields.next();
        let Some(target) = fields.next() else {
            anyhow::bail!("missing mount point")
        };
        ensure!(
            !target.starts_with("/var/lib/actrium/"),
            "nested state mount"
        );
        if target != MOUNT {
            continue;
        }
        let options = fields.next().unwrap_or_default();
        let mut fs = right.split_ascii_whitespace();
        ensure!(
            !seen
                && root == Some("/")
                && fs.next() == Some("ext4")
                && fs.next() == device.to_str()
                && ["rw", "nodev", "nosuid", "noexec"]
                    .iter()
                    .all(|n| options.split(',').any(|v| v == *n)),
            "unexpected state filesystem"
        );
        seen = true;
    }
    ensure!(seen, "missing system state mount");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn state_is_a_dedicated_non_executable_mount() -> Result<()> {
        let dev = device_path("/dev/nvme0n1p5\n")?;
        let table = "7 1 8:5 / /var/lib/actrium rw,nosuid,nodev,noexec - ext4 /dev/nvme0n1p5 rw";
        validate_mount(table, &dev)?;
        for bad in [
            table.replace("noexec", "exec"),
            table.replace("rw", "ro"),
            table.replace("ext4", "tmpfs"),
            table.replace("p5", "p4"),
            table.replace(" / /", " /pool /"),
            format!("{table}\n{table}"),
        ] {
            assert!(validate_mount(&bad, &dev).is_err());
        }
        assert!(device_path("/dev/../tmp/file").is_err());
        assert!(device_path("/dev/disk/by-label/actrium-state").is_err());
        Ok(())
    }
}
