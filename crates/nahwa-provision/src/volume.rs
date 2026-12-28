//! Local storage selection is independent of enrollment and deployment approval.
//! An explicit volume must match both IDs. Only the known system disk may grow.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use uuid::Uuid;
mod system;

const MARKER: &str = ".actrium-volume";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Volume {
    pub(super) filesystem_uuid: Uuid,
    pub(super) partition_uuid: Uuid,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct LocalDisk {
    volume: Volume,
    system: bool,
    instance: Uuid,
}

impl LocalDisk {
    fn validate(&self, requested: Option<Volume>) -> Result<()> {
        self.volume.validate()?;
        ensure!(
            !self.instance.is_nil()
                && self.system == requested.is_none()
                && requested.is_none_or(|v| v == self.volume),
            "local storage selection changed"
        );
        Ok(())
    }

    fn marker(&self) -> Result<[u8; 32]> {
        Ok(Sha256::new()
            .chain_update(b"nahwa.local-disk/1\0")
            .chain_update(serde_json::to_vec(self)?)
            .finalize()
            .into())
    }
}

impl Volume {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            !self.filesystem_uuid.is_nil()
                && !self.filesystem_uuid.is_max()
                && !self.partition_uuid.is_nil()
                && !self.partition_uuid.is_max()
                && self.partition_uuid != self.filesystem_uuid,
            "invalid local volume selector"
        );
        Ok(())
    }

    // Use low-level blkid fields, never the udev cache or a label. Reject a
    // partial match as well as an ambiguous result across multiple partitions.
    fn matches(&self, probe: &str) -> Result<bool> {
        self.validate()?;
        let mut fields = BTreeMap::new();
        for line in probe.lines().filter(|line| !line.is_empty()) {
            let (key, value) = line.split_once('=').context("invalid partition probe")?;
            ensure!(
                fields.insert(key, value).is_none(),
                "ambiguous partition probe"
            );
        }
        let matches_id = |name: &str, id: Uuid| {
            fields
                .get(name)
                .is_some_and(|value| value.eq_ignore_ascii_case(&id.to_string()))
        };
        let fs = matches_id("UUID", self.filesystem_uuid);
        let part = matches_id("PART_ENTRY_UUID", self.partition_uuid);
        if !fs && !part {
            return Ok(false);
        }
        ensure!(
            fs && part
                && fields.get("TYPE") == Some(&"ext4")
                && fields.get("PART_ENTRY_SCHEME") == Some(&"gpt")
                && !fields.contains_key("PTTYPE"),
            "data volume identifiers or filesystem disagree"
        );
        Ok(true)
    }

    // Never replay a workload journal during volume admission.
    fn needs_recovery(&self, sb: &[u8; 256]) -> Result<bool> {
        let flags = u32::from_le_bytes(sb[96..100].try_into()?);
        let state = u16::from_le_bytes(sb[58..60].try_into()?);
        ensure!(
            sb[56..58] == [0x53, 0xef]
                && state & !1 == 0
                && &sb[104..120] == self.filesystem_uuid.as_bytes()
                && sb[208..224] == [0; 16]
                && sb[228..232] == [0; 4],
            "unsafe ext4 metadata"
        );
        Ok(state != 1 || flags & 4 != 0)
    }
}

#[derive(PartialEq, Eq, Debug)]
enum Mount {
    Absent,
    Probe,
    Active,
}

fn mounted(table: &str, device: &str, parent: &str) -> Result<Mount> {
    let mut state = Mount::Absent;
    for line in table.lines() {
        let (left, right) = line.split_once(" - ").context("invalid mount table")?;
        let mut fields = left.split_ascii_whitespace();
        let dev = fields.nth(2).context("missing device")?;
        let root = fields.next().context("missing root")?;
        let target = fields.next().context("missing mountpoint")?;
        ensure!(
            dev != parent && !target.starts_with("/data/"),
            "overlapping data mount"
        );
        if target != "/data" {
            ensure!(dev != device, "data volume already in use");
            continue;
        }
        let options = fields.next().context("missing mount flags")?;
        let has = |flag| options.split(',').any(|v| v == flag);
        let mut fs = right.split_ascii_whitespace();
        ensure!(
            state == Mount::Absent
                && dev == device
                && root == "/"
                && fs.next() == Some("ext4")
                && has("nosuid")
                && has("noatime")
                && has("nodev"),
            "disallowed data mount"
        );
        let super_flags = fs.nth(1).context("missing filesystem flags")?;
        let flag = |f| super_flags.split(',').any(|v| v == f);
        state = if has("ro") && !has("rw") && has("noexec") && flag("ro") && !flag("rw") {
            Mount::Probe
        } else {
            ensure!(
                has("rw") && !has("ro") && !has("noexec") && flag("rw") && !flag("ro"),
                "data volume requires writable and executable access"
            );
            Mount::Active
        };
    }
    Ok(state)
}

fn pin(path: &Path, owner: (u32, u32), device: u64, expected: &[u8; 32]) -> Result<()> {
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_file()
            && md.nlink() == 1
            && md.mode() & 0o7777 == 0o600
            && md.len() == 32
            && (md.uid(), md.gid()) == owner
            && md.dev() == device,
        "untrusted volume binding"
    );
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let opened = file.metadata()?;
    let mut data = Vec::new();
    file.take(33).read_to_end(&mut data)?;
    ensure!(
        opened.dev() == device && opened.ino() == md.ino() && data.as_slice() == expected,
        "different data volume binding"
    );
    Ok(())
}

// Both the read-only probe and the writable mount must start empty. After
// binding, allow only our exact marker and an empty ext4 lost+found.
fn bound(path: &Path, marker: &[u8; 32], owner: (u32, u32)) -> Result<bool> {
    let root = path.symlink_metadata()?;
    ensure!(
        (root.uid(), root.gid()) == owner
            && root.is_dir()
            && matches!(root.mode() & 0o7777, 0o700 | 0o711 | 0o755),
        "unsafe volume root"
    );
    let mut sealed = false;
    for entry in path.read_dir()? {
        let entry = entry?;
        let p = entry.path();
        let md = p.symlink_metadata()?;
        ensure!(
            (md.uid(), md.gid()) == owner && md.dev() == root.dev(),
            "unexpected volume owner or device"
        );
        if entry.file_name() == MARKER {
            pin(&p, owner, root.dev(), marker)?;
            ensure!(
                root.mode() & 0o7777 == 0o711,
                "invalid volume root permissions"
            );
            sealed = true;
        } else {
            ensure!(
                entry.file_name() == "lost+found"
                    && md.is_dir()
                    && md.mode() & 0o7777 == 0o700
                    && p.read_dir()?.next().is_none(),
                "unexpected data volume content"
            );
        }
    }
    Ok(sealed)
}

// A previously sealed local volume may contain packages and workload state.
// Its root and immutable placement marker must match before enabling writes.
fn check_existing(path: &Path, marker: &[u8; 32], owner: (u32, u32)) -> Result<()> {
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_dir() && (md.uid(), md.gid()) == owner && md.mode() & 0o7777 == 0o711,
        "invalid mounted root"
    );
    pin(&path.join(MARKER), owner, md.dev(), marker)
}

#[cfg(target_os = "linux")]
pub(super) use linux::prepare;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::{
        fs::{AtFlags, Mode, OFlags, fstatvfs, linkat, major, minor, openat},
        mount::{MountFlags, UnmountFlags, unmount},
    };
    use std::{
        fs::{File, Permissions},
        io::Write,
        os::unix::fs::{FileExt, FileTypeExt, PermissionsExt},
        path::PathBuf,
        process::Command,
    };

    const DATA: &str = "/data";

    fn empty(dir: &Path) -> Result<bool> {
        Ok(dir.read_dir()?.next().is_none())
    }

    pub(super) fn probe(path: &Path) -> Result<String> {
        let output = Command::new("/usr/bin/timeout")
            .env_clear()
            .args(["-k", "1", "5", "/usr/sbin/blkid", "-p", "-o", "export"])
            .args([
                "-s",
                "UUID",
                "-s",
                "TYPE",
                "-s",
                "PART_ENTRY_UUID",
                "-s",
                "PART_ENTRY_SCHEME",
                "-s",
                "PTTYPE",
            ])
            .arg(path)
            .output()?;
        ensure!(
            output.status.success()
                || (output.status.code() == Some(2) && output.stdout.is_empty()),
            "partition probe failed"
        );
        Ok(String::from_utf8(output.stdout)?)
    }

    pub(super) fn device_number(dev: u64) -> String {
        format!("{}:{}", major(dev), minor(dev))
    }

    // Restrict selection to one real disk with one partition. The boot disk
    // carries multiple verified volumes and can never satisfy this constraint.
    struct Partition {
        path: PathBuf,
        node: File,
        device: String,
        parent: String,
    }

    impl Partition {
        fn find(volume: &Volume, system_partition: Option<&Path>) -> Result<Self> {
            let mut selected = None;
            for item in Path::new("/sys/class/block").read_dir()? {
                let sys = item?.path().canonicalize()?;
                if sys.starts_with("/sys/devices/virtual") || !sys.join("partition").try_exists()? {
                    continue;
                }
                let disk = sys.parent().context("missing parent disk")?;
                let path = Path::new("/dev").join(sys.file_name().context("missing device name")?);
                let md = path.symlink_metadata()?;
                let device = device_number(md.rdev());
                ensure!(
                    md.file_type().is_block_device()
                        && md.uid() == 0
                        && fs::read_to_string(sys.join("dev"))?.trim() == device,
                    "untrusted partition node"
                );
                if !volume.matches(&probe(&path)?)? {
                    continue;
                }
                ensure!(selected.is_none(), "duplicate data volume identity");
                if let Some(expected) = system_partition {
                    ensure!(expected == path, "different system data partition");
                } else {
                    for entry in disk.read_dir()? {
                        let sibling = entry?;
                        if sibling.file_type()?.is_dir() && sibling.path() != sys {
                            ensure!(
                                !sibling.path().join("partition").try_exists()?,
                                "a dedicated disk is required"
                            );
                        }
                    }
                }
                for part in [&sys as &Path, disk] {
                    ensure!(
                        empty(&part.join("holders"))?
                            && fs::read_to_string(part.join("ro"))?.trim() == "0",
                        "occupied or protected data disk"
                    );
                }
                let parent = fs::read_to_string(disk.join("dev"))?.trim().to_owned();
                let node = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)?;
                ensure!(node.metadata()?.rdev() == md.rdev(), "partition changed");
                selected = Some(Self {
                    path,
                    node,
                    device,
                    parent,
                });
            }
            selected.context("selected data volume is absent")
        }

        fn state(&self) -> Result<Mount> {
            mounted(
                &fs::read_to_string("/proc/self/mountinfo")?,
                &self.device,
                &self.parent,
            )
        }

        fn metadata(&self, volume: &Volume) -> Result<bool> {
            let mut sb = [0; 256];
            self.node.read_exact_at(&mut sb, 1024)?;
            volume.needs_recovery(&sb)
        }

        fn attach(&self, volume: &Volume, probing: bool) -> Result<()> {
            ensure!(
                self.state()? == Mount::Absent && empty(Path::new(DATA))?,
                "data mountpoint occupied"
            );
            // Linux refuses O_EXCL on a block device already in use, even by
            // a mount outside this namespace. Release it before mount(2).
            let fd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW)
                .open(&self.path)?;
            let m = fd.metadata()?;
            ensure!(
                m.rdev() == self.node.metadata()?.rdev() && m.ino() == self.node.metadata()?.ino(),
                "partition replaced"
            );
            drop(fd);
            ensure!(volume.matches(&probe(&self.path)?)?, "data volume changed");
            let flags = MountFlags::NOATIME | MountFlags::NOSUID | MountFlags::NODEV;
            let (flags, options) = if probing {
                (flags | MountFlags::RDONLY | MountFlags::NOEXEC, c"noload")
            } else {
                (flags, c"errors=remount-ro")
            };
            rustix::mount::mount(&self.path, DATA, "ext4", flags, options)?;
            Ok(())
        }

        fn inspect(&self, marker: &[u8; 32], expected: Mount, resume: bool) -> Result<bool> {
            ensure!(self.state()? == expected, "unexpected data mount state");
            let root = File::open(DATA)?;
            ensure!(
                device_number(root.metadata()?.dev()) == self.device,
                "data device changed"
            );
            let space = fstatvfs(&root)?;
            ensure!(
                space.f_blocks > 0
                    && space.f_frsize > 0
                    && space.f_bavail <= space.f_blocks
                    && space.f_blocks.checked_mul(space.f_frsize).is_some(),
                "invalid data volume capacity"
            );
            if resume {
                check_existing(Path::new(DATA), marker, (0, 0))?;
                return Ok(true);
            }
            bound(Path::new(DATA), marker, (0, 0))
        }

        fn detach(&self) -> Result<()> {
            ensure!(
                device_number(Path::new(DATA).symlink_metadata()?.dev()) == self.device,
                "refusing to detach another mount"
            );
            unmount(DATA, UnmountFlags::NOFOLLOW)?;
            Ok(())
        }
    }

    pub(super) fn bind_new(seal: &[u8; 32]) -> Result<()> {
        let root = File::open(DATA)?;
        root.set_permissions(Permissions::from_mode(0o711))?;
        // Publish the sealed inode without overwriting any named file.
        let mut file = File::from(openat(
            &root,
            ".",
            OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        file.write_all(seal)?;
        file.sync_all()?;
        linkat(&file, "", &root, MARKER, AtFlags::EMPTY_PATH)?;
        root.sync_all()?;
        Ok(())
    }

    pub(crate) fn prepare(requested: Option<Volume>) -> Result<u64> {
        use crate::{state::POOL, vm_capacity};
        let pin = Path::new(POOL).join("control/local-data.json");
        let saved = match pin.symlink_metadata() {
            Ok(_) => Some(serde_json::from_slice::<LocalDisk>(
                &crate::enrollment::read_disk_pin(&pin)?,
            )?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if let Some(record) = &saved {
            record.validate(requested)?;
        }
        if let Some(v) = requested {
            v.validate()?;
        }
        let target = Path::new(DATA).symlink_metadata()?;
        ensure!(
            rustix::process::geteuid().is_root()
                && target.is_dir()
                && target.uid() == 0
                && target.gid() == 0
                && target.mode() & 0o7777 == 0o711
                && fs::metadata("/proc/self/ns/mnt")?.ino()
                    == fs::metadata("/proc/1/ns/mnt")?.ino(),
            "unsafe data mountpoint or private mount namespace"
        );
        ensure!(empty(Path::new(DATA))?, "data mountpoint occupied");
        let (volume, system_path) = if let Some(v) = requested {
            (v, None)
        } else {
            let (v, path) = system::resolve(saved.as_ref().map(|old| old.volume))?;
            (v, Some(path))
        };
        let resume = saved.is_some();
        let disk = saved.unwrap_or_else(|| LocalDisk {
            volume,
            system: system_path.is_some(),
            instance: Uuid::new_v4(),
        });
        disk.validate(requested)?;
        let marker = disk.marker()?;
        let volume = &disk.volume;
        let dev = Partition::find(volume, system_path.as_deref())?;
        dev.node.try_lock().context("volume is being provisioned")?;
        ensure!(
            dev.state()? == Mount::Absent,
            "data volume is already mounted"
        );
        ensure!(!dev.metadata(volume)?, "data volume needs offline recovery");
        dev.attach(volume, true)?;
        let checked = dev.inspect(&marker, Mount::Probe, resume);
        dev.detach()?;
        ensure!(
            checked? == resume && !dev.metadata(volume)?,
            "data volume already enrolled or changed"
        );
        dev.attach(volume, false)?;
        let result = (|| {
            ensure!(
                dev.inspect(&marker, Mount::Active, resume)? == resume,
                "volume changed during mount"
            );
            if !resume {
                bind_new(&marker)?;
            }
            ensure!(
                dev.inspect(&marker, Mount::Active, resume)?,
                "unbound writable data volume"
            );
            let space = fstatvfs(File::open(DATA)?)?;
            let bytes = space
                .f_bavail
                .checked_mul(space.f_frsize)
                .context("invalid storage size")?;
            ensure!(
                bytes > 0 && bytes <= i64::MAX as u64,
                "no usable data storage"
            );
            if !resume {
                crate::enrollment::save_disk_pin(&pin, &serde_json::to_vec(&disk)?)?;
            }
            let device = fs::metadata(DATA)?.dev();
            crate::boot::store(
                Path::new("/run/actrium"),
                "data-device",
                device.to_string().as_bytes(),
                0o644,
            )?;
            ensure!(
                vm_capacity::mounted_data()?.0 == device,
                "local mount changed"
            );
            Ok(bytes)
        })();
        if result.is_err() {
            let _ = fs::remove_file(vm_capacity::DATA_DEVICE);
            dev.detach()?;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn spec() -> Volume {
        Volume {
            filesystem_uuid: Uuid::new_v4(),
            partition_uuid: Uuid::new_v4(),
        }
    }

    fn directory() -> String {
        format!("nahwa-{}", Uuid::new_v4().simple())
    }

    #[test]
    fn local_pin_never_falls_back_between_external_and_system_storage() -> Result<()> {
        let v = spec();
        let mut local = LocalDisk {
            volume: v,
            system: false,
            instance: Uuid::new_v4(),
        };
        local.validate(Some(v))?;
        assert!(local.validate(None).is_err());
        assert!(local.validate(Some(spec())).is_err());
        let tag = local.marker()?;
        local.system = true;
        local.validate(None)?;
        assert!(local.validate(Some(v)).is_err());
        assert_ne!(tag, local.marker()?);
        for bad in [Uuid::nil(), Uuid::max(), v.filesystem_uuid] {
            assert!(
                Volume {
                    partition_uuid: bad,
                    ..v
                }
                .validate()
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn reject_ambiguous_signatures_and_partial_identifiers() -> Result<()> {
        let v = spec();
        let output = format!(
            "UUID={}\nTYPE=ext4\nPART_ENTRY_UUID={}\nPART_ENTRY_SCHEME=gpt\n",
            v.filesystem_uuid, v.partition_uuid
        );
        assert!(v.matches(&output)?);
        assert!(!spec().matches(&output)?);
        for changed in [
            output.replace("gpt", "dos"),
            output.replace("ext4", "ext3"),
            output.replace(&v.partition_uuid.to_string(), ""),
            output.replace(&v.filesystem_uuid.to_string(), ""),
            format!("{output}TYPE=ext4\n"),
            format!("{output}PTTYPE=dos\n"),
        ] {
            assert!(v.matches(&changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn reject_external_journal_or_volume_substitution() -> Result<()> {
        let v = spec();
        let mut sb = [0; 256];
        sb[56..59].copy_from_slice(&[0x53, 0xef, 1]);
        sb[104..120].copy_from_slice(v.filesystem_uuid.as_bytes());
        assert!(!v.needs_recovery(&sb)?);
        sb[96] = 4;
        assert!(v.needs_recovery(&sb)?);
        for index in [56, 58, 104, 208, 228] {
            let mut changed = sb;
            changed[index] ^= 2;
            assert!(v.needs_recovery(&changed).is_err());
        }
        Ok(())
    }

    #[test]
    fn mount_must_be_unique_and_fit_the_current_phase() -> Result<()> {
        let active = "4 1 8:1 / /data rw,nosuid,noatime,nodev shared:4 - ext4 /dev/test rw\n";
        let check = |s: &str| mounted(s, "8:1", "8:0");
        assert_eq!(check("")?, Mount::Absent);
        assert_eq!(check(active)?, Mount::Active);
        let probe = active
            .replace("rw,", "ro,noexec,")
            .replace(" rw\n", " ro,noload\n");
        assert_eq!(check(&probe)?, Mount::Probe);
        for (from, to) in [
            ("8:1", "8:2"),
            (" / ", " /sub "),
            ("/data", "/elsewhere"),
            ("nosuid", "suid"),
            (",nodev", ""),
            ("rw,", "rw,noexec,"),
            ("ext4", "xfs"),
            (" rw\n", " ro\n"),
        ] {
            assert!(check(&active.replace(from, to)).is_err());
        }
        assert!(check(&probe.replace(",nodev", "")).is_err());
        for next in [
            active.to_string(),
            active.replace("/data", "/data/extra"),
            active.replace("/data", "/alias"),
            active.replace("8:1", "8:0").replace("/data", "/boot"),
        ] {
            assert!(check(&format!("{active}{next}")).is_err());
        }
        Ok(())
    }

    #[test]
    fn existing_data_requires_the_same_placement_and_private_marker() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let md = dir.metadata()?;
        let owner = (md.uid(), md.gid());
        fs::set_permissions(dir, fs::Permissions::from_mode(0o711))?;
        fs::create_dir(dir.join(directory()))?;
        let seal = dir.join(MARKER);
        assert!(check_existing(dir, &[1; 32], owner).is_err());
        fs::write(&seal, [1; 32])?;
        fs::set_permissions(&seal, fs::Permissions::from_mode(0o600))?;
        check_existing(dir, &[1; 32], owner)?;
        assert!(bound(dir, &[1; 32], owner).is_err());
        assert!(check_existing(dir, &[2; 32], owner).is_err());
        fs::hard_link(&seal, dir.join("alias"))?;
        assert!(check_existing(dir, &[1; 32], owner).is_err());
        Ok(())
    }

    #[test]
    fn fresh_mount_rejects_existing_or_ambiguous_data() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let md = dir.metadata()?;
        let owner = (md.uid(), md.gid());
        fs::set_permissions(dir, fs::Permissions::from_mode(0o711))?;
        let lost = dir.join("lost+found");
        fs::create_dir(&lost)?;
        fs::set_permissions(&lost, fs::Permissions::from_mode(0o700))?;
        assert!(!bound(dir, &[1; 32], owner)?);
        fs::write(lost.join("old"), "old")?;
        assert!(bound(dir, &[1; 32], owner).is_err());
        fs::remove_file(lost.join("old"))?;
        let seal = dir.join(MARKER);
        fs::write(&seal, [1; 32])?;
        fs::set_permissions(&seal, fs::Permissions::from_mode(0o600))?;
        assert!(bound(dir, &[1; 32], owner)?);
        assert!(bound(dir, &[2; 32], owner).is_err());
        fs::remove_file(&seal)?;
        symlink(&lost, &seal)?;
        assert!(bound(dir, &[1; 32], owner).is_err());
        fs::remove_file(&seal)?;
        fs::create_dir(dir.join(directory()))?;
        assert!(bound(dir, &[1; 32], owner).is_err());
        Ok(())
    }
}
