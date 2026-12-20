//! Explicit authorization for one whole NVMe ext4 filesystem. The existing
//! filesystem stays private to the host; only a bound service scope appears
//! at /data. The existing host-wide lease inode is never replaced or cleared.

use super::*;

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(super) struct UnsafeCleanup;

#[cfg(target_os = "linux")]
impl std::fmt::Display for UnsafeCleanup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("whole disk cleanup incomplete")
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for UnsafeCleanup {}

fn wwid_digest(raw: &[u8]) -> Result<String> {
    let value = raw.strip_suffix(b"\n").context("invalid NVMe WWID")?;
    ensure!(
        (8..=512).contains(&value.len()) && value.iter().all(u8::is_ascii_graphic),
        "invalid NVMe WWID"
    );
    Ok(hex::encode(Sha256::digest(value)))
}

fn check_identity(
    volume: &Volume,
    nvme: bool,
    partition: bool,
    nsid: u32,
    wwid: &[u8],
) -> Result<()> {
    volume.validate()?;
    ensure!(
        volume.whole()
            && nvme
            && !partition
            && nsid != 0
            && nsid != u32::MAX
            && wwid_digest(wwid)?
                == volume
                    .wwid_sha256
                    .as_deref()
                    .context("missing disk identity")?,
        "whole disk identity mismatch"
    );
    Ok(())
}

pub(super) fn scope_name(volume: &Volume) -> Result<String> {
    volume.validate()?;
    ensure!(volume.whole(), "not a whole disk authorization");
    Ok(format!(
        ".actrium-storage-{}",
        volume
            .volume_uuid
            .context("missing volume identity")?
            .simple()
    ))
}

// This check runs against a noload, read-only mount before creating anything.
// Unknown root entries are left untouched and never become part of /data.
fn inspect_raw(
    root: &Path,
    namespace: &str,
    scope: &Binding<'_>,
    owner: (u32, u32),
) -> Result<(bool, (u64, u64))> {
    let root_md = root.symlink_metadata()?;
    ensure!(
        root_md.is_dir() && (root_md.uid(), root_md.gid()) == owner && root_md.mode() & 0o022 == 0,
        "untrusted whole disk root"
    );
    let lease = root.join(LEASES);
    let lease_md = lease.symlink_metadata()?;
    ensure!(
        lease_md.is_dir()
            && (lease_md.uid(), lease_md.gid()) == owner
            && lease_md.dev() == root_md.dev()
            && lease_md.mode() & 0o7777 == 0o700,
        "untrusted existing device leases"
    );
    let dir = root.join(namespace);
    match dir.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            ensure!(scope.initialize, "missing bound volume scope");
            Ok((false, (lease_md.dev(), lease_md.ino())))
        }
        Err(error) => Err(error.into()),
        Ok(md) => {
            ensure!(
                md.is_dir() && (md.uid(), md.gid()) == owner && md.dev() == root_md.dev(),
                "untrusted whole disk scope"
            );
            let placeholder = dir.join(LEASES);
            match placeholder.symlink_metadata() {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
                Ok(m) => ensure!(
                    m.is_dir()
                        && (m.uid(), m.gid()) == owner
                        && m.dev() == root_md.dev()
                        && m.mode() & 0o7777 == 0o700
                        && placeholder.read_dir()?.next().is_none(),
                    "unsafe device lease mountpoint"
                ),
            }
            Ok((bound(&dir, scope, owner)?, (lease_md.dev(), lease_md.ino())))
        }
    }
}

// A bind mount is only accepted when all three views refer to this disk and
// exact signed namespace. Any other alias or overmount fails closed.
fn mounts(table: &str, device: &str, namespace: &str) -> Result<Mount> {
    let root = format!("/{namespace}");
    let mut seen = [false; 3];
    let mut read_only = false;
    for line in table.lines() {
        let (left, right) = line.split_once(" - ").context("invalid mount table")?;
        let mut fields = left.split_ascii_whitespace();
        let dev = fields.nth(2).context("missing device")?;
        let mount_root = fields.next().context("missing mount root")?;
        let target = fields.next().context("missing mountpoint")?;
        let flags = fields.next().context("missing mount flags")?;
        let slot = match target {
            "/run/actrium/private-volume/volume" => Some((0, "/")),
            "/data" => Some((1, root.as_str())),
            "/data/nahwa-device-leases" => Some((2, "/nahwa-device-leases")),
            _ => None,
        };
        if slot.is_none() {
            ensure!(
                dev != device && !target.starts_with("/data/"),
                "overlapping data mount"
            );
            continue;
        }
        let (index, expected_root) = slot.unwrap();
        let has = |flag| flags.split(',').any(|v| v == flag);
        let mut details = right.split_ascii_whitespace();
        ensure!(
            !seen[index]
                && dev == device
                && mount_root == expected_root
                && details.next() == Some("ext4")
                && has("nodev")
                && has("nosuid")
                && has("noatime"),
            "unexpected whole disk mount"
        );
        let super_flags = details.nth(1).context("missing filesystem flags")?;
        let super_has = |flag| super_flags.split(',').any(|v| v == flag);
        if index == 0 && has("ro") {
            ensure!(
                has("noexec") && !has("rw") && super_has("ro"),
                "unsafe probe mount"
            );
            read_only = true;
        } else {
            ensure!(
                has("rw") && !has("ro") && !has("noexec") && super_has("rw"),
                "unsafe active mount"
            );
        }
        seen[index] = true;
    }
    match (seen, read_only) {
        ([false, false, false], false) => Ok(Mount::Absent),
        ([true, false, false], true) => Ok(Mount::Probe),
        ([true, true, true], false) => Ok(Mount::Active),
        _ => anyhow::bail!("incomplete whole disk mount"),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::{
        fs::fstatvfs,
        mount::{
            MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_change,
            unmount,
        },
    };
    use std::{
        fs::{File, OpenOptions},
        os::unix::fs::{DirBuilderExt, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt},
        path::PathBuf,
    };

    const PRIVATE: &str = "/run/actrium/private-volume";
    const SOURCE: &str = "/run/actrium/private-volume/volume";
    const DATA: &str = "/data";
    const LEASE_TARGET: &str = "/data/nahwa-device-leases";

    fn mkdir_private(path: &Path, parent: &Path) -> Result<()> {
        if !path.try_exists()? {
            fs::DirBuilder::new().mode(0o700).create(path)?;
        }
        let md = path.symlink_metadata()?;
        ensure!(
            md.is_dir()
                && md.uid() == 0
                && md.gid() == 0
                && md.mode() & 0o7777 == 0o700
                && md.dev() == parent.metadata()?.dev()
                && path.canonicalize()? == path,
            "untrusted private volume mountpoint"
        );
        Ok(())
    }

    struct Device {
        path: PathBuf,
        sys: PathBuf,
        node: File,
        number: String,
    }

    pub(in crate::volume) fn probe_authorized(volume: &Volume) -> Result<()> {
        Device::find(volume)?.metadata(volume)?;
        Ok(())
    }

    impl Device {
        fn check_identity(&self, volume: &Volume) -> Result<()> {
            let nvme = self.sys.join("device/subsystem").canonicalize()?
                == Path::new("/sys/class/nvme").canonicalize()?;
            let partition = self.sys.join("partition").try_exists()?;
            let nsid = fs::read_to_string(self.sys.join("nsid"))?.trim().parse()?;
            check_identity(
                volume,
                nvme,
                partition,
                nsid,
                &fs::read(self.sys.join("wwid"))?,
            )
        }

        fn find(volume: &Volume) -> Result<Self> {
            let mut selected = None;
            for item in Path::new("/sys/class/block").read_dir()? {
                let sys = item?.path().canonicalize()?;
                if sys.starts_with("/sys/devices/virtual") || sys.join("partition").try_exists()? {
                    continue;
                }
                let path = Path::new("/dev").join(sys.file_name().context("missing disk name")?);
                let md = path.symlink_metadata()?;
                let number = super::super::linux::device_number(md.rdev());
                ensure!(
                    md.file_type().is_block_device()
                        && md.uid() == 0
                        && fs::read_to_string(sys.join("dev"))?.trim() == number,
                    "untrusted disk node"
                );
                if !volume.matches(&super::super::linux::probe(&path)?)? {
                    continue;
                }
                ensure!(selected.is_none(), "duplicate data volume identity");
                for child in sys.read_dir()? {
                    let child = child?;
                    if child.file_type()?.is_dir() {
                        ensure!(
                            !child.path().join("partition").try_exists()?,
                            "disk has partitions"
                        );
                    }
                }
                ensure!(
                    sys.join("holders").read_dir()?.next().is_none()
                        && fs::read_to_string(sys.join("ro"))?.trim() == "0",
                    "occupied or protected data disk"
                );
                let node = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)?;
                ensure!(node.metadata()?.rdev() == md.rdev(), "disk changed");
                let device = Self {
                    path,
                    sys,
                    node,
                    number,
                };
                device.check_identity(volume)?;
                selected = Some(device);
            }
            selected.context("approved whole data disk is absent")
        }

        fn state(&self, namespace: &str) -> Result<Mount> {
            mounts(
                &fs::read_to_string("/proc/self/mountinfo")?,
                &self.number,
                namespace,
            )
        }

        fn metadata(&self, volume: &Volume) -> Result<bool> {
            let mut sb = [0; 256];
            self.node.read_exact_at(&mut sb, 1024)?;
            volume.needs_recovery(&sb)
        }

        fn mount(&self, volume: &Volume, probe: bool) -> Result<()> {
            let fd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW)
                .open(&self.path)?;
            let (opened, locked) = (fd.metadata()?, self.node.metadata()?);
            ensure!(
                opened.rdev() == locked.rdev() && opened.ino() == locked.ino(),
                "disk replaced"
            );
            drop(fd);
            self.check_identity(volume)?;
            ensure!(
                volume.matches(&super::super::linux::probe(&self.path)?)?,
                "disk changed"
            );
            let base = MountFlags::NOATIME | MountFlags::NOSUID | MountFlags::NODEV;
            let (flags, options) = if probe {
                (base | MountFlags::RDONLY | MountFlags::NOEXEC, c"noload")
            } else {
                (base, c"errors=remount-ro")
            };
            mount(&self.path, SOURCE, "ext4", flags, options)?;
            if let Err(error) = mount_change(SOURCE, MountPropagationFlags::PRIVATE) {
                if unmount(SOURCE, UnmountFlags::NOFOLLOW).is_err() {
                    return Err(UnsafeCleanup.into());
                }
                return Err(error.into());
            }
            Ok(())
        }

        fn check_scope(
            &self,
            volume: &Volume,
            namespace: &str,
            scope: &Binding<'_>,
        ) -> Result<(bool, (u64, u64))> {
            let root = File::open(SOURCE)?;
            ensure!(
                super::super::linux::device_number(root.metadata()?.dev()) == self.number,
                "disk changed"
            );
            let space = fstatvfs(root)?;
            volume.capacity(space.f_blocks, space.f_bavail, space.f_frsize)?;
            inspect_raw(Path::new(SOURCE), namespace, scope, (0, 0))
        }
    }

    fn same_inode(path: &Path, expected: (u64, u64)) -> Result<()> {
        let md = path.symlink_metadata()?;
        ensure!(
            md.is_dir() && (md.dev(), md.ino()) == expected,
            "device lease inode changed"
        );
        Ok(())
    }

    fn active(dev: &Device, namespace: &str, scope: &Binding<'_>, lease: (u64, u64)) -> Result<()> {
        ensure!(
            dev.state(namespace)? == Mount::Active,
            "incomplete whole disk mount"
        );
        same_inode(Path::new(LEASE_TARGET), lease)?;
        let source = Path::new(SOURCE).join(namespace);
        let expected = source.symlink_metadata()?;
        same_inode(Path::new(DATA), (expected.dev(), expected.ino()))?;
        ensure!(bound(Path::new(DATA), scope, (0, 0))?, "unbound data scope");
        Ok(())
    }

    pub(super) fn attach(
        volume: &Volume,
        service: &str,
        binding: &[u8; 32],
        initialize: bool,
        additional: Option<(&str, &[u8; 32])>,
    ) -> Result<()> {
        let namespace = scope_name(volume)?;
        let scope = Binding {
            service,
            identity: binding,
            additional,
            marker: volume.marker(service, binding)?,
            initialize,
            external_lease: true,
        };
        let base = Path::new("/run/actrium");
        let base_md = base.symlink_metadata()?;
        let target = Path::new(DATA).symlink_metadata()?;
        ensure!(
            rustix::process::geteuid().is_root()
                && base_md.is_dir()
                && base_md.uid() == 0
                && base_md.gid() == 0
                && base_md.mode() & 0o022 == 0
                && base.canonicalize()? == base
                && base_md.dev() == fs::metadata("/run")?.dev()
                && target.is_dir()
                && target.uid() == 0
                && target.gid() == 0
                && target.mode() & 0o7777 == 0o711
                && fs::metadata("/proc/self/ns/mnt")?.ino()
                    == fs::metadata("/proc/1/ns/mnt")?.ino(),
            "unsafe whole disk mountpoint"
        );
        mkdir_private(Path::new(PRIVATE), base)?;
        let dev = Device::find(volume)?;
        dev.node.try_lock().context("volume is being provisioned")?;
        match dev.state(&namespace)? {
            Mount::Active => {
                dev.check_identity(volume)?;
                let (_, lease) = dev.check_scope(volume, &namespace, &scope)?;
                return active(&dev, &namespace, &scope, lease);
            }
            Mount::Probe => anyhow::bail!("existing read-only data mount"),
            Mount::Absent => {}
        }
        mkdir_private(Path::new(SOURCE), Path::new(PRIVATE))?;
        ensure!(
            Path::new(SOURCE).read_dir()?.next().is_none()
                && Path::new(DATA).read_dir()?.next().is_none(),
            "data mountpoint occupied"
        );
        let recovery = dev.metadata(volume)?;
        dev.mount(volume, true)?;
        let checked = (|| {
            ensure!(
                dev.state(&namespace)? == Mount::Probe,
                "unexpected probe state"
            );
            dev.check_scope(volume, &namespace, &scope)
        })();
        unmount(SOURCE, UnmountFlags::NOFOLLOW).map_err(|_| UnsafeCleanup)?;
        let (existing, lease) = checked?;
        ensure!(
            additional.is_none() || existing,
            "cannot adopt an unbound disk scope"
        );
        ensure!(
            recovery == dev.metadata(volume)? && (!recovery || existing),
            "unbound or changed disk needs offline recovery"
        );
        dev.mount(volume, false)?;
        let mut data_mounted = false;
        let mut lease_mounted = false;
        let result = (|| {
            let observed = dev.check_scope(volume, &namespace, &scope)?;
            ensure!(
                observed == (existing, lease),
                "data disk changed during mount"
            );
            let directory = Path::new(SOURCE).join(&namespace);
            if !directory.try_exists()? {
                fs::DirBuilder::new().mode(0o700).create(&directory)?;
                File::open(SOURCE)?.sync_all()?;
            }
            mount_bind(&directory, DATA)?;
            data_mounted = true;
            mount_change(DATA, MountPropagationFlags::PRIVATE)?;
            if initialize && !existing {
                super::super::linux::bind_new(&scope.marker)?;
            }
            let placeholder = Path::new(LEASE_TARGET);
            if !placeholder.try_exists()? {
                fs::DirBuilder::new().mode(0o700).create(placeholder)?;
                File::open(DATA)?.sync_all()?;
            }
            let m = placeholder.symlink_metadata()?;
            ensure!(
                m.is_dir()
                    && m.uid() == 0
                    && m.gid() == 0
                    && m.mode() & 0o7777 == 0o700
                    && m.dev() == target_for_device(&dev)?
                    && placeholder.read_dir()?.next().is_none(),
                "unsafe device lease mountpoint"
            );
            let lease_source = Path::new(SOURCE).join(LEASES);
            same_inode(&lease_source, lease)?;
            mount_bind(&lease_source, placeholder)?;
            lease_mounted = true;
            mount_change(placeholder, MountPropagationFlags::PRIVATE)?;
            active(&dev, &namespace, &scope, lease)
        })();
        if result.is_err() {
            let mut cleanup_failed = false;
            if lease_mounted {
                cleanup_failed |= unmount(LEASE_TARGET, UnmountFlags::NOFOLLOW).is_err();
            }
            if data_mounted {
                cleanup_failed |= unmount(DATA, UnmountFlags::NOFOLLOW).is_err();
            }
            cleanup_failed |= unmount(SOURCE, UnmountFlags::NOFOLLOW).is_err();
            if cleanup_failed {
                return Err(UnsafeCleanup.into());
            }
        }
        result
    }

    fn target_for_device(dev: &Device) -> Result<u64> {
        let md = Path::new(SOURCE).metadata()?;
        ensure!(
            super::super::linux::device_number(md.dev()) == dev.number,
            "disk changed"
        );
        Ok(md.dev())
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::probe_authorized;

#[cfg(target_os = "linux")]
pub(super) fn attach(
    volume: &Volume,
    service: &str,
    binding: &[u8; 32],
    initialize: bool,
) -> Result<()> {
    linux::attach(volume, service, binding, initialize, None)
}

#[cfg(target_os = "linux")]
pub(crate) fn resume_pair(
    volume: &Volume,
    existing: (&str, &[u8; 32]),
    target: (&str, &[u8; 32]),
) -> Result<()> {
    linux::attach(volume, existing.0, existing.1, false, Some(target))
}

#[cfg(target_os = "linux")]
pub(super) fn adopt(
    volume: &Volume,
    existing: (&str, &[u8; 32]),
    target: (&str, &[u8; 32]),
) -> Result<()> {
    linux::attach(volume, existing.0, existing.1, true, Some(target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn volume() -> Volume {
        Volume {
            filesystem_uuid: Uuid::from_u128(1),
            partition_uuid: None,
            kind: Some(WHOLE_DISK.into()),
            volume_uuid: Some(Uuid::from_u128(2)),
            wwid_sha256: Some(wwid_digest(b"uuid.synthetic-namespace\n").unwrap()),
            minimum_bytes: 8192,
            free_bytes: 4096,
        }
    }

    #[test]
    fn signed_layout_has_no_partition_or_identity_fallback() -> Result<()> {
        let volume = volume();
        let fs = volume.filesystem_uuid;
        let whole = format!("UUID={fs}\nTYPE=ext4\n");
        assert!(volume.matches(&whole)?);
        assert!(!volume.matches(&whole.replace(&fs.to_string(), &Uuid::from_u128(3).to_string()))?);
        for suffix in [
            "PTTYPE=gpt\n",
            "PART_ENTRY_UUID=other\n",
            "PART_ENTRY_SCHEME=gpt\n",
            "TYPE=ext4\n",
        ] {
            assert!(volume.matches(&format!("{whole}{suffix}")).is_err());
        }
        assert!(volume.matches(&whole.replace("ext4", "xfs")).is_err());
        let service = format!("nahwa-{}", Uuid::from_u128(8).simple());
        let original = volume.marker(&service, &[1; 32])?;
        let mut value = serde_json::to_value(&volume)?;
        for (key, item) in [
            ("partition_uuid", serde_json::json!(Uuid::from_u128(5))),
            ("wwid_sha256", serde_json::json!("00".repeat(32))),
            ("wwid_sha256", serde_json::json!("AB".repeat(32))),
            ("kind", serde_json::json!("gpt")),
            ("volume_uuid", serde_json::json!(fs)),
        ] {
            let mut bad = value.clone();
            bad[key] = item;
            assert!(serde_json::from_value::<Volume>(bad)?.validate().is_err());
        }
        value["volume_uuid"] = Uuid::from_u128(6).to_string().into();
        assert_ne!(
            original,
            serde_json::from_value::<Volume>(value)?.marker(&service, &[1; 32])?
        );
        assert_ne!(original, volume.marker(&service, &[2; 32])?);
        Ok(())
    }

    #[test]
    fn wwid_is_exact_and_does_not_accept_fallback_values() -> Result<()> {
        let raw = b"uuid.synthetic-namespace\n";
        assert_eq!(
            wwid_digest(raw)?,
            hex::encode(Sha256::digest(&raw[..raw.len() - 1]))
        );
        for invalid in [
            b"".as_slice(),
            b"short\n",
            b"uuid.x y\n",
            b"uuid.one\n\n",
            b"uuid.one",
            b"uuid.\0xyz\n",
        ] {
            assert!(wwid_digest(invalid).is_err());
        }
        assert_ne!(
            wwid_digest(raw)?,
            wwid_digest(b"UUID.synthetic-namespace\n")?
        );
        let v = volume();
        check_identity(&v, true, false, 1, raw)?;
        for (nvme, partition, nsid, candidate) in [
            (false, false, 1, raw.as_slice()),
            (true, true, 1, raw.as_slice()),
            (true, false, 0, raw.as_slice()),
            (true, false, u32::MAX, raw.as_slice()),
            (true, false, 1, b"uuid.other-namespace\n".as_slice()),
        ] {
            assert!(check_identity(&v, nvme, partition, nsid, candidate).is_err());
        }
        Ok(())
    }

    #[test]
    fn private_mounts_reject_aliases_or_unprotected_views() -> Result<()> {
        let namespace = scope_name(&volume())?;
        let private = "10 1 8:0 / /run/actrium/private-volume/volume rw,nosuid,nodev,noatime - ext4 /dev/test rw\n";
        let data =
            format!("11 1 8:0 /{namespace} /data rw,nosuid,nodev,noatime - ext4 /dev/test rw\n");
        let lease = "12 11 8:0 /nahwa-device-leases /data/nahwa-device-leases rw,nosuid,nodev,noatime - ext4 /dev/test rw\n";
        let active = format!("{private}{data}{lease}");
        assert_eq!(mounts("", "8:0", &namespace)?, Mount::Absent);
        assert_eq!(mounts(&active, "8:0", &namespace)?, Mount::Active);
        let probe = private
            .replace("rw,", "ro,noexec,")
            .replace(" rw\n", " ro,noload\n");
        assert_eq!(mounts(&probe, "8:0", &namespace)?, Mount::Probe);
        for bad in [
            active.replace("nodev", "dev"),
            active.replace(&namespace, "other"),
            active.replace("/nahwa-device-leases /data", "/other /data"),
            format!("{active}13 1 8:0 / /alias rw,nodev,nosuid,noatime - ext4 /dev/test rw\n"),
            format!("{active}{lease}"),
            format!("{private}{data}"),
        ] {
            assert!(mounts(&bad, "8:0", &namespace).is_err());
        }
        Ok(())
    }

    #[test]
    fn populated_disk_is_preserved_and_reuses_existing_lease_inode() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let owner = (root.metadata()?.uid(), root.metadata()?.gid());
        fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        let lease = root.join(LEASES);
        fs::create_dir(&lease)?;
        fs::set_permissions(&lease, fs::Permissions::from_mode(0o700))?;
        fs::write(lease.join("old-record"), b"retain")?;
        fs::create_dir(root.join("models"))?;
        fs::write(root.join("models/weight"), b"immutable sentinel")?;
        let v = volume();
        let namespace = scope_name(&v)?;
        let service = format!("nahwa-{}", Uuid::from_u128(8).simple());
        let id = [9; 32];
        let scope = Binding {
            service: &service,
            identity: &id,
            additional: None,
            marker: v.marker(&service, &id)?,
            initialize: true,
            external_lease: true,
        };
        let lease_id = (lease.metadata()?.dev(), lease.metadata()?.ino());
        assert_eq!(
            inspect_raw(root, &namespace, &scope, owner)?,
            (false, lease_id)
        );
        assert_eq!(fs::read(root.join("models/weight"))?, b"immutable sentinel");
        assert_eq!(fs::read(lease.join("old-record"))?, b"retain");
        let dir = root.join(&namespace);
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o711))?;
        let save = |name: &Path, data: &[u8]| -> Result<()> {
            fs::write(name, data)?;
            fs::set_permissions(name, fs::Permissions::from_mode(0o600))?;
            Ok(())
        };
        save(&dir.join(MARKER), &scope.marker)?;
        fs::create_dir(dir.join(LEASES))?;
        fs::set_permissions(dir.join(LEASES), fs::Permissions::from_mode(0o700))?;
        assert_eq!(
            inspect_raw(root, &namespace, &scope, owner)?,
            (true, lease_id)
        );
        let svc = dir.join(&service);
        fs::create_dir(&svc)?;
        fs::set_permissions(&svc, fs::Permissions::from_mode(0o711))?;
        save(&svc.join(".enrollment"), &id)?;
        save(&svc.join(".prepared"), &id)?;
        let resume = Binding {
            initialize: false,
            ..scope
        };
        assert_eq!(
            inspect_raw(root, &namespace, &resume, owner)?,
            (true, lease_id)
        );
        let target = format!("nahwa-{}", Uuid::from_u128(22).simple());
        let target_id = [23; 32];
        let adopt = Binding {
            additional: Some((&target, &target_id)),
            initialize: true,
            ..resume
        };
        let target_root = dir.join(&target);
        fs::create_dir(&target_root)?;
        fs::set_permissions(&target_root, fs::Permissions::from_mode(0o711))?;
        save(&target_root.join(".enrollment"), &target_id)?;
        save(&target_root.join(".prepared"), &target_id)?;
        assert_eq!(
            inspect_raw(root, &namespace, &adopt, owner)?,
            (true, lease_id)
        );
        assert!(inspect_raw(root, &namespace, &resume, owner).is_err());
        save(&target_root.join(".enrollment"), &[24; 32])?;
        assert!(inspect_raw(root, &namespace, &adopt, owner).is_err());
        fs::remove_file(target_root.join(".prepared"))?;
        fs::remove_file(target_root.join(".enrollment"))?;
        fs::remove_dir(target_root)?;
        assert_eq!(fs::read(svc.join(".enrollment"))?, id);
        fs::set_permissions(&lease, fs::Permissions::from_mode(0o755))?;
        assert!(inspect_raw(root, &namespace, &resume, owner).is_err());
        fs::set_permissions(&lease, fs::Permissions::from_mode(0o700))?;
        save(&dir.join(MARKER), &[0; 32])?;
        assert!(inspect_raw(root, &namespace, &resume, owner).is_err());
        fs::remove_file(dir.join(MARKER))?;
        symlink(lease.join("old-record"), dir.join(MARKER))?;
        assert!(inspect_raw(root, &namespace, &resume, owner).is_err());
        assert_eq!(fs::read(lease.join("old-record"))?, b"retain");
        assert_eq!(fs::read(root.join("models/weight"))?, b"immutable sentinel");
        Ok(())
    }
}
