//! Admit only the preformatted volume explicitly named by the signed enrollment.
//! UUIDs and this local marker prevent accidental reuse. They cannot authenticate
//! restored storage or replace a fresh registration and external authorization.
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

#[cfg(any(test, target_os = "linux"))]
mod whole;

const MARKER: &str = ".actrium-volume";
const LEASES: &str = "nahwa-device-leases";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Volume {
    #[serde(deserialize_with = "canonical_uuid")]
    pub filesystem_uuid: Uuid,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_uuid"
    )]
    pub partition_uuid: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_string"
    )]
    kind: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_uuid"
    )]
    volume_uuid: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_string"
    )]
    wwid_sha256: Option<String>,
    pub minimum_bytes: u64,
    pub free_bytes: u64,
}

const WHOLE_DISK: &str = "whole-disk-ext4-nvme-wwid-v1";

fn canonical_uuid<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Uuid, D::Error> {
    let text = String::deserialize(d)?;
    Uuid::try_parse(&text)
        .ok()
        .filter(|id| !id.is_nil() && !id.is_max() && id.to_string() == text)
        .ok_or_else(|| serde::de::Error::custom("noncanonical volume UUID"))
}

fn optional_uuid<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Uuid>, D::Error> {
    canonical_uuid(d).map(Some)
}

fn optional_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl Volume {
    #[cfg(target_os = "linux")]
    pub(super) fn fresh_partition(filesystem: Uuid, partition: Uuid, bytes: u64, free_bytes: u64) -> Result<Self> {
        let volume = Self {
            filesystem_uuid: filesystem, partition_uuid: Some(partition), kind: None,
            wwid_sha256: None, volume_uuid: None, minimum_bytes: bytes,
            free_bytes,
        };
        volume.validate()?;
        Ok(volume)
    }

    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            !self.filesystem_uuid.is_nil()
                && !self.filesystem_uuid.is_max()
                && self.free_bytes > 0
                && self.free_bytes <= self.minimum_bytes,
            "invalid volume authorization"
        );
        match self.kind.as_deref() {
            None => ensure!(
                self.partition_uuid
                    .is_some_and(|v| !v.is_nil() && !v.is_max() && v != self.filesystem_uuid)
                    && self.volume_uuid.is_none()
                    && self.wwid_sha256.is_none(),
                "invalid partition authorization"
            ),
            Some(WHOLE_DISK) => ensure!(
                self.partition_uuid.is_none()
                    && self
                        .volume_uuid
                        .is_some_and(|v| !v.is_nil() && !v.is_max() && v != self.filesystem_uuid)
                    && self.wwid_sha256.as_deref().is_some_and(|v| {
                        v.len() == 64
                            && v.bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                            && v.bytes().any(|b| b != b'0')
                    }),
                "invalid whole disk authorization"
            ),
            _ => anyhow::bail!("unknown volume authorization"),
        }
        Ok(())
    }

    pub(super) fn whole(&self) -> bool {
        self.kind.as_deref() == Some(WHOLE_DISK)
    }

    fn marker(&self, directory: &str, binding: &[u8; 32]) -> Result<[u8; 32]> {
        self.validate()?;
        let name = directory
            .strip_prefix("nahwa-")
            .context("invalid service directory")?;
        let id = Uuid::try_parse(name)?;
        ensure!(
            !id.is_nil() && id.simple().to_string() == name && *binding != [0; 32],
            "invalid volume authorization"
        );
        let mut h = Sha256::new();
        if let Some(partition) = self.partition_uuid {
            h.update(b"nahwa.volume/1\0");
            h.update(self.filesystem_uuid.as_bytes());
            h.update(partition.as_bytes());
        } else {
            h.update(b"nahwa.whole-volume/1\0");
            h.update(self.filesystem_uuid.as_bytes());
            h.update(
                self.volume_uuid
                    .context("missing volume identity")?
                    .as_bytes(),
            );
            h.update(hex::decode(
                self.wwid_sha256
                    .as_deref()
                    .context("missing disk identity")?,
            )?);
        }
        h.update(binding);
        h.update(directory.as_bytes());
        Ok(h.finalize().into())
    }

    fn capacity(&self, blocks: u64, available: u64, unit: u64) -> Result<()> {
        ensure!(
            available <= blocks
                && blocks
                    .checked_mul(unit)
                    .is_some_and(|n| n >= self.minimum_bytes)
                && available
                    .checked_mul(unit)
                    .is_some_and(|n| n >= self.free_bytes),
            "insufficient or invalid data volume capacity"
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
        if self.whole() {
            if !fs {
                return Ok(false);
            }
            ensure!(
                fields.get("TYPE") == Some(&"ext4")
                    && !fields.contains_key("PART_ENTRY_UUID")
                    && !fields.contains_key("PART_ENTRY_SCHEME")
                    && !fields.contains_key("PTTYPE"),
                "whole disk filesystem or layout disagree"
            );
            return Ok(true);
        }
        let part = matches_id(
            "PART_ENTRY_UUID",
            self.partition_uuid.context("missing partition")?,
        );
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

    // Do not replay an external journal. A dirty filesystem can only be
    // recovered after its existing service binding was seen on a noload mount.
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

struct Binding<'a> {
    service: &'a str,
    identity: &'a [u8; 32],
    additional: Option<(&'a str, &'a [u8; 32])>,
    marker: [u8; 32],
    initialize: bool,
    // The caller has verified an existing host lease directory and its bind
    // mount. Reusing that exact inode preserves quarantine across upgrades.
    external_lease: bool,
}

// First use admits an empty ext4 filesystem only. Without an invitation,
// both enrollment markers must already exist before any writable mount.
fn bound(path: &Path, binding: &Binding<'_>, owner: (u32, u32)) -> Result<bool> {
    let trusted = |m: &fs::Metadata| (m.uid(), m.gid()) == owner;
    let root = path.symlink_metadata()?;
    ensure!(
        trusted(&root) && root.is_dir() && matches!(root.mode() & 0o7777, 0o700 | 0o711 | 0o755),
        "unsafe volume root"
    );
    let mut sealed = false;
    let mut interrupted = false;
    let (mut enrolled, mut leases) = (false, false);
    for entry in path.read_dir()? {
        let entry = entry?;
        let p = entry.path();
        let md = p.symlink_metadata()?;
        ensure!(
            trusted(&md) && md.dev() == root.dev(),
            "unexpected volume owner or device"
        );
        let name = entry.file_name();
        let mode = md.mode() & 0o7777;
        if name == MARKER {
            pin(&p, owner, root.dev(), &binding.marker)?;
            sealed = true;
        } else if name == "lost+found" {
            ensure!(
                md.is_dir() && mode == 0o700 && p.read_dir()?.next().is_none(),
                "volume contains recovered data"
            );
        } else if name == LEASES {
            ensure!(md.is_dir() && mode == 0o700, "untrusted lease directory");
            leases = true;
        } else {
            ensure!(md.is_dir(), "unexpected data volume content");
            let identity = if name == binding.service {
                binding.identity
            } else {
                binding
                    .additional
                    .filter(|(service, _)| name == *service)
                    .map(|(_, identity)| identity)
                    .context("unexpected data volume content")?
            };
            // Power can fail after mkdir(0700) or chmod(0711), before the
            // atomic enrollment pin. Neither a lease nor any service file
            // can exist at this point. Recheck the volume seal below.
            if binding.initialize && matches!(mode, 0o700 | 0o711) && p.read_dir()?.next().is_none()
            {
                interrupted = true;
                continue;
            }
            ensure!(mode == 0o711, "unexpected service directory permissions");
            pin(&p.join(".enrollment"), owner, root.dev(), identity)?;
            let prepared = p.join(".prepared");
            if !binding.initialize
                || !matches!(prepared.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                pin(&prepared, owner, root.dev(), identity)?;
            }
            enrolled = true;
        }
    }
    ensure!(
        !interrupted || (sealed && (!leases || binding.external_lease)),
        "untrusted partial enrollment"
    );
    ensure!(
        (sealed && root.mode() & 0o7777 == 0o711) || (!sealed && !enrolled && !leases),
        "unbound or inaccessible data volume"
    );
    ensure!(
        (binding.initialize && (!leases || binding.external_lease))
            || (sealed && enrolled && leases),
        "incomplete volume enrollment"
    );
    Ok(sealed)
}

#[cfg(target_os = "linux")]
pub(super) fn probe_authorized(volume: &Volume) -> Result<()> {
    if volume.whole() {
        whole::probe_authorized(volume)
    } else {
        linux::probe_authorized(volume)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn mount(volume: &Volume, service: &str, binding: &[u8; 32]) -> Result<()> {
    if volume.whole() {
        whole::attach(volume, service, binding, true)
    } else {
        linux::attach(volume, service, binding, linux::MountPolicy::Initialize)
    }
}

/// Initialize only the preformatted partition named by the current approval.
/// The caller verifies the host and the control-plane attachment separately.
#[cfg(target_os = "linux")]
pub(super) fn mount_fresh(volume: &Volume, service: &str, binding: &[u8; 32]) -> Result<()> {
    ensure!(
        !volume.whole(),
        "fresh enrollment requires a dedicated ext4 partition"
    );
    linux::attach(volume, service, binding, linux::MountPolicy::Fresh)
}

#[cfg(target_os = "linux")]
pub(super) use whole::resume_pair;

#[cfg(target_os = "linux")]
pub(super) fn adopt(
    volume: &Volume,
    existing: (&str, &[u8; 32]),
    target: (&str, &[u8; 32]),
) -> Result<()> {
    if existing == target {
        return mount(volume, existing.0, existing.1);
    }
    ensure!(
        volume.whole(),
        "a new Service slot requires an existing whole-disk scope"
    );
    // Validate the new slot using the same name and binding rules as an
    // ordinary mount. The old scope still supplies the actual disk marker.
    volume.marker(target.0, target.1)?;
    whole::adopt(volume, existing, target)
}

#[cfg(target_os = "linux")]
pub(super) fn resume(volume: &Volume, service: &str, binding: &[u8; 32]) -> Result<()> {
    if volume.whole() {
        whole::attach(volume, service, binding, false)
    } else {
        linux::attach(volume, service, binding, linux::MountPolicy::Resume)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn unsafe_whole_mount(volume: &Volume) -> Result<bool> {
    // A private mount must not survive a failed authorization attempt. In
    // particular, do not hide a failed cleanup behind registration-only mode.
    private_mount_present(
        &fs::read_to_string("/proc/self/mountinfo")?,
        &whole::scope_name(volume)?,
    )
}

#[cfg(any(test, target_os = "linux"))]
fn private_mount_present(mounts: &str, namespace: &str) -> Result<bool> {
    let scope = format!("/{namespace}");
    for line in mounts.lines() {
        let (left, _) = line.split_once(" - ").context("invalid mount table")?;
        let mut fields = left.split_ascii_whitespace();
        let root = fields.nth(3).context("missing mount root")?;
        let target = fields.next().context("missing mountpoint")?;
        if target == "/run/actrium/private-volume/volume"
            || (target == "/data" && root == scope)
            || target == "/data/nahwa-device-leases"
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
pub(super) fn cleanup_failed(error: &anyhow::Error) -> bool {
    error.is::<whole::UnsafeCleanup>()
}

#[cfg(target_os = "linux")]
mod linux {
    pub(super) fn probe_authorized(volume: &Volume) -> Result<()> {
        Partition::find(volume)?.metadata(volume)?;
        Ok(())
    }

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
        fn find(volume: &Volume) -> Result<Self> {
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
                for entry in disk.read_dir()? {
                    let sibling = entry?;
                    if sibling.file_type()?.is_dir() && sibling.path() != sys {
                        ensure!(
                            !sibling.path().join("partition").try_exists()?,
                            "a dedicated disk is required"
                        );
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
            selected.context("approved data volume is absent")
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

        fn inspect(&self, volume: &Volume, binding: &Binding<'_>, expected: Mount) -> Result<bool> {
            ensure!(self.state()? == expected, "unexpected data mount state");
            let root = File::open(DATA)?;
            ensure!(
                device_number(root.metadata()?.dev()) == self.device,
                "data device changed"
            );
            let space = fstatvfs(&root)?;
            volume.capacity(space.f_blocks, space.f_bavail, space.f_frsize)?;
            bound(Path::new(DATA), binding, (0, 0))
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

    #[derive(Clone, Copy, Eq, PartialEq)]
    pub(super) enum MountPolicy {
        Initialize,
        Fresh,
        Resume,
    }

    pub(super) fn attach(
        volume: &Volume,
        service: &str,
        binding: &[u8; 32],
        policy: MountPolicy,
    ) -> Result<()> {
        let initialize = policy != MountPolicy::Resume;
        let scope = Binding {
            service,
            identity: binding,
            additional: None,
            marker: volume.marker(service, binding)?,
            initialize,
            external_lease: false,
        };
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
        let dev = Partition::find(volume)?;
        dev.node.try_lock().context("volume is being provisioned")?;
        let active = || -> Result<()> {
            ensure!(
                dev.inspect(volume, &scope, Mount::Active)?,
                "unbound writable data volume"
            );
            Ok(())
        };
        match dev.state()? {
            Mount::Active => {
                ensure!(
                    policy != MountPolicy::Fresh,
                    "fresh volume is already mounted"
                );
                return active();
            }
            Mount::Probe => anyhow::bail!("existing read-only data mount"),
            Mount::Absent => {}
        }
        let recovery = dev.metadata(volume)?;
        dev.attach(volume, true)?;
        let checked = dev.inspect(volume, &scope, Mount::Probe);
        dev.detach()?;
        let existing = checked?;
        ensure!(
            policy != MountPolicy::Fresh || (!existing && !recovery),
            "fresh volume already has an enrollment or needs offline recovery"
        );
        ensure!(
            recovery == dev.metadata(volume)? && (!recovery || existing),
            "unbound or changed volume needs offline recovery"
        );
        dev.attach(volume, false)?;
        let result = (|| {
            ensure!(
                dev.inspect(volume, &scope, Mount::Active)? == existing,
                "data volume changed during mount"
            );
            if initialize && !existing {
                bind_new(&scope.marker)?;
            }
            active()
        })();
        if result.is_err() {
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
            partition_uuid: Some(Uuid::new_v4()),
            kind: None,
            volume_uuid: None,
            wwid_sha256: None,
            minimum_bytes: 8192,
            free_bytes: 4096,
        }
    }

    fn directory() -> String {
        format!("nahwa-{}", Uuid::new_v4().simple())
    }

    #[test]
    fn approval_is_scoped_to_one_partition_filesystem_and_service() -> Result<()> {
        let mut v = spec();
        let mut value = serde_json::to_value(&v)?;
        let mut alternate = value.clone();
        alternate["partition_uuid"] = v.partition_uuid.unwrap().simple().to_string().into();
        assert!(serde_json::from_value::<Volume>(alternate).is_err());
        value["extra"] = true.into();
        assert!(serde_json::from_value::<Volume>(value).is_err());
        let name = directory();
        let tag = v.marker(&name, &[1; 32])?;
        assert_ne!(tag, v.marker(&name, &[2; 32])?);
        assert_ne!(tag, v.marker(&directory(), &[1; 32])?);
        assert!(v.marker(&name, &[0; 32]).is_err());
        for invalid in ["/data", "nahwa-../", LEASES, "nahwa-"] {
            assert!(v.marker(invalid, &[1; 32]).is_err());
        }
        v.partition_uuid = Some(v.filesystem_uuid);
        assert!(v.marker(&name, &[1; 32]).is_err());
        Ok(())
    }

    #[test]
    fn reject_ambiguous_signatures_and_undersized_or_overflowing_filesystems() -> Result<()> {
        let v = spec();
        let output = format!(
            "UUID={}\nTYPE=ext4\nPART_ENTRY_UUID={}\nPART_ENTRY_SCHEME=gpt\n",
            v.filesystem_uuid,
            v.partition_uuid.unwrap()
        );
        assert!(v.matches(&output)?);
        assert!(!spec().matches(&output)?);
        for changed in [
            output.replace("gpt", "dos"),
            output.replace("ext4", "ext3"),
            output.replace(&v.partition_uuid.unwrap().to_string(), ""),
            output.replace(&v.filesystem_uuid.to_string(), ""),
            format!("{output}TYPE=ext4\n"),
            format!("{output}PTTYPE=dos\n"),
        ] {
            assert!(v.matches(&changed).is_err());
        }
        v.capacity(2, 1, 4096)?;
        assert!(v.capacity(1, 1, 4096).is_err());
        assert!(v.capacity(2, 0, 4096).is_err());
        assert!(v.capacity(u64::MAX, 1, 4096).is_err());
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
    fn failed_whole_disk_cleanup_is_not_treated_as_missing_storage() -> Result<()> {
        let ns = ".actrium-storage-id";
        assert!(!private_mount_present(
            "4 1 8:1 / /data rw - ext4 /dev/test rw\n",
            ns
        )?);
        assert!(private_mount_present(
            "4 1 8:1 / /run/actrium/private-volume/volume ro - ext4 /dev/test ro\n",
            ns
        )?);
        assert!(private_mount_present(
            "4 1 8:1 /.actrium-storage-id /data rw - ext4 /dev/test rw\n",
            ns
        )?);
        assert!(private_mount_present(
            "4 1 8:1 /nahwa-device-leases /data/nahwa-device-leases rw - ext4 /dev/test rw\n",
            ns
        )?);
        assert!(private_mount_present("malformed", ns).is_err());
        Ok(())
    }

    #[test]
    fn resume_checks_both_pins_without_initializing_an_empty_volume() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let md = root.metadata()?;
        let owner = (md.uid(), md.gid());
        let service = directory();
        let identity = [3; 32];
        let tag = spec().marker(&service, &identity)?;
        let scope = Binding {
            service: &service,
            identity: &identity,
            additional: None,
            marker: tag,
            initialize: false,
            external_lease: false,
        };
        let inspect = || bound(root, &scope, owner);
        let mode = |path: &Path, bits| fs::set_permissions(path, fs::Permissions::from_mode(bits));
        mode(root, 0o711)?;
        assert!(inspect().is_err());
        assert!(root.read_dir()?.next().is_none());
        let put = |path: &Path, bytes: [u8; 32]| -> Result<()> {
            fs::write(path, bytes)?;
            mode(path, 0o600)?;
            Ok(())
        };
        put(&root.join(MARKER), tag)?;
        assert!(inspect().is_err());
        let dir = root.join(&service);
        fs::create_dir(&dir)?;
        mode(&dir, 0o711)?;
        put(&dir.join(".enrollment"), identity)?;
        let leases = root.join(LEASES);
        fs::create_dir(&leases)?;
        mode(&leases, 0o700)?;
        assert!(inspect().is_err());
        let prepared = dir.join(".prepared");
        put(&prepared, [1; 32])?;
        assert!(inspect().is_err());
        put(&prepared, identity)?;
        assert!(inspect()?);
        mode(&prepared, 0o644)?;
        assert!(inspect().is_err());
        mode(&prepared, 0o600)?;
        fs::remove_dir(leases)?;
        assert!(inspect().is_err());
        Ok(())
    }

    #[test]
    fn interrupted_service_creation_requires_an_invitation_and_a_sealed_empty_root() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let md = root.metadata()?;
        let owner = (md.uid(), md.gid());
        let service = directory();
        let scope = Binding {
            service: &service,
            identity: &[1; 32],
            additional: None,
            marker: spec().marker(&service, &[1; 32])?,
            initialize: true,
            external_lease: false,
        };
        let inspect = || bound(root, &scope, owner);
        let mode = |p: &Path, bits| fs::set_permissions(p, fs::Permissions::from_mode(bits));
        mode(root, 0o711)?;
        let dir = root.join(&service);
        fs::create_dir(&dir)?;
        mode(&dir, 0o700)?;
        assert!(inspect().is_err());
        let marker = root.join(MARKER);
        fs::write(&marker, [0; 32])?;
        mode(&marker, 0o600)?;
        assert!(inspect().is_err());
        fs::write(&marker, scope.marker)?;
        for bits in [0o700, 0o711] {
            mode(&dir, bits)?;
            assert!(inspect()?);
            assert!(
                bound(
                    root,
                    &Binding {
                        initialize: false,
                        ..scope
                    },
                    owner
                )
                .is_err()
            );
            assert!(
                bound(
                    root,
                    &Binding {
                        service: &directory(),
                        ..scope
                    },
                    owner
                )
                .is_err()
            );
            assert!(bound(root, &scope, (owner.0 ^ 1, owner.1)).is_err());
            for child in [".prepared", "old", ".hidden"] {
                let item = dir.join(child);
                fs::write(&item, scope.identity)?;
                mode(&item, 0o600)?;
                assert!(inspect().is_err());
                fs::remove_file(item)?;
            }
        }
        for bits in [0o710, 0o755, 0o777] {
            mode(&dir, bits)?;
            assert!(inspect().is_err());
        }
        mode(&dir, 0o711)?;
        let leases = root.join(LEASES);
        fs::create_dir(&leases)?;
        mode(&leases, 0o700)?;
        assert!(inspect().is_err());
        Ok(())
    }

    #[test]
    fn first_use_rejects_old_content_and_reentry_requires_matching_binding() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let md = root.metadata()?;
        let owner = (md.uid(), md.gid());
        let service = directory();
        let tag = spec().marker(&service, &[1; 32])?;
        let scope = Binding {
            service: &service,
            identity: &[1; 32],
            additional: None,
            marker: tag,
            initialize: true,
            external_lease: false,
        };
        let inspect = || bound(root, &scope, owner);
        let mode = |path: &Path, bits| fs::set_permissions(path, fs::Permissions::from_mode(bits));
        mode(root, 0o711)?;
        let lost = root.join("lost+found");
        fs::create_dir(&lost)?;
        mode(&lost, 0o700)?;
        assert!(!inspect()?);
        let dir = root.join(&service);
        fs::create_dir(&dir)?;
        mode(&dir, 0o711)?;
        assert!(inspect().is_err());
        let marker = root.join(MARKER);
        fs::write(&marker, tag)?;
        mode(&marker, 0o600)?;
        assert!(inspect()?);
        let enrollment = dir.join(".enrollment");
        fs::write(&enrollment, [2; 32])?;
        mode(&enrollment, 0o600)?;
        assert!(inspect().is_err());
        fs::write(&enrollment, [1; 32])?;
        assert!(inspect()?);
        let leases = root.join(LEASES);
        fs::create_dir(&leases)?;
        mode(&leases, 0o700)?;
        assert!(inspect()?);
        assert!(
            bound(
                root,
                &Binding {
                    marker: [0; 32],
                    ..scope
                },
                owner
            )
            .is_err()
        );
        fs::write(lost.join("old"), [])?;
        assert!(inspect().is_err());
        fs::remove_file(lost.join("old"))?;
        fs::hard_link(&marker, dir.join("alias"))?;
        assert!(inspect().is_err());
        fs::remove_file(&marker)?;
        symlink(dir.join("alias"), &marker)?;
        assert!(inspect().is_err());
        Ok(())
    }
}
