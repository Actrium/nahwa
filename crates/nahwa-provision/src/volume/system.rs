//! Admit only the factory system-disk geometry or its pinned sixth partition.
//! The kernel and both GPT copies must agree before a new extent is formatted.

use super::Volume;
use anyhow::{Context, Result, ensure};
use std::{fs::File, os::unix::fs::FileExt};
use uuid::Uuid;

const SECTOR: u64 = 512;
const ALIGN: u64 = 2048;
const LINUX: Uuid = Uuid::from_u128(0x0fc63daf848347728e793d69d8477de4);
const ESP: Uuid = Uuid::from_u128(0xc12a7328f81f11d2ba4b00a0c93ec93b);
const LABELS: [&str; 6] = [
    "ACTRIUM-ESP",
    "actrium-runtime",
    "actrium-rt-hash",
    "actrium-rootfs",
    "actrium-state",
    "actrium-data",
];

#[derive(Debug, PartialEq, Eq, Clone)]
struct Part {
    id: Uuid,
    start: u64,
    count: u64,
}

struct Layout {
    id: Uuid,
    backup: u64,
    parts: Vec<Part>,
}

fn u64_at(b: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes(b[pos..pos + 8].try_into().unwrap())
}
fn u32_at(b: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(b[pos..pos + 4].try_into().unwrap())
}
fn guid(b: &[u8], pos: usize) -> Uuid {
    Uuid::from_bytes_le(b[pos..pos + 16].try_into().unwrap())
}

fn read<const N: usize>(disk: &File, lba: u64) -> Result<[u8; N]> {
    let mut buf = [0; N];
    disk.read_exact_at(
        &mut buf,
        lba.checked_mul(SECTOR).context("invalid GPT offset")?,
    )?;
    Ok(buf)
}

fn check_header(
    mut header: [u8; 512],
    current: u64,
    alternate: u64,
    table: u64,
    backup: u64,
) -> Result<()> {
    let crc = u32_at(&header, 16);
    header[16..20].fill(0);
    ensure!(
        &header[..8] == b"EFI PART"
            && u32_at(&header, 8) == 0x10000
            && u32_at(&header, 12) == 92
            && crc32fast::hash(&header[..92]) == crc
            && u32_at(&header, 20) == 0
            && u64_at(&header, 24) == current
            && u64_at(&header, 32) == alternate
            && u64_at(&header, 40) == ALIGN
            && u64_at(&header, 48) == backup - 33
            && u64_at(&header, 72) == table
            && u32_at(&header, 80) == 128
            && u32_at(&header, 84) == 128,
        "unsupported or damaged system GPT"
    );
    Ok(())
}

fn inspect(disk: &File, sectors: u64) -> Result<Layout> {
    let mbr = read::<512>(disk, 0)?;
    ensure!(
        mbr[450] == 0xee
            && u32_at(&mbr, 454) == 1
            && mbr[462..510] == [0; 48]
            && mbr[510..] == [0x55, 0xaa],
        "unexpected hybrid or missing protective MBR"
    );
    let primary = read::<512>(disk, 1)?;
    let last = u64_at(&primary, 32);
    ensure!(
        last >= ALIGN * 2 && last < sectors && sectors <= u64::MAX / SECTOR,
        "unexpected GPT size"
    );
    // The backup may still be at the factory image boundary after cloud expansion.
    let backup = read::<512>(disk, last)?;
    check_header(primary, 1, last, 2, last)?;
    check_header(backup, last, 1, last - 32, last)?;
    let id = guid(&primary, 56);
    let entries = read::<16384>(disk, 2)?;
    ensure!(
        !id.is_nil()
            && id == guid(&backup, 56)
            && crc32fast::hash(&entries) == u32_at(&primary, 88)
            && u32_at(&primary, 88) == u32_at(&backup, 88)
            && entries == read::<16384>(disk, last - 32)?,
        "system GPT copies disagree"
    );
    let mut parts: Vec<Part> = Vec::new();
    let mut end = ALIGN;
    for (index, row) in entries.as_chunks::<128>().0.iter().enumerate() {
        if row.iter().all(|&b| b == 0) {
            continue;
        }
        let label = LABELS.get(index).context("unexpected system partition")?;
        let mut name = [0u8; 72];
        for (n, b) in label.bytes().enumerate() {
            name[n * 2] = b;
        }
        let expected_type = if index == 0 { ESP } else { LINUX };
        let uuid = guid(row, 16);
        let start = u64_at(row, 32);
        let final_sector = u64_at(row, 40);
        let expected_start = if index == 5 {
            end.next_multiple_of(ALIGN)
        } else {
            end
        };
        ensure!(
            index == parts.len()
                && guid(row, 0) == expected_type
                && row[56..] == name
                && u64_at(row, 48) == 0
                && !uuid.is_nil()
                && uuid != id
                && parts.iter().all(|p| p.id != uuid)
                && start == expected_start
                && final_sector >= start
                && final_sector <= last - 33,
            "unexpected system partition layout"
        );
        end = final_sector + 1;
        let count = end - start;
        ensure!(
            count.is_multiple_of(8)
                && (index != 0 || count == 128 * ALIGN)
                && (index != 4 || count == 1024 * ALIGN),
            "unexpected system partition size"
        );
        parts.push(Part {
            id: uuid,
            start,
            count,
        });
    }
    ensure!(
        (5..=6).contains(&parts.len()),
        "incomplete system partition layout"
    );
    Ok(Layout {
        id,
        backup: last,
        parts,
    })
}

fn plan(layout: &Layout, sectors: u64, previous: Option<Volume>) -> Result<Option<Part>> {
    if let Some(existing) = previous {
        ensure!(
            layout
                .parts
                .get(5)
                .is_some_and(|p| p.id == existing.partition_uuid),
            "missing or replaced system data partition"
        );
        return Ok(None);
    }
    ensure!(
        layout.parts.len() == 5,
        "refusing to adopt or format an existing P6"
    );
    let state = &layout.parts[4];
    let start = (state.start + state.count).next_multiple_of(ALIGN);
    let limit = (sectors.checked_sub(34).context("short disk")? / ALIGN) * ALIGN;
    let count = limit.checked_sub(start).context("no system data space")?;
    ensure!(count >= 64 * ALIGN, "insufficient space for ext4");
    Ok(Some(Part {
        id: Uuid::new_v4(),
        start,
        count,
    }))
}

fn check_edges(disk: &File, part: &Part) -> Result<()> {
    for lba in [part.start, part.start + part.count - ALIGN] {
        for chunk in 0..16 {
            ensure!(
                read::<65536>(disk, lba + chunk * 128)?
                    .iter()
                    .all(|b| *b == 0),
                "nonempty system data extent"
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) use linux::resolve;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::state::MOUNT;
    use std::{
        fs,
        io::Write,
        os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
    };

    fn number(path: PathBuf) -> Result<u64> {
        Ok(fs::read_to_string(path)?.trim().parse()?)
    }

    fn run(program: &str, args: &[&str], input: &[u8]) -> Result<()> {
        let mut child = Command::new("/usr/bin/timeout")
            .args(["-k", "2", "45", program])
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let sent = child
            .stdin
            .take()
            .context("missing helper input")?
            .write_all(input);
        let status = child.wait()?;
        sent?;
        ensure!(status.success(), "system partition helper failed");
        Ok(())
    }

    fn node(sys: &Path) -> Result<PathBuf> {
        let path = Path::new("/dev").join(sys.file_name().context("unknown block device")?);
        let md = path.symlink_metadata()?;
        ensure!(
            md.file_type().is_block_device()
                && md.uid() == 0
                && path.canonicalize()? == path
                && super::super::linux::device_number(md.rdev())
                    == fs::read_to_string(sys.join("dev"))?.trim(),
            "system device changed"
        );
        Ok(path)
    }

    fn kernel_layout(sys: &Path, layout: &Layout) -> Result<Vec<PathBuf>> {
        let mut devices = vec![PathBuf::new(); layout.parts.len()];
        for item in fs::read_dir(sys)? {
            let item = item?;
            let path = item.path();
            if !item.file_type()?.is_dir() || !path.join("partition").try_exists()? {
                continue;
            }
            let n = usize::try_from(number(path.join("partition"))?)?
                .checked_sub(1)
                .context("invalid partition index")?;
            let part = layout.parts.get(n).context("unknown partition")?;
            ensure!(
                devices[n].as_os_str().is_empty()
                    && number(path.join("start"))? == part.start
                    && number(path.join("size"))? == part.count,
                "kernel and GPT disagree"
            );
            devices[n] = node(&path)?;
        }
        ensure!(
            devices.iter().all(|p| !p.as_os_str().is_empty())
                && fs::metadata(&devices[4])?.rdev() == fs::metadata(MOUNT)?.dev(),
            "unrelated system disk"
        );
        Ok(devices)
    }

    fn no_signature(dev: &str, start: u64, count: u64) -> Result<()> {
        let status = Command::new("/usr/bin/timeout")
            .env_clear()
            .args([
                "10",
                "/usr/sbin/blkid",
                "-p",
                "--no-part-details",
                "--offset",
                &(start * SECTOR).to_string(),
                "--size",
                &(count * SECTOR).to_string(),
                dev,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        ensure!(
            status.code() == Some(2),
            "unrecognized or occupied disk extent"
        );
        Ok(())
    }

    pub(crate) fn resolve(previous: Option<Volume>) -> Result<(Volume, PathBuf)> {
        let state = fs::read_to_string("/run/actrium/state-device")?;
        let state_path = Path::new("/sys/class/block")
            .join(
                Path::new(state.trim())
                    .file_name()
                    .context("missing state device")?,
            )
            .canonicalize()?;
        let sys = state_path.parent().context("no state parent")?;
        ensure!(
            number(state_path.join("partition"))? == 5
                && number(sys.join("queue/logical_block_size"))? == SECTOR
                && number(sys.join("ro"))? == 0,
            "unsupported system disk"
        );
        let disk = node(sys)?;
        let path = disk.to_str().context("invalid device name")?;
        let fd = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&disk)?;
        fd.try_lock().context("system disk is busy")?;
        let sectors = number(sys.join("size"))?;
        let original = inspect(&fd, sectors)?;
        let devices = kernel_layout(sys, &original)?;
        let Some(part) = plan(&original, sectors, previous)? else {
            return Ok((
                previous.context("missing local disk identity")?,
                devices[5].clone(),
            ));
        };
        // This is the sole path allowed to format a partition. No command in
        // this module ever receives a device name supplied by User Data.
        // Reject residual data at the intended filesystem boundaries even
        // when it has no recognizable filesystem signature.
        check_edges(&fd, &part)?;
        no_signature(path, part.start, part.count)?;
        let cmd = [
            "--no-reread",
            "--no-tell-kernel",
            "--wipe",
            "never",
            "--wipe-partitions",
            "never",
        ];
        if original.backup != sectors - 1 {
            ensure!(
                read::<16896>(&fd, sectors - 33)?.iter().all(|b| *b == 0),
                "occupied expanded GPT tail"
            );
            run(
                "/usr/sbin/sfdisk",
                &[&cmd[..], &["--relocate", "gpt-bak-std", path]].concat(),
                &[],
            )?;
            let moved = inspect(&fd, sectors)?;
            ensure!(
                moved.backup == sectors - 1
                    && moved.id == original.id
                    && moved.parts == original.parts,
                "unexpected GPT relocation"
            );
        }
        let line = format!(
            "start={}, size={}, type={}, uuid={}, name=\"actrium-data\"\n",
            part.start, part.count, LINUX, part.id
        );
        run(
            "/usr/sbin/sfdisk",
            &[&cmd[..], &["--append", path]].concat(),
            line.as_bytes(),
        )?;
        fd.sync_all()?;
        let updated = inspect(&fd, sectors)?;
        ensure!(
            updated.backup == sectors - 1
                && updated.id == original.id
                && updated.parts.get(..5) == Some(original.parts.as_slice())
                && updated.parts.get(5) == Some(&part),
            "failed to verify new P6"
        );
        fd.unlock()?;
        run("/usr/bin/partx", &["--add", "--nr", "6:6", path], &[])?;
        run("/usr/bin/udevadm", &["settle", "--timeout=20"], &[])?;
        let current = inspect(&fd, sectors)?;
        ensure!(
            current.id == updated.id
                && current.parts == updated.parts
                && node(sys)? == disk
                && fd.metadata()?.rdev() == disk.metadata()?.rdev(),
            "changed system disk"
        );
        let device = kernel_layout(sys, &current)?[5].clone();
        let dev = device.to_str().context("invalid partition path")?;
        no_signature(dev, 0, part.count)?;
        let filesystem_uuid = Uuid::new_v4();
        run(
            "/usr/sbin/mke2fs",
            &[
                "-t",
                "ext4",
                "-q",
                "-E",
                "nodiscard",
                "-L",
                "actrium-data",
                "-U",
                &filesystem_uuid.to_string(),
                dev,
            ],
            &[],
        )?;
        Ok((
            Volume {
                filesystem_uuid,
                partition_uuid: part.id,
            },
            device,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::os::unix::fs::FileExt;

    const SECTORS: u64 = 4096 * ALIGN;

    fn header(here: u64, other: u64, table: u64, crc: u32) -> [u8; 512] {
        let mut b = [0u8; 512];
        b[..8].copy_from_slice(b"EFI PART");
        for (at, n) in [(8, 65536u32), (12, 92), (80, 128), (84, 128), (88, crc)] {
            b[at..at + 4].copy_from_slice(&n.to_le_bytes());
        }
        for (at, n) in [
            (24, here),
            (32, other),
            (40, ALIGN),
            (48, SECTORS - 34),
            (72, table),
        ] {
            b[at..at + 8].copy_from_slice(&n.to_le_bytes());
        }
        b[56..72].copy_from_slice(&Uuid::from_u128(101).to_bytes_le());
        let hash = crc32fast::hash(&b[..92]);
        b[16..20].copy_from_slice(&hash.to_le_bytes());
        b
    }

    // Sparse regular files only. These fixtures never invoke a partitioner.
    fn image(count: usize, change: impl FnOnce(&mut [u8])) -> io::Result<File> {
        let disk = tempfile::tempfile()?;
        disk.set_len(SECTORS * SECTOR)?;
        let mut mbr = [0; 512];
        mbr[450] = 0xee;
        mbr[454] = 1;
        mbr[458..462].copy_from_slice(&((SECTORS - 1) as u32).to_le_bytes());
        mbr[510..].copy_from_slice(&[0x55, 0xaa]);
        disk.write_all_at(&mbr, 0)?;
        let mut entries = [0; 16384];
        let mut start = ALIGN;
        for (idx, size) in [128, 16, 1, 256, 1024, 1024]
            .into_iter()
            .take(count)
            .enumerate()
        {
            let b = &mut entries[idx * 128..(idx + 1) * 128];
            b[..16].copy_from_slice(&if idx == 0 { ESP } else { LINUX }.to_bytes_le());
            b[16..32].copy_from_slice(&Uuid::from_u128(idx as u128 + 1).to_bytes_le());
            b[32..40].copy_from_slice(&start.to_le_bytes());
            start += size * ALIGN;
            b[40..48].copy_from_slice(&(start - 1).to_le_bytes());
            for (i, value) in LABELS[idx].bytes().enumerate() {
                b[56 + i * 2] = value;
            }
        }
        change(&mut entries);
        let last = SECTORS - 1;
        for (at, alternate, table) in [(1, last, 2), (last, 1, last - 32)] {
            disk.write_all_at(
                &header(at, alternate, table, crc32fast::hash(&entries)),
                at * SECTOR,
            )?;
            disk.write_all_at(&entries, table * SECTOR)?;
        }
        Ok(disk)
    }

    #[test]
    fn grow_only_after_p5_and_leave_space_for_backup_gpt() -> Result<()> {
        let disk = image(5, |_| {})?;
        let layout = inspect(&disk, SECTORS)?;
        let p6 = plan(&layout, SECTORS, None)?.unwrap();
        assert_eq!(p6.start, layout.parts[4].start + layout.parts[4].count);
        assert!(p6.start + p6.count <= SECTORS - 33);
        assert!(plan(&layout, p6.start + ALIGN, None).is_err());
        let expanded = SECTORS * 2;
        disk.set_len(expanded * SECTOR)?;
        let resized = inspect(&disk, expanded)?;
        assert_eq!(resized.backup, SECTORS - 1);
        let grown = plan(&resized, expanded, None)?.unwrap();
        assert_eq!(grown.start, p6.start);
        assert_eq!(grown.count, p6.count + SECTORS);
        Ok(())
    }

    #[test]
    fn refuse_residual_contents_even_without_a_filesystem_signature() -> Result<()> {
        let disk = image(5, |_| {})?;
        let part = plan(&inspect(&disk, SECTORS)?, SECTORS, None)?.unwrap();
        check_edges(&disk, &part)?;
        for offset in [
            part.start * SECTOR + 1024,
            (part.start + part.count) * SECTOR - 1,
        ] {
            disk.write_all_at(&[1], offset)?;
            assert!(check_edges(&disk, &part).is_err());
            disk.write_all_at(&[0], offset)?;
        }
        Ok(())
    }

    #[test]
    fn never_reformat_an_existing_or_replaced_partition() -> Result<()> {
        let layout = inspect(&image(6, |_| {})?, SECTORS)?;
        let mut pin = Volume {
            filesystem_uuid: Uuid::new_v4(),
            partition_uuid: layout.parts[5].id,
        };
        assert!(plan(&layout, SECTORS, None).is_err());
        assert!(plan(&layout, SECTORS, Some(pin))?.is_none());
        pin.partition_uuid = Uuid::new_v4();
        assert!(plan(&layout, SECTORS, Some(pin)).is_err());
        assert!(plan(&inspect(&image(5, |_| {})?, SECTORS)?, SECTORS, Some(pin)).is_err());
        Ok(())
    }

    #[test]
    fn reject_unknown_layouts_and_inconsistent_gpt_copies() -> Result<()> {
        for disk in [
            image(4, |_| {})?,
            image(5, |b| b[6 * 128] = 1)?,
            image(5, |b| b[4 * 128 + 56] = b'x')?,
            image(5, |b| b[2 * 128 + 32] ^= 1)?,
            image(5, |b| b[128 + 48] = 1)?,
            image(6, |b| b[5 * 128 + 56] = b'x')?,
        ] {
            assert!(inspect(&disk, SECTORS).is_err());
        }
        let disk = image(5, |_| {})?;
        disk.write_all_at(&[9], (SECTORS - 33) * SECTOR)?;
        assert!(inspect(&disk, SECTORS).is_err());
        Ok(())
    }
}
