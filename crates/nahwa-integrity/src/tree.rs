//! Inspect trusted files, extracted OS and workload ABI trees without following
//! links. A running process on the existing kernel is a userland observation only.

use anyhow::{Context, Result, ensure};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

const MAX_BYTES: u64 = 512 << 30;
const MAX_ENTRIES: usize = 1_000_000;

fn same(before: &Metadata, after: &Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
        && before.mode() == after.mode()
        && before.len() == after.len()
}

fn trusted(md: &Metadata, owner: u32) -> Result<()> {
    ensure!(
        md.uid() == owner && md.mode() & 0o022 == 0,
        "untrusted runtime ownership or permissions"
    );
    Ok(())
}

fn open(parent: &File, name: &str, dir: bool) -> Result<File> {
    let flags = OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::RDONLY;
    let flags = if dir {
        flags | OFlags::DIRECTORY
    } else {
        flags
    };
    let file = File::from(fs::openat(parent, name, flags, Mode::empty())?);
    let md = file.metadata()?;
    ensure!(
        if dir { md.is_dir() } else { md.is_file() },
        "wrong runtime file type"
    );
    Ok(file)
}

fn open_dir(path: &Path) -> Result<File> {
    let mut dir = File::open("/")?;
    for part in std::env::current_dir()?.join(path).components() {
        match part {
            Component::RootDir => continue,
            Component::Normal(name) => dir = crate::descend(&dir, name)?,
            _ => anyhow::bail!("invalid runtime path"),
        }
    }
    open(&dir, ".", true)
}

fn file_digest(file: &File, md: &Metadata) -> Result<[u8; 32]> {
    ensure!(
        md.is_file() && md.len() <= MAX_BYTES,
        "invalid runtime file"
    );
    let mut hash = Sha256::new();
    let copied = std::io::copy(&mut file.take(md.len() + 1), &mut hash)?;
    ensure!(
        copied == md.len() && same(md, &file.metadata()?),
        "runtime file changed while hashing"
    );
    Ok(hash.finalize().into())
}

fn trusted_file(path: &Path, owner: u32) -> Result<File> {
    let dir = open_dir(path.parent().context("missing parent")?)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid runtime filename")?;
    let kind = fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    ensure!(
        FileType::from_raw_mode(kind.st_mode) == FileType::RegularFile,
        "special runtime file"
    );
    let f = open(&dir, name, false)?;
    let md = f.metadata()?;
    trusted(&md, owner)?;
    ensure!(md.nlink() == 1, "hardlinked runtime file");
    Ok(f)
}

pub fn trusted_file_digest(path: &Path, owner: u32) -> Result<[u8; 32]> {
    let file = trusted_file(path, owner)?;
    let before = file.metadata()?;
    let hash = file_digest(&file, &before)?;
    ensure!(
        same(&before, &trusted_file(path, owner)?.metadata()?),
        "replaced runtime file"
    );
    Ok(hash)
}

/// Match the signed development image inventory. The root record, permission
/// bits, ownership and literal link targets all contribute to the image pin.
pub fn image_digest(root: &Path) -> Result<[u8; 32]> {
    tree_digest(root, None)
}

/// Match the workload SDK's sorted directory inventory. ABI links are hashed
/// as text and never traversed. Require the independently pinned owner.
pub fn abi_digest(root: &Path, owner: u32) -> Result<[u8; 32]> {
    tree_digest(root, Some(owner))
}

struct Inventory {
    owner: Option<u32>,
    remaining: usize,
    bytes: u64,
    hash: Sha256,
}

fn tree_digest(path: &Path, owner: Option<u32>) -> Result<[u8; 32]> {
    let root = open_dir(path)?;
    let info = root.metadata()?;
    let mut inv = Inventory {
        owner,
        remaining: MAX_ENTRIES,
        bytes: MAX_BYTES,
        hash: Sha256::new(),
    };
    if let Some(uid) = owner {
        trusted(&info, uid)?;
    } else {
        inv.hash.update(serde_json::to_vec(&json!([
            ".",
            info.mode(),
            info.uid(),
            info.gid(),
            "directory"
        ]))?);
    }
    inv.visit(&root, "", 0)?;
    ensure!(
        same(&info, &open_dir(path)?.metadata()?),
        "replaced inventory root"
    );
    Ok(inv.hash.finalize().into())
}

impl Inventory {
    fn visit(&mut self, dir: &File, prefix: &str, depth: u8) -> Result<()> {
        ensure!(depth <= 64, "runtime tree too deep");
        let before = dir.metadata()?;
        let mut names = Vec::new();
        for row in Dir::read_from(dir)? {
            let row = row?;
            let name = row.file_name().to_str()?;
            if matches!(name, "." | "..") {
                continue;
            }
            self.remaining = self
                .remaining
                .checked_sub(1)
                .context("too many runtime entries")?;
            names.push(name.to_owned());
        }
        names.sort_unstable();
        ensure!(
            names.windows(2).all(|w| w[0] != w[1]),
            "duplicate directory entry"
        );
        let mut subdirs = Vec::new();
        for name in &names {
            let rel = format!("{prefix}{name}");
            let md = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let kind = FileType::from_raw_mode(md.st_mode);
            let value = match kind {
                FileType::Symlink => fs::readlinkat(dir, name, Vec::new())?.to_str()?.to_owned(),
                FileType::Directory => "directory".to_owned(),
                FileType::RegularFile => {
                    let file = open(dir, name, false)?;
                    let start = file.metadata()?;
                    self.bytes = self
                        .bytes
                        .checked_sub(start.len())
                        .context("oversized runtime tree")?;
                    hex::encode(file_digest(&file, &start)?)
                }
                _ => anyhow::bail!("special file in runtime tree"),
            };
            let record = if let Some(owner) = self.owner {
                ensure!(md.st_uid == owner, "untrusted ABI owner");
                if kind == FileType::Symlink {
                    json!([rel, "link", value])
                } else {
                    ensure!(md.st_mode & 0o022 == 0, "unsafe ABI mode");
                    json!([rel, md.st_mode, value])
                }
            } else {
                json!([rel, md.st_mode, md.st_uid, md.st_gid, value])
            };
            self.hash.update(serde_json::to_vec(&record)?);
            if kind == FileType::Directory {
                // The image is depth-first. The ABI pin emits siblings first.
                if self.owner.is_some() {
                    subdirs.push(name);
                } else {
                    self.visit(&open(dir, name, true)?, &format!("{rel}/"), depth + 1)?;
                }
            }
        }
        for name in subdirs {
            self.visit(
                &open(dir, name, true)?,
                &format!("{prefix}{name}/"),
                depth + 1,
            )?;
        }
        ensure!(
            same(&before, &dir.metadata()?),
            "runtime tree changed during traversal"
        );
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct UserlandObservation {
    pid: u32,
    start_ticks: u64,
}

impl UserlandObservation {
    pub fn scope(&self) -> &'static str {
        "actrium-os-userland-on-existing-cvm"
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn start_ticks(&self) -> u64 {
        self.start_ticks
    }
}

/// Paths are independently measured by the launcher. A Guest cannot select
/// the set of bind mounts by reporting a path in its own namespace.
pub struct EngineMounts<'a> {
    pub library_view: &'a Path,
    pub volume: &'a Path,
    pub drivers: &'a [(&'a str, std::path::PathBuf)],
}

/// Inspect an engine with externally pinned executable and library files.
/// The caller keeps its supervisor's process handle and checks the cgroup
/// and device plan separately. No user-supplied process directory is accepted.
pub fn verify_engine(
    pid: u32,
    uid: u32,
    executable: &Path,
    libraries: &[&Path],
    mounts: &EngineMounts<'_>,
) -> Result<UserlandObservation> {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        use std::os::fd::AsRawFd;
        let id = Pid::from_raw(i32::try_from(pid)?).context("invalid engine PID")?;
        let handle = pidfd_open(id, PidfdFlags::empty())?;
        let observation = live::inspect(
            &open_dir(Path::new(&format!("/proc/{pid}")))?,
            pid,
            uid,
            executable,
            libraries,
            mounts,
            0,
        )?;
        // A reaped process has Pid: -1, even if its number was reused before
        // we opened the process directory.
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", handle.as_raw_fd()))?;
        ensure!(
            info.lines()
                .filter_map(|row| row.strip_prefix("Pid:"))
                .map(str::trim)
                .eq([pid.to_string().as_str()]),
            "engine exited during inspection"
        );
        Ok(observation)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, uid, executable, libraries, mounts);
        anyhow::bail!("engine observations require Linux procfs")
    }
}

#[cfg(any(test, target_os = "linux"))]
mod live {
    use super::*;
    use std::collections::BTreeSet;

    fn read(dir: &File, name: &str) -> Result<String> {
        let mut text = String::new();
        const MAX: u64 = 16 << 20;
        open(dir, name, false)?
            .take(MAX + 1)
            .read_to_string(&mut text)?;
        ensure!(text.len() <= MAX as usize, "procfs record too large");
        Ok(text)
    }

    fn start(dir: &File) -> Result<u64> {
        let text = read(dir, "stat")?;
        let (_, fields) = text.rsplit_once(") ").context("missing process identity")?;
        Ok(fields
            .split_ascii_whitespace()
            .nth(19)
            .context("missing start time")?
            .parse()?)
    }

    fn privileges(text: &str, uid: u32) -> Result<()> {
        let field = |field: &str| -> Result<&str> {
            let mut values = text.lines().filter_map(|line| line.strip_prefix(field));
            let value = values.next().context("incomplete process status")?;
            ensure!(values.next().is_none(), "ambiguous process status");
            Ok(value.trim())
        };
        ensure!(
            uid != 0
                && field("Uid:")?
                    .split_ascii_whitespace()
                    .eq([uid.to_string().as_str(); 4])
                && u64::from_str_radix(field("CapEff:")?, 16)? == 0
                && field("NoNewPrivs:")? == "1"
                && field("Seccomp:")? == "2",
            "unsupported engine privileges"
        );
        Ok(())
    }

    type Device = (u32, u32);
    type Mapping = (u32, u32, u64);

    struct Sources {
        runtime: Device,
        projected: Device,
        scratch: Device,
        drivers: BTreeSet<Mapping>,
    }

    fn device(value: &str, radix: u32) -> Result<Device> {
        let (major, minor) = value.split_once(':').context("invalid device number")?;
        Ok((
            u32::from_str_radix(major, radix)?,
            u32::from_str_radix(minor, radix)?,
        ))
    }

    // Only driver executables may be injected by the host. For versioned
    // sonames the bind origin names the resolved library, not its symlink.
    fn driver_origin(name: &str, source: &str) -> bool {
        let Some((_, base)) = source.rsplit_once('/') else {
            return false;
        };
        if name == "nvidia-smi" {
            return base == name;
        }
        let versioned = |text: &str| {
            !text.is_empty()
                && text
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        };
        let Some((stem, version)) = name.split_once(".so.") else {
            return false;
        };
        let Some((real, resolved)) = base.split_once(".so.") else {
            return false;
        };
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            && (stem == "libcuda" || stem.starts_with("libnvidia-"))
            && stem == real
            && versioned(version)
            && versioned(resolved)
    }

    fn mounts(
        dir: &File,
        raw: &str,
        runtime: Device,
        plan: &EngineMounts<'_>,
        owner: u32,
    ) -> Result<Sources> {
        const LIB: &str = "/usr/lib/x86_64-linux-gnu";
        let required = ["/data", "/usr", "/opt", "/etc", "/tmp", LIB];
        let expected_view = open_dir(plan.library_view)?;
        trusted(&expected_view.metadata()?, owner)?;
        let view_id = mapping(&expected_view)?;
        let volume_id = mapping(&open_dir(plan.volume)?)?;
        let mut seen = BTreeSet::new();
        let mut scratch = None;
        let mut drivers = BTreeSet::new();
        // Resolve driver files from this process's root. The launcher pins the
        // source files and OCI plan. Never accept a pathname in maps as proof.
        let root = File::from(fs::openat(
            dir,
            "root",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let driver_dir = open(&open(&root, "run", true)?, "driver", true)?;
        let mounted_lib = open(
            &open(&open(&root, "usr", true)?, "lib", true)?,
            "x86_64-linux-gnu",
            true,
        )?;
        ensure!(
            mapping(&mounted_lib)? == view_id && mapping(&open(&root, "data", true)?)? == volume_id,
            "unrelated library or model mount"
        );
        for line in raw.lines() {
            let mut fields = line.split_ascii_whitespace();
            let dev = device(fields.nth(2).context("missing mount device")?, 10)?;
            let source = fields.next().context("missing mount origin")?;
            let target = fields.next().context("invalid mountinfo")?;
            let options = fields.next().context("missing mount options")?;
            let has = |name| options.split(',').any(|v| v == name);
            ensure!(
                (target == LIB
                    || !required.iter().any(|prefix| target
                        .strip_prefix(prefix)
                        .is_some_and(|tail| tail.starts_with('/'))))
                    && target != "/run/driver",
                "shadowed runtime subtree"
            );
            let driver = target.strip_prefix("/run/driver/");
            if !required.contains(&target) && driver.is_none() {
                continue;
            }
            ensure!(
                seen.insert(target)
                    && has("nosuid")
                    && has("nodev")
                    && !has("dev")
                    && !has("suid")
                    && fields.any(|word| word == "-"),
                "unsafe or shadowed runtime mount"
            );
            let kind = fields.next().context("missing filesystem type")?;
            if target == "/tmp" {
                ensure!(
                    kind == "tmpfs" && source == "/" && has("rw") && !has("ro") && dev != runtime,
                    "unexpected JIT mount"
                );
                scratch = Some(dev);
                continue;
            }
            ensure!(has("ro") && !has("rw"), "writable runtime mount");
            if target == LIB {
                // The launcher owns the lower-only overlay. Match its pinned
                // root inode as well as the bind flags, backing type and device.
                ensure!(
                    kind == "overlay"
                        && source == "/"
                        && !has("noexec")
                        && dev == (view_id.0, view_id.1)
                        && fields.next() == Some("overlay")
                        && fields
                            .next()
                            .is_some_and(|opts| opts.split(',').any(|v| v == "ro")
                                && !opts.split(',').any(|v| v == "rw"
                                    || v.starts_with("upperdir=")
                                    || v.starts_with("workdir="))),
                    "untrusted driver projection"
                );
            } else if target == "/data" {
                ensure!(
                    dev == (volume_id.0, volume_id.1)
                        && kind == "fuse"
                        && source == "/"
                        && fields.next() == Some("model-view"),
                    "untrusted model projection"
                );
            } else if let Some(name) = driver {
                ensure!(driver_origin(name, source), "invalid driver mount");
                let approved = plan
                    .drivers
                    .iter()
                    .find(|(key, _)| *key == name)
                    .context("unapproved host driver")?;
                let expected = mapping(&trusted_file(&approved.1, owner)?)?;
                let file = open(&driver_dir, name, false)?;
                let md = file.metadata()?;
                trusted(&md, owner)?;
                let id = mapping(&file)?;
                ensure!(
                    md.nlink() == 1 && id == expected && (id.0, id.1) == dev && drivers.insert(id),
                    "unexpected driver identity"
                );
            } else {
                ensure!(
                    source == target
                        && dev == runtime
                        && kind == "squashfs"
                        && fields.next().is_some()
                        && fields
                            .next()
                            .is_some_and(|opts| opts.split(',').any(|v| v == "ro")
                                && !opts.split(',').any(|v| v == "rw")),
                    "wrong runtime filesystem"
                );
            }
        }
        ensure!(
            required.iter().all(|target| seen.contains(target))
                && !drivers.is_empty()
                && drivers.len() == plan.drivers.len(),
            "missing runtime mount"
        );
        Ok(Sources {
            runtime,
            projected: (view_id.0, view_id.1),
            scratch: scratch.context("missing JIT scratch")?,
            drivers,
        })
    }

    fn mapping(file: &File) -> Result<Mapping> {
        let md = file.metadata()?;
        Ok((fs::major(md.dev() as _), fs::minor(md.dev() as _), md.ino()))
    }

    fn maps(text: &str, mut expected: BTreeSet<Mapping>, sources: &Sources) -> Result<()> {
        for row in text.lines() {
            let mut fields = row.split_ascii_whitespace();
            let mode = fields.nth(1).context("missing mapping permissions")?;
            if !mode.contains('x') {
                continue;
            }
            ensure!(!mode.contains('w'), "writable executable mapping");
            let dev = device(fields.nth(1).context("missing mapping device")?, 16)?;
            let inode = fields.next().context("missing mapping inode")?.parse()?;
            let id = (dev.0, dev.1, inode);
            // The JIT guard permits private RX transitions and compilation to
            // temporary shared objects. An extra host or venv ELF is forbidden
            // even when the required Python and library mappings also exist.
            let anonymous = inode == 0 && dev == (0, 0);
            let jit = dev == sources.scratch
                && inode != 0
                && fields
                    .next()
                    .is_some_and(|p| p.starts_with("/tmp/") && p.ends_with(".so"));
            ensure!(
                anonymous
                    || jit
                    || ((dev == sources.runtime || dev == sources.projected) && inode != 0)
                    || sources.drivers.contains(&id),
                "executable mapping outside the approved runtime"
            );
            expected.remove(&id);
        }
        ensure!(expected.is_empty(), "engine did not map approved files");
        Ok(())
    }

    pub(super) fn inspect(
        dir: &File,
        pid: u32,
        uid: u32,
        executable: &Path,
        libraries: &[&Path],
        plan: &EngineMounts<'_>,
        owner: u32,
    ) -> Result<UserlandObservation> {
        ensure!(
            pid > 0 && !libraries.is_empty(),
            "incomplete engine reference"
        );
        let start_ticks = start(dir)?;
        let exe = trusted_file(executable, owner)?;
        let observed = File::from(fs::openat(
            dir,
            "exe",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(mapping(&exe)? == mapping(&observed)?, "wrong executable");
        let mut required = BTreeSet::from([mapping(&exe)?]);
        let mut pinned = Vec::new();
        for path in libraries {
            let library = trusted_file(path, owner)?;
            ensure!(
                required.insert(mapping(&library)?),
                "duplicate library identity"
            );
            pinned.push(library);
        }
        privileges(&read(dir, "status")?, uid)?;
        let net = read(&open(dir, "net", true)?, "dev")?;
        ensure!(
            net.lines()
                .skip(2)
                .filter_map(|s| s.split_once(':').map(|x| x.0.trim()))
                .eq(["lo"]),
            "unexpected network interface"
        );
        let table = read(dir, "mountinfo")?;
        let (major, minor, _) = mapping(&exe)?;
        let sources = mounts(dir, &table, (major, minor), plan, owner)?;
        maps(&read(dir, "maps")?, required, &sources)?;
        ensure!(
            read(dir, "mountinfo")? == table,
            "mount layout changed during inspection"
        );
        let after = File::from(fs::openat(
            dir,
            "exe",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        ensure!(
            mapping(&exe)? == mapping(&after)? && start(dir)? == start_ticks,
            "engine identity changed"
        );
        Ok(UserlandObservation { pid, start_ticks })
    }

    #[cfg(test)]
    #[test]
    fn driver_binds_require_matching_library_origins_and_inodes() {
        assert!(driver_origin("libcuda.so.1", "/usr/lib/libcuda.so.123.4.5"));
        assert!(!driver_origin("libcuda.so.1", "/usr/lib/libpython.so.1"));
        assert!(!driver_origin("libpython.so.1", "/usr/lib/libpython.so.1"));
        assert!(!driver_origin(
            "libcuda.so.1",
            "/usr/lib/libcuda.so.1 (deleted)"
        ));
        let sources = Sources {
            runtime: (7, 3),
            projected: (0, 42),
            scratch: (0, 915),
            drivers: BTreeSet::from([(8, 2, 250)]),
        };
        let expected = BTreeSet::from([(7, 3, 198)]);
        let exe = "1000-2000 r-xp 0 07:03 198 /usr/bin/python3.12\n";
        for (inode, valid) in [(250, true), (251, false)] {
            let rows = format!("{exe}4000-5000 r-xp 0 08:02 {inode} /run/driver/libcuda.so.1\n");
            assert_eq!(maps(&rows, expected.clone(), &sources).is_ok(), valid);
        }
    }

    #[cfg(test)]
    #[test]
    fn observations_require_real_file_ids_readonly_mounts_and_isolation() {
        use std::{fs as disk, os::unix::fs::symlink};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let dir = open_dir(&root).unwrap();
        let owner = dir.metadata().unwrap().uid();
        let exe = root.join("python");
        disk::create_dir_all(root.join("root/run/driver")).unwrap();
        let library = root.join("root/run/driver/libcuda.so.1");
        disk::write(&exe, b"python").unwrap();
        disk::write(&library, b"library").unwrap();
        symlink(&exe, root.join("exe")).unwrap();
        disk::create_dir(root.join("net")).unwrap();
        let status = "Uid:\t995 995 995 995\nCapEff:\t00000000\nNoNewPrivs:\t1\nSeccomp:\t2\n";
        let (major, minor, _) = mapping(&File::open(&exe).unwrap()).unwrap();
        let device = format!("{major}:{minor}");
        let view = root.join("root/usr/lib/x86_64-linux-gnu");
        let volume = root.join("root/data");
        disk::create_dir_all(&view).unwrap();
        disk::create_dir(&volume).unwrap();
        let drivers = [("libcuda.so.1", library.clone())];
        let plan = EngineMounts {
            library_view: &view,
            volume: &volume,
            drivers: &drivers,
        };
        let mounts = format!(
            "2 1 {device} / /data ro,nosuid,nodev,noexec - fuse model-view ro\n\
             8 3 {device} / /usr/lib/x86_64-linux-gnu ro,nosuid,nodev - overlay overlay ro,lowerdir=/links:/original\n\
             3 1 {device} /usr /usr ro,nosuid,nodev - squashfs /dev/loop1 ro\n\
             4 1 {device} /opt /opt ro,nosuid,nodev shared:42 - squashfs /dev/loop1 ro\n\
             5 1 {device} /etc /etc ro,nosuid,nodev - squashfs /dev/loop1 ro\n\
             6 1 0:915 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n\
             7 1 {device} /libcuda.so.1 /run/driver/libcuda.so.1 ro,nosuid,nodev - ext4 /dev/v rw\n"
        );
        let maps = [&exe, &library]
            .map(|p| {
                let (ma, mi, ino) = mapping(&File::open(p).unwrap()).unwrap();
                format!("1000-2000 r-xp 0 {ma:x}:{mi:x} {ino} /forged/path\n")
            })
            .concat();
        let network = "header\nheader\nlo: 0 0\n";
        for (name, data) in [
            ("status", status),
            ("mountinfo", &mounts),
            ("maps", &maps),
            ("net/dev", network),
        ] {
            disk::write(root.join(name), data).unwrap();
        }
        disk::write(
            root.join("stat"),
            format!("123 (name with ) spaces) {}456\n", "0 ".repeat(19)),
        )
        .unwrap();
        let verify = || inspect(&dir, 123, 995, &exe, &[&library], &plan, owner);
        let unrelated = EngineMounts {
            library_view: &volume,
            ..plan
        };
        assert!(inspect(&dir, 123, 995, &exe, &[&library], &unrelated, owner).is_err());
        let valid = verify().unwrap();
        assert_eq!(valid.scope(), "actrium-os-userland-on-existing-cvm");
        assert_eq!(valid.start_ticks(), 456);
        assert_eq!(valid.pid(), 123);
        for (name, text, old, replacement) in [
            ("status", status, "995", "0"),
            ("status", status, "00000000", "00000001"),
            ("status", status, "NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            ("status", status, "Seccomp:\t2", "Seccomp:\t0"),
            ("mountinfo", &mounts, "ro,", "rw,"),
            ("mountinfo", &mounts, "nodev", "dev"),
            ("mountinfo", &mounts, "/data", "/data/sub"),
            ("mountinfo", &mounts, "/data", "/usr/lib"),
            ("mountinfo", &mounts, "squashfs", "ext4"),
            ("mountinfo", &mounts, "/opt /opt", "/usr /opt"),
            ("mountinfo", &mounts, "/usr /usr", "/usr /tmp"),
            ("mountinfo", &mounts, "/etc /etc", "/etc /etc/other"),
            ("mountinfo", &mounts, " /run/driver/", " /run/driver/extra/"),
            (
                "mountinfo",
                &mounts,
                "/libcuda.so.1 /run",
                "/libpython.so.1 /run",
            ),
            ("mountinfo", &mounts, "tmpfs", "ext4"),
            (
                "mountinfo",
                &mounts,
                "overlay overlay ro",
                "overlay overlay rw",
            ),
            ("mountinfo", &mounts, "lowerdir=", "upperdir="),
            ("mountinfo", &mounts, "fuse model-view", "fuse other"),
            (
                "mountinfo",
                &mounts,
                "/usr/lib/x86_64-linux-gnu ",
                "/usr/lib/x86_64-linux-gnu/sub ",
            ),
            ("mountinfo", &mounts, "loop1 ro", "loop1 rw"),
            ("maps", &maps, "r-xp", "r--p"),
            ("maps", &maps, "r-xp", "rwxp"),
            ("net/dev", network, "lo:", "eth0: 2\nlo:"),
        ] {
            disk::write(root.join(name), text.replace(old, replacement)).unwrap();
            assert!(verify().is_err(), "{name} {replacement}");
            disk::write(root.join(name), text).unwrap();
        }
        for extra in [
            "8 1 8:1 / /usr/lib ro,nosuid,nodev - ext4 /dev/v rw\n",
            "8 1 8:1 / /opt/engine ro,nosuid,nodev - ext4 /dev/v rw\n",
            "8 1 8:1 / /etc/ld.so.cache ro,nosuid,nodev - ext4 /dev/v rw\n",
            "8 1 8:1 / /data/model ro,nosuid,nodev - ext4 /dev/v rw\n",
            "8 1 8:1 / /data ro,nosuid,nodev - ext4 /dev/v rw\n",
        ] {
            disk::write(root.join("mountinfo"), format!("{mounts}{extra}")).unwrap();
            assert!(verify().is_err());
        }
        disk::write(
            root.join("mountinfo"),
            mounts.replace(&format!("{device} /usr"), "9:471 /usr"),
        )
        .unwrap();
        assert!(verify().is_err());
        disk::write(root.join("mountinfo"), &mounts).unwrap();
        for extra in [
            "9000-a000 r-xp 0 08:01 1234 /usr/lib/libpython3.12.so.1.0",
            "9000-a000 r-xp 0 08:01 1235 /opt/engine/lib/forged.so",
            "9000-a000 r-xp 0 08:01 1236 /run/driver/libcuda.so.1",
            "9000-a000 r-xp 0 08:01 1237 /tmp/jit.so",
            "9000-a000 r-xp 0 00:393 1238 /tmp/python",
        ] {
            disk::write(root.join("maps"), format!("{maps}{extra}\n")).unwrap();
            assert!(verify().is_err(), "{extra}");
        }
        disk::write(root.join("maps"),format!("{maps}9000-a000 r-xp 0 00:393 1238 /tmp/jit.so (deleted)\n9900-b000 r-xp 0 00:00 0\n")).unwrap();
        verify().unwrap();
        disk::rename(&library, root.join("saved")).unwrap();
        disk::write(&library, b"library").unwrap();
        assert!(verify().is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs as disk,
        os::unix::fs::{PermissionsExt, symlink},
    };
    #[test]
    fn preserves_image_and_abi_inventory_formats() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let owner = root.metadata().unwrap().uid();
        let file = root.join("a/loader");
        disk::create_dir(root.join("a")).unwrap();
        disk::write(&file, b"ok").unwrap();
        disk::set_permissions(root.join("a"), PermissionsExt::from_mode(0o755)).unwrap();
        disk::set_permissions(&file, PermissionsExt::from_mode(0o644)).unwrap();
        symlink("a/loader", root.join("z")).unwrap();
        let digest = hex::encode(trusted_file_digest(&file, owner).unwrap());
        let abi = format!(
            r#"["a",16877,"directory"]["z","link","a/loader"]["a/loader",33188,"{digest}"]"#
        );
        assert_eq!(
            hex::encode(abi_digest(&root, owner).unwrap()),
            hex::encode(Sha256::digest(abi))
        );
        let image = image_digest(&root).unwrap();
        disk::set_permissions(&file, PermissionsExt::from_mode(0o755)).unwrap();
        assert_ne!(image_digest(&root).unwrap(), image);
        assert!(trusted_file_digest(&root.join("z"), owner).is_err());
        let old = image_digest(&root).unwrap();
        disk::remove_file(root.join("z")).unwrap();
        symlink("/missing", root.join("z")).unwrap();
        assert_ne!(image_digest(&root).unwrap(), old);
        disk::set_permissions(&file, PermissionsExt::from_mode(0o666)).unwrap();
        assert!(abi_digest(&root, owner).is_err());
        assert!(trusted_file_digest(&file, owner).is_err());
        std::os::unix::net::UnixListener::bind(root.join("socket")).unwrap();
        assert!(image_digest(&root).is_err());
    }
}
