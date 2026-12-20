//! Observed GPU and device isolation. Authorization and lease ownership
//! remain with the launcher. Local observations cannot establish attachment.
use crate::cdi::{DeviceNode, normalize};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

/// A normalized, immutable plan containing no user-controlled device paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevicePlan {
    uuid_sha256: [u8; 32],
    driver: String,
    nodes: [DeviceNode; 3],
}

fn attribute(report: &str, name: &str, value: &str) -> Result<()> {
    ensure!(report.len() <= 64 * 1024, "oversized SMI report");
    let mut matches = report.lines().filter_map(|line| {
        let (label, found) = line.split_once(':')?;
        (label.trim() == name).then_some(found.trim())
    });
    ensure!(
        matches.next() == Some(value) && matches.next().is_none(),
        "missing, ambiguous or invalid SMI field: {name}"
    );
    Ok(())
}

fn csv(line: &str) -> Result<[&str; 3]> {
    ensure!(line.len() <= 4096, "oversized SMI row");
    let row = line.strip_suffix('\n').unwrap_or(line);
    ensure!(!row.chars().any(char::is_control), "unexpected SMI rows");
    let mut fields = row.split(',').map(str::trim);
    let (Some(a), Some(b), Some(c), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        anyhow::bail!("expected one SMI row with three fields");
    };
    Ok([a, b, c])
}

fn checked_identity<'a>(inventory: &'a str, expected: [u8; 32], driver: &str) -> Result<&'a str> {
    let [name, uuid, observed] = csv(inventory)?;
    ensure!(
        name == "NVIDIA H20"
            && observed == driver
            && driver.split('.').count() == 3
            && driver
                .split('.')
                .all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())),
        "wrong GPU or driver"
    );
    ensure!(
        uuid.starts_with("GPU-")
            && uuid.len() == 40
            && uuid.as_bytes()[4..].iter().enumerate().all(|(i, c)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    *c == b'-'
                } else {
                    c.is_ascii_hexdigit()
                }
            })
            && Sha256::digest(uuid.as_bytes())[..] == expected,
        "invalid GPU identity"
    );
    Ok(uuid)
}

impl DevicePlan {
    /// The caller pins and runs nvidia-smi with bounded output and deadlines.
    /// Inputs are name,uuid,driver_version CSV and conf-compute -q and -d.
    pub fn inspect(
        cdi: &[u8],
        cdi_sha256: [u8; 32],
        uuid_sha256: [u8; 32],
        expected_driver: &str,
        inventory: &str,
        cc: &str,
        devtools: &str,
    ) -> Result<Self> {
        let uuid = checked_identity(inventory, uuid_sha256, expected_driver)?;
        for (field, value) in [
            ("CC State", "ON"),
            ("CC GPUs Ready State", "Ready"),
            ("Multi-GPU Mode", "None"),
            ("CPU CC Capabilities", "INTEL TDX"),
        ] {
            attribute(cc, field, value)?;
        }
        attribute(devtools, "DevTools Mode", "OFF")?;
        let nodes = normalize(cdi, cdi_sha256, uuid, expected_driver)?;
        Ok(Self {
            uuid_sha256,
            driver: expected_driver.to_owned(),
            nodes,
        })
    }

    pub fn nodes(&self) -> &[DeviceNode; 3] {
        &self.nodes
    }
    pub fn uuid_sha256(&self) -> [u8; 32] {
        self.uuid_sha256
    }
    pub fn driver(&self) -> &str {
        &self.driver
    }

    /// Check the result of a successful query-compute-apps=pid without headers.
    pub fn require_idle(report: &str) -> Result<()> {
        ensure!(
            report.is_empty() || report == "\n",
            "GPU busy or client list malformed"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Engine {
    pub pid: u32,
    pub gpu_mib: u64,
}

impl Engine {
    /// Parse a single pid,process_name,used_gpu_memory row (no units).
    /// Only PrivateDevices::check_engine validates the live process.
    pub fn parse(report: &str) -> Result<Self> {
        let [pid, name, memory] = csv(report)?;
        let n = pid.parse::<u32>().context("invalid engine PID")?;
        let used = memory.parse::<u64>().context("invalid GPU memory use")?;
        ensure!(
            n > 1
                && i32::try_from(n).is_ok()
                && n.to_string() == pid
                && used > 0
                && used.to_string() == memory
                && matches!(name, "VLLM::EngineCore" | "VLLM::EngineCore_DP0"),
            "unexpected GPU application"
        );
        Ok(Self {
            pid: n,
            gpu_mib: used,
        })
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapping {
    inode: (u64, u64),
    number: (u32, u32),
    character: bool,
    mode: u32,
    uid: u32,
    gid: u32,
    single_link: bool,
}

#[cfg(any(target_os = "linux", test))]
impl Mapping {
    fn check(&self, node: &DeviceNode) -> Result<()> {
        ensure!(
            self.character && self.number == (node.major, node.minor) && self.single_link,
            "wrong device mapping"
        );
        Ok(())
    }

    fn private(&self, node: &DeviceNode, host: &Self, uid: u32) -> Result<()> {
        self.check(node)?;
        ensure!(
            self.inode != host.inode
                && self.mode == 0o600
                && self.uid == uid
                && self.gid == 0
                && (1..u32::MAX).contains(&uid),
            "unsafe private device"
        );
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux::{PrivateDevices, check_no_private_devices};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use rustix::{
        fs::{
            self, AtFlags, Dir, FileType, Mode, OFlags, Stat, StatVfsMountFlags, major, makedev,
            minor,
        },
        mount::{MountFlags, UnmountFlags, mount, unmount},
        process::{self, Gid, Pid, PidfdFlags, Uid},
    };
    use std::{
        fs::{File, metadata},
        io::Read,
        os::fd::{AsFd, AsRawFd, OwnedFd},
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
    };

    const PARENT: &str = "/run/nahwa-gpu";
    const PARENT_NAME: &str = "nahwa-gpu";
    const MAX_BYTES: u64 = 1024 * 1024;
    const MAX_INODES: u64 = 16;
    const NOFOLLOW: AtFlags = AtFlags::SYMLINK_NOFOLLOW;

    fn id(st: &Stat) -> (u64, u64) {
        (st.st_dev, st.st_ino)
    }
    fn directory(fd: impl AsFd, name: &str) -> Result<OwnedFd> {
        Ok(fs::openat(
            fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    }

    fn trusted_parent(create: bool) -> Result<Option<OwnedFd>> {
        let current = metadata("/proc/self/ns/mnt")?;
        let init = metadata("/proc/1/ns/mnt")?;
        ensure!(
            current.dev() == init.dev() && current.ino() == init.ino(),
            "private GPU grants require the system manager mount namespace"
        );
        let run = directory(fs::CWD, "/run")?;
        let rt = fs::fstat(&run)?;
        ensure!(
            rt.st_uid == 0
                && rt.st_gid == 0
                && rt.st_mode & 0o022 == 0
                && fs::fstatfs(&run)?.f_type == libc::TMPFS_MAGIC,
            "unexpected runtime root"
        );
        if create {
            match fs::mkdirat(&run, PARENT_NAME, Mode::from_raw_mode(0o700)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let parent = match directory(&run, PARENT_NAME) {
            Ok(fd) => fd,
            Err(e) if e.downcast_ref() == Some(&rustix::io::Errno::NOENT) && !create => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        let st = fs::fstat(&parent)?;
        ensure!(
            st.st_dev == rt.st_dev
                && st.st_uid == 0
                && st.st_gid == 0
                && st.st_mode & 0o7777 == 0o700,
            "unexpected GPU grant root"
        );
        Ok(Some(parent))
    }

    pub fn check_no_private_devices() -> Result<()> {
        if let Some(parent) = trusted_parent(false)? {
            ensure!(
                Dir::read_from(&parent)?.all(|entry| {
                    entry.is_ok_and(|entry| matches!(entry.file_name().to_bytes(), b"." | b".."))
                }),
                "private GPU grant remains"
            );
        }
        Ok(())
    }

    fn mount_grant(path: &Path) -> Result<()> {
        Ok(mount(
            "tmpfs",
            path,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NOEXEC,
            c"mode=0700,size=1048576,nr_inodes=16",
        )?)
    }

    fn grant_filesystem(dir: &OwnedFd) -> Result<()> {
        let fs = fs::fstatvfs(dir)?;
        let required = StatVfsMountFlags::NOSUID | StatVfsMountFlags::NOEXEC;
        let prohibited = StatVfsMountFlags::NODEV | StatVfsMountFlags::RDONLY;
        ensure!(
            fs::fstatfs(dir)?.f_type == libc::TMPFS_MAGIC
                && fs.f_flag.contains(required)
                && !fs.f_flag.intersects(prohibited)
                && fs
                    .f_blocks
                    .checked_mul(fs.f_frsize)
                    .is_some_and(|n| n > 0 && n <= MAX_BYTES)
                && (1..=MAX_INODES).contains(&fs.f_files),
            "invalid private GPU grant mount"
        );
        Ok(())
    }

    fn name(node: &DeviceNode) -> &'static str {
        node.path
            .strip_prefix("/dev/")
            .expect("constant device path")
    }

    fn observe(fd: impl AsFd, path: &str) -> Result<Mapping> {
        let st = fs::statat(fd, path, NOFOLLOW)?;
        Ok(Mapping {
            inode: id(&st),
            number: (major(st.st_rdev), minor(st.st_rdev)),
            character: FileType::from_raw_mode(st.st_mode).is_char_device(),
            mode: st.st_mode & 0o7777,
            uid: st.st_uid,
            gid: st.st_gid,
            single_link: st.st_nlink == 1,
        })
    }

    fn host_mapping(node: &DeviceNode) -> Result<Mapping> {
        let host = observe(fs::CWD, node.path)?;
        host.check(node)?;
        ensure!(host.uid == 0, "untrusted host node");
        Ok(host)
    }

    fn proc_text(proc: &OwnedFd, name: &str) -> Result<String> {
        let fd = fs::openat(
            proc,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        let mut text = String::new();
        File::from(fd).take(65537).read_to_string(&mut text)?;
        ensure!(text.len() <= 65536, "oversized process record");
        Ok(text)
    }

    fn check_live(proc: &OwnedFd, uid: u32, cgroup: &str, net: u64) -> Result<()> {
        let status = proc_text(proc, "status")?;
        let owner = format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}");
        ensure!(
            status.lines().any(|line| line == owner)
                && cgroup.starts_with("/system.slice/")
                && cgroup.ends_with(".service/guest")
                && proc_text(proc, "cgroup")? == format!("0::{cgroup}\n"),
            "wrong GPU cgroup or identity"
        );
        let ns =
            |fd: &OwnedFd, path: &str| fs::statat(fd, path, AtFlags::empty()).map(|s| s.st_ino);
        let caller = directory(fs::CWD, &format!("/proc/{}", std::process::id()))?;
        ensure!(
            ns(proc, "ns/net")? == net
                && ns(&caller, "ns/net")? != net
                && ns(proc, "ns/mnt")? != ns(&caller, "ns/mnt")?,
            "unexpected process namespace"
        );
        Ok(())
    }

    struct Granted {
        node: DeviceNode,
        host: Mapping,
        inode: (u64, u64),
    }

    /// Keep this guard until the process tree has been stopped. Explicit release
    /// reports failed cleanup to the lease owner so it can quarantine the slot.
    pub struct PrivateDevices {
        uid: u32,
        path: PathBuf,
        parent: OwnedFd,
        dir: Option<OwnedFd>,
        granted: Vec<Granted>,
        removed: bool,
    }

    impl PrivateDevices {
        pub(crate) fn create(plan: &DevicePlan, uid: u32) -> Result<Self> {
            ensure!(
                process::geteuid().is_root() && (1..u32::MAX).contains(&uid),
                "invalid grant owner"
            );
            check_no_private_devices()?;
            let parent = trusted_parent(true)?.context("GPU grant root absent")?;
            let mut nonce = [0; 16];
            File::open("/dev/urandom")?.read_exact(&mut nonce)?;
            let component = format!(".devices-{}", hex::encode(nonce));
            let path = Path::new(PARENT).join(&component);
            fs::mkdirat(&parent, component.as_str(), Mode::from_raw_mode(0o700))?;
            if let Err(error) = mount_grant(&path) {
                let _ = fs::unlinkat(&parent, component.as_str(), AtFlags::REMOVEDIR);
                return Err(error);
            }
            let dir = match directory(&parent, &component) {
                Ok(fd) => fd,
                Err(error) => {
                    let _ = unmount(&path, UnmountFlags::NOFOLLOW);
                    let _ = fs::unlinkat(&parent, component.as_str(), AtFlags::REMOVEDIR);
                    return Err(error);
                }
            };
            let mut grant = Self {
                uid,
                path,
                parent,
                dir: Some(dir),
                granted: Vec::with_capacity(3),
                removed: false,
            };
            grant.check_directory()?;
            for &node in plan.nodes() {
                let host = host_mapping(&node)?;
                let file = name(&node);
                fs::mknodat(
                    grant.fd()?,
                    file,
                    FileType::CharacterDevice,
                    Mode::from_raw_mode(0o600),
                    makedev(node.major, node.minor),
                )?;
                let created = observe(grant.fd()?, file)?;
                grant.granted.push(Granted {
                    node,
                    host,
                    inode: created.inode,
                });
                created.check(&node)?;
                ensure!(
                    created.uid == 0 && created.inode != host.inode,
                    "not a fresh device"
                );
                fs::chownat(
                    grant.fd()?,
                    file,
                    Some(Uid::from_raw(uid)),
                    Some(Gid::ROOT),
                    NOFOLLOW,
                )?;
            }
            grant.revalidate()?;
            Ok(grant)
        }

        fn fd(&self) -> Result<&OwnedFd> {
            self.dir
                .as_ref()
                .context("private GPU grant already closed")
        }

        fn check_directory(&self) -> Result<()> {
            let fd = self.fd()?;
            let st = fs::fstat(fd)?;
            let parent = trusted_parent(false)?.context("GPU grant root absent")?;
            let expected_parent = fs::fstat(&self.parent)?;
            grant_filesystem(fd)?;
            ensure!(
                st.st_uid == 0
                    && st.st_gid == 0
                    && st.st_dev != expected_parent.st_dev
                    && st.st_mode & 0o7777 == 0o700
                    && id(&fs::fstat(&parent)?) == id(&expected_parent)
                    && id(&fs::statat(
                        &parent,
                        self.path.file_name().context("no directory")?,
                        NOFOLLOW
                    )?) == id(&st),
                "private device directory changed"
            );
            Ok(())
        }

        pub fn revalidate(&self) -> Result<()> {
            self.check_directory()?;
            ensure!(self.granted.len() == 3, "partial grant");
            for g in &self.granted {
                let private = observe(self.fd()?, name(&g.node))?;
                ensure!(
                    private.inode == g.inode && host_mapping(&g.node)? == g.host,
                    "replaced GPU node"
                );
                private.private(&g.node, &g.host, self.uid)?;
            }
            Ok(())
        }

        pub fn properties(&self) -> Result<Vec<String>> {
            self.revalidate()?;
            let mut props = vec![
                "PrivateDevices=yes".to_owned(),
                "DevicePolicy=closed".to_owned(),
            ];
            for g in &self.granted {
                let file = self.path.join(name(&g.node));
                props.push(format!("DeviceAllow={} rw", g.node.path));
                // The driver may attempt to chmod its device path. A read-only
                // bind pins inode metadata while DeviceAllow controls device I/O.
                props.push(format!(
                    "BindReadOnlyPaths={}:{}",
                    file.display(),
                    g.node.path
                ));
            }
            Ok(props)
        }

        /// Verify the exact character inodes inside a running OCI process,
        /// using its pinned proc directory and the expected unified cgroup.
        pub fn check_process(&self, pid: u32, cgroup: &str, net_inode: u64) -> Result<()> {
            self.revalidate()?;
            let id = Pid::from_raw(i32::try_from(pid)?).context("invalid process")?;
            let pidfd = process::pidfd_open(id, PidfdFlags::empty())?;
            let proc = directory(fs::CWD, &format!("/proc/{pid}"))?;
            check_live(&proc, self.uid, cgroup, net_inode)?;
            // /proc/<pid>/root is the single deliberate procfs magic link.
            let root = fs::openat(
                &proc,
                "root",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let dev = directory(&root, "dev")?;
            for g in &self.granted {
                let visible = observe(&dev, name(&g.node))?;
                visible.private(&g.node, &g.host, self.uid)?;
                ensure!(visible.inode == g.inode, "unsanctioned private inode");
            }
            for entry in Dir::read_from(&dev)? {
                let entry = entry?;
                let file = entry.file_name().to_bytes();
                if self
                    .granted
                    .iter()
                    .any(|g| file == name(&g.node).as_bytes())
                {
                    continue;
                }
                ensure!(
                    !file.starts_with(b"nvidia") && file != b"dri" && file != b"accel",
                    "extra GPU node"
                );
                let st = fs::statat(&dev, entry.file_name(), NOFOLLOW)?;
                if FileType::from_raw_mode(st.st_mode).is_char_device() {
                    ensure!(
                        !self
                            .granted
                            .iter()
                            .any(|g| major(st.st_rdev) == g.node.major),
                        "unexpected GPU alias"
                    );
                }
            }
            check_live(&proc, self.uid, cgroup, net_inode)?;
            // A PID reused between pidfd_open and opening /proc must fail.
            // fdinfo reports -1 once the original process has been reaped.
            let info = proc_text(
                &directory(fs::CWD, "/proc/self/fdinfo")?,
                &pidfd.as_raw_fd().to_string(),
            )?;
            attribute(&info, "Pid", &pid.to_string())?;
            self.revalidate()
        }

        pub fn check_engine(&self, report: &str, cgroup: &str, net_inode: u64) -> Result<Engine> {
            let engine = Engine::parse(report)?;
            self.check_process(engine.pid, cgroup, net_inode)?;
            Ok(engine)
        }

        fn cleanup(&mut self) -> Result<()> {
            if self.removed {
                return Ok(());
            }
            self.check_directory()?;
            let fd = self.fd()?;
            let mut complete = true;
            for g in &self.granted {
                let file = name(&g.node);
                if observe(fd, file).is_ok_and(|s| s.inode == g.inode) {
                    complete &= fs::unlinkat(fd, file, AtFlags::empty()).is_ok();
                } else {
                    complete = false;
                }
            }
            ensure!(
                Dir::read_from(fd)?.all(|entry| {
                    entry.is_ok_and(|entry| matches!(entry.file_name().to_bytes(), b"." | b".."))
                }),
                "unexpected private GPU grant contents"
            );
            drop(self.dir.take());
            unmount(&self.path, UnmountFlags::NOFOLLOW)?;
            fs::unlinkat(
                &self.parent,
                self.path.file_name().context("no directory")?,
                AtFlags::REMOVEDIR,
            )?;
            self.removed = true;
            ensure!(complete, "device cleanup incomplete");
            Ok(())
        }

        pub fn release(mut self) -> Result<()> {
            // A surviving hard link or changed permissions must leave the
            // slot quarantined even if the named private nodes can be unlinked.
            let state = self.revalidate();
            self.cleanup()?;
            state
        }
    }

    impl Drop for PrivateDevices {
        fn drop(&mut self) {
            let _ = self.cleanup();
        }
    }
    #[test]
    #[ignore = "requires root and CAP_SYS_ADMIN in a disposable mount namespace"]
    fn kernel_checks_gpu_grant_filesystem() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path();
        let inspect = || grant_filesystem(&File::open(path)?.into());
        assert!(inspect().is_err(), "ordinary directory accepted");
        mount_grant(path)?;
        let accepted = inspect();
        unmount(path, UnmountFlags::NOFOLLOW)?;
        accepted?;

        mount(
            "tmpfs",
            path,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            c"mode=0700,size=1048576,nr_inodes=16",
        )?;
        let rejected = inspect();
        unmount(path, UnmountFlags::NOFOLLOW)?;
        assert!(rejected.is_err(), "nodev tmpfs accepted");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const UUID: &str = "GPU-00000000-1111-2222-3333-444444444444";
    const DRIVER: &str = "580.178.04";
    const INVENTORY: &str = "NVIDIA H20, GPU-00000000-1111-2222-3333-444444444444, 580.178.04\n";
    const CC: &str = "CC State : ON\nCC GPUs Ready State : Ready\nCPU CC Capabilities : INTEL TDX\nMulti-GPU Mode : None\n";
    const DEVTOOLS: &str = "DevTools Mode : OFF\n";

    fn plan(inventory: &str, cc: &str, devtools: &str) -> Result<DevicePlan> {
        let doc = serde_json::json!({
            "kind":"nvidia.com/gpu","cdiVersion":"0.7.0",
            "containerEdits":{"deviceNodes":[
                {"path":"/dev/nvidiactl","major":195,"minor":255,"permissions":"rw"},
                {"path":"/dev/nvidia-uvm","major":235,"permissions":"rw"}]},
            "devices":[{"name":UUID,"containerEdits":{"deviceNodes":[
                {"path":"/dev/nvidia0","major":195,"permissions":"rwm"}]}}]
        });
        let raw = serde_json::to_vec(&doc)?;
        DevicePlan::inspect(
            &raw,
            Sha256::digest(&raw).into(),
            Sha256::digest(UUID).into(),
            DRIVER,
            inventory,
            cc,
            devtools,
        )
    }

    #[test]
    fn one_pinned_cc_device_only() {
        let good = plan(INVENTORY, CC, DEVTOOLS).unwrap();
        assert_eq!(good.uuid_sha256()[..], Sha256::digest(UUID)[..]);
        assert_eq!(good.driver(), DRIVER);
        for row in [
            INVENTORY.repeat(2),
            INVENTORY.replace("H20", "H100"),
            INVENTORY.replace("4444", "3333"),
            INVENTORY.replace(DRIVER, "580.178.03"),
            INVENTORY.replace(DRIVER, ""),
            INVENTORY.replace("GPU-", "GPU_"),
        ] {
            assert!(plan(&row, CC, DEVTOOLS).is_err());
        }
        for report in [
            CC.to_owned() + "CC State : ON\n",
            CC.replace("State : Ready", "State : Not Ready"),
            CC.replace("ON", "OFF"),
            CC.replace("INTEL TDX", "unrecognized"),
            CC.replace("None", "MIG"),
        ] {
            assert!(plan(INVENTORY, &report, DEVTOOLS).is_err());
        }
        for debug in [
            "",
            "DevTools Mode : ON",
            "DevTools Mode: ON\nDevTools Mode: OFF",
        ] {
            assert!(plan(INVENTORY, CC, debug).is_err());
        }
    }

    #[test]
    fn no_client_before_admission_and_one_engine_afterwards() {
        DevicePlan::require_idle("").unwrap();
        DevicePlan::require_idle("\n").unwrap();
        assert!(DevicePlan::require_idle("1971\n").is_err());
        assert!(DevicePlan::require_idle("[N/A]\n").is_err());
        let live = "1971, VLLM::EngineCore, 83344\n";
        assert_eq!(
            Engine::parse(live).unwrap(),
            Engine {
                pid: 1971,
                gpu_mib: 83344
            }
        );
        for invalid in [
            live.repeat(2),
            live.replace("1971", "0"),
            live.replace("83344", "0"),
            live.replace("83344", "[N/A]"),
            live.replace("VLLM", "wrong"),
            live.replace("1971", "01971"),
        ] {
            assert!(Engine::parse(&invalid).is_err());
        }
    }

    #[test]
    fn a_private_node_must_be_distinct_and_narrower_than_the_host() {
        let plan = plan(INVENTORY, CC, DEVTOOLS).unwrap();
        for node in plan.nodes() {
            let host = Mapping {
                inode: (1, 2),
                number: (node.major, node.minor),
                character: true,
                mode: 0o666,
                uid: 0,
                gid: 0,
                single_link: true,
            };
            host.check(node).unwrap();
            let grant = Mapping {
                inode: (1, 3),
                uid: 995,
                mode: 0o600,
                ..host
            };
            grant.private(node, &host, 995).unwrap();
            for bad in [
                Mapping { uid: 0, ..grant },
                Mapping { gid: 995, ..grant },
                Mapping {
                    number: (0, 0),
                    ..grant
                },
                Mapping {
                    character: false,
                    ..grant
                },
                Mapping {
                    mode: 0o660,
                    ..grant
                },
                Mapping {
                    mode: 0o4600,
                    ..grant
                },
                Mapping {
                    single_link: false,
                    ..grant
                },
                Mapping {
                    inode: host.inode,
                    ..grant
                },
            ] {
                assert!(bad.private(node, &host, 995).is_err());
            }
        }
    }
}
