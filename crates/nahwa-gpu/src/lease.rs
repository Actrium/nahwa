//! Host-wide cooperative device lock and a durable cleanup barrier.
//!
//! Only the trusted launcher may supply the current authenticated ASP view.
//! Local state can reject reuse, never authorize it. Restoring an entire
//! volume must still be fenced by the live ASP generation and revocations.
//! The launcher must stop delivery before teardown and on any check error.

use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{Mode, OFlags, open, openat},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    os::unix::fs::{FileExt, MetadataExt},
    path::PathBuf,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const ROOT: &str = "/data/nahwa-device-leases";

/// Project an authenticated, current ASP authorization or revocation here.
/// The assignment digest covers pool, operation, revision, slot, policy and
/// immutable deployment inputs. The timestamps bound this statement itself,
/// including for a fresh revocation of a previously expired lease.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct LeaseGrant {
    /// Stable host lock key derived from the observed hardware UUID. A
    /// policy or assignment must never select an alternate alias for it.
    pub device: [u8; 32],
    pub service: [u8; 16],
    pub instance: [u8; 16],
    /// Bind the ASP owner, deployment and approved device evidence here.
    pub assignment: [u8; 32],
    pub generation: u64,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub revoked: bool,
}

impl LeaseGrant {
    fn validate(&self, now: u64, revoked: bool) -> Result<()> {
        ensure!(
            self.device != [0; 32]
                && self.service != [0; 16]
                && self.instance != [0; 16]
                && self.assignment != [0; 32]
                && self.generation != 0,
            "incomplete accelerator lease"
        );
        ensure!(
            self.revoked == revoked
                && self.issued_ms != 0
                && if !revoked && self.expires_ms == asp_protocol::accelerator::NO_EXPIRY_MS {
                    self.issued_ms <= now
                } else {
                    (self.issued_ms..self.expires_ms).contains(&now)
                },
            "inactive or stale ASP statement"
        );
        Ok(())
    }

    fn scope(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"nahwa/device-scope/1\0")
            .chain_update(self.device)
            .chain_update(self.service)
            .chain_update(self.instance)
            .chain_update(self.assignment)
            .chain_update(self.generation.to_be_bytes())
            .finalize()
            .into()
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
enum Phase {
    // Durably written before returning the guard. An unwound or killed
    // process leaves quarantine in place without relying on a destructor.
    Dirty,
    Fenced,
    Clean,
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    scope: [u8; 32],
    generation: u64,
    issued_ms: u64,
    observed_ms: u64,
    phase: Phase,
}

// Bound reads to a single fixed-size frame. A partial write, including a
// shortened or zero-length existing file, must never look like a first use.
const FRAME: usize = 512;

fn same(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

fn trusted(md: &Metadata, uid: u32, mode: u32) -> Result<()> {
    ensure!(
        md.uid() == uid && md.mode() & 0o7777 == mode,
        "untrusted lease owner or mode"
    );
    Ok(())
}

fn private_file(dir: &File, name: &str, uid: u32, create: bool) -> Result<File> {
    let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if create {
        flags |= OFlags::CREATE | OFlags::EXCL;
    }
    let file = File::from(openat(dir, name, flags, Mode::from_raw_mode(0o600))?);
    let md = file.metadata()?;
    trusted(&md, uid, 0o600)?;
    ensure!(md.is_file() && md.nlink() == 1, "invalid lease inode");
    Ok(file)
}

struct Directory {
    path: PathBuf,
    uid: u32,
}

impl Directory {
    fn host() -> Self {
        Self {
            path: ROOT.into(),
            uid: 0,
        }
    }

    fn open(&self) -> Result<File> {
        let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::CLOEXEC;
        // Production has just one ancestor below /, the trusted data mount.
        let parent = File::from(open(
            self.path.parent().context("missing data volume")?,
            flags,
            Mode::empty(),
        )?);
        let md = parent.metadata()?;
        ensure!(
            md.uid() == self.uid && md.mode() & 0o022 == 0,
            "untrusted data volume"
        );
        let dir = File::from(openat(
            &parent,
            self.path.file_name().context("missing lease directory")?,
            flags,
            Mode::empty(),
        )?);
        trusted(&dir.metadata()?, self.uid, 0o700)?;
        Ok(dir)
    }
}

struct Slot {
    root: Directory,
    dir: File,
    lock_name: String,
    lock: File,
    lock_len: u64,
    state_name: String,
    state: File,
    seal_name: String,
    seal: File,
    current: Option<Record>,
}

impl Slot {
    fn lock(root: Directory, device: &[u8; 32], recover: bool) -> Result<Self> {
        let dir = root.open()?;
        let name = hex::encode(device);
        let lock_name = format!("{name}.lease");
        let state_name = format!("{name}.state");
        let seal_name = format!("{name}.seal");
        // Share the host's stable flock inode with the existing exercise.
        // The experimental generation log is never rewritten or trusted.
        let lock = match private_file(&dir, &lock_name, root.uid, false) {
            Err(e) if !recover && e.downcast_ref::<Errno>() == Some(&Errno::NOENT) => {
                private_file(&dir, &lock_name, root.uid, true)?
            }
            result => result?,
        };
        lock.try_lock().context("device lease busy")?;
        let lock_len = lock.metadata()?.len();
        ensure!(lock_len.is_multiple_of(8), "torn host lock record");
        let (state, fresh) = match private_file(&dir, &state_name, root.uid, false) {
            Err(e) if !recover && e.downcast_ref::<Errno>() == Some(&Errno::NOENT) => {
                (private_file(&dir, &state_name, root.uid, true)?, true)
            }
            result => (result?, false),
        };
        // A single missing or rolled-back file can never establish a
        // pristine slot. Both must be absent on first use. Incomplete
        // writes require explicit operator repair before reconciliation.
        let seal = private_file(&dir, &seal_name, root.uid, fresh)?;
        let mut slot = Self {
            root,
            dir,
            lock_name,
            lock,
            lock_len,
            state_name,
            state,
            seal_name,
            seal,
            current: None,
        };
        if fresh {
            slot.persist(Record {
                scope: [0; 32],
                generation: 0,
                issued_ms: 0,
                observed_ms: 0,
                phase: Phase::Clean,
            })?;
        } else {
            slot.current = Some(slot.read()?);
        }
        slot.check()?;
        Ok(slot)
    }

    fn identity(&self) -> Result<()> {
        ensure!(
            self.lock.metadata()?.len() == self.lock_len,
            "host lock changed while held"
        );
        ensure!(
            same(&self.dir.metadata()?, &self.root.open()?.metadata()?),
            "replaced lease directory"
        );
        for (file, name) in [
            (&self.lock, &self.lock_name),
            (&self.state, &self.state_name),
            (&self.seal, &self.seal_name),
        ] {
            let current = private_file(&self.dir, name, self.root.uid, false)?;
            ensure!(
                same(&file.metadata()?, &current.metadata()?),
                "replaced lease file"
            );
        }
        Ok(())
    }

    // Detect torn records and copies under a different lock, directory or
    // state inode. The checksum is not a substitute for ASP authentication.
    fn checksum(&self, body: &[u8]) -> Result<[u8; 32]> {
        let mut hash = Sha256::new()
            .chain_update(b"nahwa/device-state/1\0")
            .chain_update(self.lock_name.as_bytes());
        for file in [&self.dir, &self.lock, &self.state, &self.seal] {
            let md = file.metadata()?;
            hash.update(md.ino().to_be_bytes());
        }
        Ok(hash.chain_update(body).finalize().into())
    }

    fn read(&self) -> Result<Record> {
        ensure!(
            self.state.metadata()?.len() == FRAME as u64 && self.seal.metadata()?.len() == 32,
            "incomplete lease state"
        );
        let mut raw = [0u8; FRAME];
        let mut seal = [0u8; 32];
        self.state.read_exact_at(&mut raw, 0)?;
        self.seal.read_exact_at(&mut seal, 0)?;
        ensure!(seal == self.checksum(&raw)?, "corrupt lease state");
        Ok(serde_json::from_slice(&raw)?)
    }

    fn check(&self) -> Result<Record> {
        self.identity()?;
        let saved = self.read()?;
        ensure!(Some(saved) == self.current, "replaced lease record");
        Ok(saved)
    }

    fn persist(&mut self, record: Record) -> Result<()> {
        if self.current.is_some() {
            self.check()?;
        } else {
            self.identity()?;
        }
        let mut frame = [b' '; FRAME];
        serde_json::to_writer(&mut frame[..], &record)?;
        let digest = self.checksum(&frame)?;
        self.state.write_all_at(&frame, 0)?;
        self.state.sync_all()?;
        self.seal.write_all_at(&digest, 0)?;
        self.seal.sync_all()?;
        self.dir.sync_all()?;
        self.current = Some(record);
        self.check()?;
        Ok(())
    }
}

fn wall_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

/// The active guard is intentionally non-cloneable. Keep it through teardown.
/// Dropping the guard alone releases only the kernel lock, never quarantine.
#[must_use]
pub struct DeviceLease {
    slot: Slot,
    grant: LeaseGrant,
    active: bool,
    started: Instant,
    baseline: u64,
    last_ms: u64,
}

/// Keeps the descriptor for an already drained slot locked. This token cannot
/// issue a grant, change a generation or transition a quarantined device.
pub(crate) struct Maintenance {
    _slot: Slot,
}

impl DeviceLease {
    pub(crate) fn maintenance(grant: &LeaseGrant) -> Result<Maintenance> {
        Self::maintenance_in(Directory::host(), grant)
    }

    fn maintenance_in(root: Directory, grant: &LeaseGrant) -> Result<Maintenance> {
        let slot = Slot::lock(root, &grant.device, true)?;
        let record = slot.check()?;
        ensure!(
            record.phase == Phase::Clean
                && record.generation != 0
                && record.generation == grant.generation
                && record.scope == grant.scope()
                && record.observed_ms <= wall_ms()?,
            "device not released for this assignment"
        );
        Ok(Maintenance { _slot: slot })
    }

    /// The probe must confirm the expected idle hardware while the lock is held.
    pub fn acquire(grant: LeaseGrant, idle_probe: impl FnOnce() -> Result<()>) -> Result<Self> {
        Self::acquire_in(Directory::host(), grant, idle_probe)
    }

    fn acquire_in(
        root: Directory,
        grant: LeaseGrant,
        idle_probe: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let baseline = wall_ms()?;
        grant.validate(baseline, false)?;
        let started = Instant::now();
        let slot = Slot::lock(root, &grant.device, false)?;
        let prior = slot.check()?;
        ensure!(prior.phase == Phase::Clean, "device quarantined");
        ensure!(
            baseline >= prior.observed_ms && grant.generation > prior.generation,
            "rollback or reused generation"
        );
        let mut guard = Self {
            slot,
            grant,
            active: false,
            started,
            baseline,
            last_ms: baseline,
        };
        idle_probe()?;
        let now = guard.now()?;
        grant.validate(now, false)?;
        guard.slot.persist(Record {
            scope: grant.scope(),
            generation: grant.generation,
            issued_ms: grant.issued_ms,
            observed_ms: guard.last_ms,
            phase: Phase::Dirty,
        })?;
        guard.active = true;
        guard.check(&grant)?;
        Ok(guard)
    }

    fn now(&mut self) -> Result<u64> {
        let wall = wall_ms()?;
        ensure!(wall >= self.last_ms, "clock moved backwards");
        let elapsed: u64 = self.started.elapsed().as_millis().try_into()?;
        let current = wall.max(
            self.baseline
                .checked_add(elapsed)
                .context("clock overflow")?,
        );
        // Compare subsequent wall samples to wall samples only. The
        // monotonic elapsed-time floor also bounds use on a stalled clock.
        self.last_ms = wall;
        Ok(current)
    }

    /// Check a fresh, authenticated ASP observation before every sensitive transition.
    pub fn check(&mut self, current: &LeaseGrant) -> Result<()> {
        self.validate(current, false)
    }

    pub fn renew(&mut self, current: LeaseGrant) -> Result<()> {
        self.validate(&current, true)
    }

    fn validate(&mut self, current: &LeaseGrant, renewal: bool) -> Result<()> {
        ensure!(self.active, "lease fenced");
        // Invalidate first. Any I/O error, failed check or panic must leave
        // the device unusable even if the caller retries with an old grant.
        self.active = false;
        let now = self.now()?;
        self.grant.validate(now, false)?;
        current.validate(now, false)?;
        let mut record = self.slot.check()?;
        ensure!(
            record.phase == Phase::Dirty && self.grant.scope() == current.scope(),
            "lease scope changed"
        );
        if renewal {
            // An authenticated admission may shorten a boot reservation.
            // Only a strictly newer grant can change the active deadline.
            ensure!(current.issued_ms > self.grant.issued_ms, "stale renewal");
            record.issued_ms = current.issued_ms;
            record.observed_ms = self.last_ms;
            self.slot.persist(record)?;
        } else {
            ensure!(self.grant == *current, "lease superseded");
        }
        let after = self.now()?;
        self.grant.validate(after, false)?;
        current.validate(after, false)?;
        self.grant = *current;
        self.active = true;
        Ok(())
    }

    /// Block new work before stopping the process tree or contacting ASP.
    pub fn fence(&mut self) -> Result<()> {
        self.active = false;
        let mut record = self.slot.check()?;
        if record.phase != Phase::Fenced {
            record.phase = Phase::Fenced;
            record.observed_ms = record.observed_ms.max(self.last_ms);
            self.slot.persist(record)?;
        }
        Ok(())
    }

    /// Require a current ASP revocation covering this exact grant, then
    /// check the drained process tree, mounts, device nodes and GPU idleness.
    pub fn release(
        mut self,
        revoked: &LeaseGrant,
        cleanup_probe: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.fence()?;
        Self::clear(&mut self.slot, revoked, false, cleanup_probe)
    }

    /// Reconfirm the exact device after interruption, retaining the lock
    /// until the caller receives the remote cleanup result.
    pub(crate) fn recover(
        revoked: &LeaseGrant,
        cleanup_probe: impl FnOnce() -> Result<()>,
    ) -> Result<Maintenance> {
        Self::recover_in(Directory::host(), revoked, cleanup_probe)
    }

    fn recover_in(
        root: Directory,
        revoked: &LeaseGrant,
        cleanup_probe: impl FnOnce() -> Result<()>,
    ) -> Result<Maintenance> {
        let mut slot = Slot::lock(root, &revoked.device, true)?;
        Self::clear(&mut slot, revoked, true, cleanup_probe)?;
        Ok(Maintenance { _slot: slot })
    }

    fn clear(
        slot: &mut Slot,
        revoked: &LeaseGrant,
        reconcile_clean: bool,
        cleanup_probe: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut record = slot.check()?;
        ensure!(
            (record.phase != Phase::Clean || reconcile_clean)
                && record.scope == revoked.scope()
                && record.generation == revoked.generation
                && record.issued_ms <= revoked.issued_ms,
            "revocation does not match the fenced lease"
        );
        let started = Instant::now();
        let before = wall_ms()?;
        ensure!(
            record.observed_ms <= before,
            "clock rollback during cleanup"
        );
        revoked.validate(before, true)?;
        cleanup_probe()?;
        let after = wall_ms()?;
        ensure!(after >= before, "clock rollback during cleanup");
        let elapsed = u64::try_from(started.elapsed().as_millis())?;
        revoked.validate(after.max(before.saturating_add(elapsed)), true)?;
        record.observed_ms = after;
        record.phase = Phase::Clean;
        slot.persist(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    use tempfile::TempDir;

    struct Fixture(TempDir);
    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir(root.path().join("leases")).unwrap();
            fs::set_permissions(
                root.path().join("leases"),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
            Self(root)
        }

        fn root(&self) -> Directory {
            Directory {
                path: self.0.path().join("leases"),
                uid: self.0.path().metadata().unwrap().uid(),
            }
        }

        fn file(&self, extension: &str) -> PathBuf {
            self.root()
                .path
                .join(format!("{}.{}", hex::encode([1u8; 32]), extension))
        }

        fn grant(&self, generation: u64) -> LeaseGrant {
            let now = wall_ms().unwrap();
            LeaseGrant {
                device: [1; 32],
                service: [2; 16],
                instance: [3; 16],
                assignment: [4; 32],
                generation,
                issued_ms: now - 5000,
                expires_ms: now + 30000,
                revoked: false,
            }
        }

        fn acquire(&self, grant: LeaseGrant) -> Result<DeviceLease> {
            DeviceLease::acquire_in(self.root(), grant, || Ok(()))
        }

        fn recover(&self, revoked: &LeaseGrant) -> Result<()> {
            let mut slot = Slot::lock(self.root(), &revoked.device, true)?;
            DeviceLease::clear(&mut slot, revoked, false, || Ok(()))
        }
    }

    fn revoked(g: LeaseGrant) -> LeaseGrant {
        LeaseGrant {
            revoked: true,
            issued_ms: wall_ms().unwrap(),
            ..g
        }
    }

    #[test]
    fn maintenance_requires_the_exact_drained_assignment_and_blocks_new_grants() {
        let f = Fixture::new();
        let grant = f.grant(5);
        let lock = |g| DeviceLease::maintenance_in(f.root(), &g);
        assert!(lock(grant).is_err());
        let active = f.acquire(grant).unwrap();
        assert!(lock(grant).is_err());
        drop(active);
        assert!(lock(grant).is_err());
        f.recover(&revoked(grant)).unwrap();
        assert!(
            lock(LeaseGrant {
                assignment: [9; 32],
                ..grant
            })
            .is_err()
        );
        assert!(lock(f.grant(4)).is_err());
        let offline = lock(grant).unwrap();
        assert!(lock(grant).is_err());
        assert!(f.acquire(f.grant(6)).is_err());
        drop(offline);
        assert!(f.acquire(grant).is_err());
        assert!(f.acquire(f.grant(6)).is_ok());
    }

    #[test]
    fn startup_once_lease_with_no_expiry_survives_elapsed_time_until_fence_and_release() {
        let f = Fixture::new();
        let mut g = f.grant(5);
        g.expires_ms = asp_protocol::accelerator::NO_EXPIRY_MS;
        let mut lease = f.acquire(g).unwrap();
        // Simulate running far past the old 30s/30m lease window.
        lease.started -= std::time::Duration::from_secs(7200);
        lease.check(&g).unwrap();
        lease.fence().unwrap();
        assert!(lease.check(&g).is_err());
        let mut rev = revoked(g);
        rev.expires_ms = rev.issued_ms + 30_000;
        lease.release(&rev, || Ok(())).unwrap();
        assert!(f.acquire(f.grant(6)).is_ok());
    }

    #[test]
    fn same_device_conflicts_and_only_new_authority_can_reacquire() {
        let f = Fixture::new();
        let g = f.grant(7);
        let mut lease = f.acquire(g).unwrap();
        assert!(f.acquire(g).is_err());
        assert!(f.acquire(f.grant(8)).is_err());
        let second = f
            .acquire(LeaseGrant {
                device: [8; 32],
                ..g
            })
            .unwrap();
        drop(second);
        lease.check(&g).unwrap();
        lease.fence().unwrap();
        assert!(lease.check(&g).is_err());
        lease
            .release(&revoked(g), || {
                assert!(f.acquire(f.grant(8)).is_err());
                Ok(())
            })
            .unwrap();
        for generation in [1, 6, 7] {
            assert!(f.acquire(f.grant(generation)).is_err());
        }
        drop(f.acquire(f.grant(8)).unwrap());
    }

    #[test]
    fn busy_probe_does_not_consume_generation() {
        let f = Fixture::new();
        let g = f.grant(1);
        assert!(DeviceLease::acquire_in(f.root(), g, || anyhow::bail!("busy")).is_err());
        drop(f.acquire(g).unwrap());
    }

    #[test]
    fn stale_expired_or_substituted_authorization_permanently_fences() {
        for change in [
            |g: &mut LeaseGrant| g.generation += 1,
            |g: &mut LeaseGrant| g.service = [9; 16],
            |g: &mut LeaseGrant| g.device = [9; 32],
            |g: &mut LeaseGrant| g.instance = [8; 16],
            |g: &mut LeaseGrant| g.assignment = [8; 32],
            |g: &mut LeaseGrant| g.revoked = true,
            |g: &mut LeaseGrant| g.expires_ms = wall_ms().unwrap(),
            |g: &mut LeaseGrant| g.issued_ms = wall_ms().unwrap() + 10000,
        ] {
            let f = Fixture::new();
            let g = f.grant(5);
            let mut lease = f.acquire(g).unwrap();
            let mut next = LeaseGrant {
                issued_ms: g.issued_ms + 500,
                expires_ms: g.expires_ms + 500,
                ..g
            };
            change(&mut next);
            assert!(lease.renew(next).is_err());
            assert!(lease.check(&g).is_err());
            drop(lease);
            assert!(f.acquire(f.grant(6)).is_err());
            f.recover(&revoked(g)).unwrap();
        }
    }

    #[test]
    fn renewal_cannot_resurrect_an_expired_or_superseded_grant() {
        let f = Fixture::new();
        let g = f.grant(5);
        let mut lease = f.acquire(g).unwrap();
        let next = LeaseGrant {
            issued_ms: g.issued_ms + 1000,
            expires_ms: g.expires_ms + 500,
            ..g
        };
        lease.renew(next).unwrap();
        lease.check(&next).unwrap();
        assert!(lease.check(&g).is_err());
        assert!(lease.check(&next).is_err());
        lease.release(&revoked(next), || Ok(())).unwrap();
        let g = f.grant(6);
        let mut lease = f.acquire(g).unwrap();
        lease.started -= std::time::Duration::from_secs(40);
        assert!(
            lease
                .renew(LeaseGrant {
                    issued_ms: g.issued_ms + 1,
                    expires_ms: g.expires_ms + 50000,
                    ..g
                })
                .is_err()
        );
        assert!(lease.check(&g).is_err());
    }

    #[test]
    fn appraised_admission_shortens_a_provisional_deadline() {
        let f = Fixture::new();
        let reserved = f.grant(5);
        let mut lease = f.acquire(reserved).unwrap();
        let admitted = LeaseGrant {
            issued_ms: reserved.issued_ms + 1,
            expires_ms: reserved.expires_ms - 5_000,
            ..reserved
        };
        lease.renew(admitted).unwrap();
        lease.check(&admitted).unwrap();
        assert!(lease.renew(reserved).is_err());
        assert!(lease.check(&admitted).is_err());
        lease.release(&revoked(admitted), || Ok(())).unwrap();
    }

    #[test]
    fn clock_rollback_or_revocation_ends_current_use() {
        for rollback in [false, true] {
            let f = Fixture::new();
            let g = f.grant(1);
            let mut lease = f.acquire(g).unwrap();
            if rollback {
                lease.last_ms += 10_000;
                assert!(lease.check(&g).is_err());
            } else {
                assert!(lease.check(&revoked(g)).is_err());
            }
            assert!(lease.check(&g).is_err());
            drop(lease);
            assert!(f.acquire(f.grant(2)).is_err());
        }
    }

    #[test]
    fn quarantine_survives_drop_and_a_failed_cleanup() {
        for crash in [false, true] {
            let f = Fixture::new();
            let g = f.grant(9);
            let lease = f.acquire(g).unwrap();
            if crash {
                drop(lease);
            } else {
                assert!(
                    lease
                        .release(&revoked(g), || anyhow::bail!("device in use"))
                        .is_err()
                );
            }
            for bad in [
                g,
                revoked(LeaseGrant {
                    service: [5; 16],
                    ..g
                }),
                revoked(LeaseGrant { generation: 8, ..g }),
                revoked(LeaseGrant {
                    generation: 10,
                    ..g
                }),
                revoked(LeaseGrant {
                    instance: [1; 16],
                    ..g
                }),
                revoked(LeaseGrant {
                    assignment: [1; 32],
                    ..g
                }),
                revoked(LeaseGrant {
                    device: [2; 32],
                    ..g
                }),
                LeaseGrant {
                    expires_ms: wall_ms().unwrap(),
                    ..revoked(g)
                },
            ] {
                assert!(f.recover(&bad).is_err());
            }
            assert!(f.acquire(f.grant(10)).is_err());
            f.recover(&revoked(g)).unwrap();
            assert!(f.recover(&revoked(g)).is_err());
            drop(f.acquire(f.grant(10)).unwrap());
        }
    }

    #[test]
    fn interrupted_release_rechecks_a_clean_device_and_holds_its_lock() {
        let f = Fixture::new();
        let grant = f.grant(9);
        f.acquire(grant)
            .unwrap()
            .release(&revoked(grant), || Ok(()))
            .unwrap();
        assert!(DeviceLease::recover_in(f.root(), &revoked(f.grant(10)), || Ok(())).is_err());
        assert!(
            DeviceLease::recover_in(f.root(), &revoked(grant), || {
                anyhow::bail!("device became busy")
            })
            .is_err()
        );
        let recovered = DeviceLease::recover_in(f.root(), &revoked(grant), || Ok(())).unwrap();
        assert!(f.acquire(f.grant(10)).is_err());
        drop(recovered);
        assert!(f.acquire(f.grant(10)).is_ok());
    }

    #[test]
    fn changed_owner_mode_links_or_inode_deny_use() {
        for ext in ["state", "seal", "lease"] {
            for action in ["symlink", "hardlink", "mode", "replace"] {
                let f = Fixture::new();
                let g = f.grant(1);
                let mut lease = f.acquire(g).unwrap();
                let path = f.file(ext);
                let old = path.with_extension("old");
                match action {
                    "symlink" => {
                        fs::rename(&path, &old).unwrap();
                        symlink(&old, &path).unwrap();
                    }
                    "hardlink" => fs::hard_link(&path, &old).unwrap(),
                    "mode" => {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap()
                    }
                    _ => {
                        fs::rename(&path, &old).unwrap();
                        fs::copy(&old, &path).unwrap();
                    }
                }
                assert!(lease.check(&g).is_err());
                drop(lease);
                assert!(f.acquire(f.grant(2)).is_err());
                assert!(f.recover(&revoked(g)).is_err());
            }
        }
        let f = Fixture::new();
        let mut target = f.root();
        target.uid += 1;
        assert!(target.open().is_err());
        fs::set_permissions(&f.root().path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(f.acquire(f.grant(1)).is_err());
        fs::set_permissions(&f.root().path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(f.0.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(f.acquire(f.grant(1)).is_err());
    }

    #[test]
    fn removing_or_rolling_back_only_one_file_cannot_clear_quarantine() {
        for ext in ["state", "seal"] {
            for missing in [false, true] {
                let f = Fixture::new();
                let prior = f.grant(1);
                f.acquire(prior)
                    .unwrap()
                    .release(&revoked(prior), || Ok(()))
                    .unwrap();
                let path = f.file(ext);
                let pristine = fs::read(&path).unwrap();
                let second = f.grant(2);
                drop(f.acquire(second).unwrap());
                if missing {
                    fs::remove_file(&path).unwrap();
                } else {
                    fs::write(&path, &pristine).unwrap();
                }
                assert!(f.acquire(f.grant(3)).is_err());
                assert!(f.recover(&revoked(second)).is_err());
            }
        }
    }

    #[test]
    fn replaced_directory_and_altered_host_lock_fence_the_active_guard() {
        let f = Fixture::new();
        let g = f.grant(1);
        let mut lease = f.acquire(g).unwrap();
        let old = f.0.path().join("old");
        fs::rename(f.root().path, &old).unwrap();
        symlink(&old, f.root().path).unwrap();
        assert!(lease.check(&g).is_err());
        let f = Fixture::new();
        let mut lease = f.acquire(g).unwrap();
        fs::write(f.file("lease"), 3u64.to_be_bytes()).unwrap();
        assert!(lease.check(&g).is_err());
    }

    #[test]
    fn concurrent_contenders_cannot_both_observe_an_idle_slot() {
        use std::sync::{
            Arc, Barrier,
            atomic::{AtomicUsize, Ordering},
        };
        let f = Fixture::new();
        let ready = Arc::new(Barrier::new(2));
        let finished = Arc::new(Barrier::new(2));
        let observed = Arc::new(AtomicUsize::new(0));
        let workers = [1, 2].map(|generation| {
            let root = f.root();
            let g = f.grant(generation);
            let (ready, finished, observed) = (ready.clone(), finished.clone(), observed.clone());
            std::thread::spawn(move || {
                ready.wait();
                let acquired = DeviceLease::acquire_in(root, g, || {
                    observed.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                });
                finished.wait();
                acquired.is_ok()
            })
        });
        let [a, b] = workers.map(|w| w.join().unwrap());
        assert_ne!(a, b);
        assert_eq!(observed.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn torn_and_corrupted_existing_records_require_reconciliation() {
        for length in [0, 1, FRAME - 1, FRAME, FRAME + 1] {
            let f = Fixture::new();
            let g = f.grant(1);
            let mut lease = f.acquire(g).unwrap();
            let path = f.file("state");
            fs::write(&path, vec![0; length]).unwrap();
            assert!(lease.check(&g).is_err());
            drop(lease);
            assert!(f.acquire(f.grant(2)).is_err());
            assert!(f.recover(&revoked(g)).is_err());
        }
    }
}
