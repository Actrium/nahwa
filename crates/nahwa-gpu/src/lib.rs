//! Exclusive device authorization and observed Linux GPU isolation.
pub mod cdi;
pub mod device;
mod lease;
#[cfg(test)]
mod tests;

use actr_protocol::verifier::{hash_json, now_ms};
use anyhow::{Result, anyhow, ensure};
use asp_protocol::accelerator::{MAX_OBSERVATION_MS, Observation, Owner};
use device::DevicePlan;
use ed25519_dalek::VerifyingKey;
use lease::{DeviceLease, LeaseGrant};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use std::time::Instant;

/// The caller independently verifies the signed deployment, host policy
/// and package before selecting the device and the ASP observation key.
pub struct Assignment {
    pub owner: Owner,
    pub deployment_digest: [u8; 32],
    /// SHA-256 of the exact canonical SMI UUID. NVIDIA attestation UEID
    /// fingerprints are a separate reference and never select a lock file.
    pub device_digest: [u8; 32],
    pub authority: VerifyingKey,
}

/// A request is consumed on success or error. An old response cannot
/// satisfy a new check even when the lease generation did not change.
pub struct Lookup<'a> {
    approved: &'a Assignment,
    challenge: [u8; 32],
    started: Instant,
}

impl Assignment {
    fn fingerprint(&self) -> Result<[u8; 32]> {
        Ok(hash_json(
            "nahwa/accelerator-assignment/1",
            json!([
                hex::encode(self.owner.digest()?),
                hex::encode(self.deployment_digest),
                hex::encode(self.authority.as_bytes()),
            ]),
        ))
    }

    /// Exclude new local users while servicing an already released generation.
    /// This grants no device access. Only a current authenticated ASP grant can
    /// do that, independently of whether the machine was rolled back.
    pub fn maintenance(&self, generation: u64) -> Result<impl Send + use<>> {
        ensure!(
            generation > 0
                && !self.authority.is_weak()
                && self.deployment_digest != [0; 32]
                && self.device_digest != [0; 32],
            "invalid maintenance scope"
        );
        DeviceLease::maintenance(&LeaseGrant {
            device: self.device_digest,
            service: self.owner.service_id.into_bytes(),
            instance: self.owner.instance_id.into_bytes(),
            generation,
            assignment: self.fingerprint()?,
            issued_ms: 0,
            expires_ms: 0,
            revoked: true,
        })
    }

    pub fn lookup(&self) -> Result<Lookup<'_>> {
        self.owner.validate()?;
        ensure!(
            self.deployment_digest != [0; 32]
                && self.device_digest != [0; 32]
                && !self.authority.is_weak(),
            "invalid accelerator policy"
        );
        let mut challenge = [0; 32];
        SystemRandom::new()
            .fill(&mut challenge)
            .map_err(|_| anyhow!("accelerator challenge unavailable"))?;
        Ok(Lookup {
            approved: self,
            challenge,
            started: Instant::now(),
        })
    }
}

pub struct VerifiedSlot(LeaseGrant, Freshness);

#[derive(Clone, Copy)]
struct Freshness {
    started: Instant,
    deadline_ms: u64,
}

impl Freshness {
    fn current(&self) -> bool {
        self.started.elapsed().as_millis() < u128::from(MAX_OBSERVATION_MS)
            && now_ms() < self.deadline_ms
    }
}

impl Lookup<'_> {
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    pub fn verify(self, o: &Observation, signature: &[u8]) -> Result<VerifiedSlot> {
        let now = now_ms();
        let a = self.approved;
        ensure!(
            self.started.elapsed().as_millis() < u128::from(MAX_OBSERVATION_MS)
                && o.device_digest == a.device_digest
                && o.deployment_digest == a.deployment_digest,
            "stale lookup or changed accelerator deployment"
        );
        o.verify(&a.authority, signature, &a.owner, self.challenge, now)?;
        self.finish(o)
    }

    /// Accept an observation authenticated by the pinned ASP mTLS channel.
    pub fn verify_authenticated(self, o: &Observation) -> Result<VerifiedSlot> {
        let now = now_ms();
        let a = self.approved;
        ensure!(
            self.started.elapsed().as_millis() < u128::from(MAX_OBSERVATION_MS),
            "stale lookup or changed accelerator deployment"
        );
        o.verify_authenticated(
            &a.owner,
            a.device_digest,
            a.deployment_digest,
            self.challenge,
            now,
        )?;
        self.finish(o)
    }

    fn finish(self, o: &Observation) -> Result<VerifiedSlot> {
        let a = self.approved;
        let owner = &o.lease.owner;
        let assignment = a.fingerprint()?;
        let observed = Freshness {
            started: self.started,
            deadline_ms: o
                .observed_at_ms
                .checked_add(MAX_OBSERVATION_MS)
                .ok_or_else(|| anyhow!("invalid fence expiry"))?,
        };
        let (issued_ms, expires_ms) = if o.revoked {
            (o.observed_at_ms, observed.deadline_ms)
        } else {
            (o.lease.issued_at_ms, o.lease.expires_at_ms)
        };
        Ok(VerifiedSlot(
            LeaseGrant {
                device: a.device_digest,
                service: owner.service_id.into_bytes(),
                instance: owner.instance_id.into_bytes(),
                assignment,
                generation: o.lease.generation,
                issued_ms,
                expires_ms,
                revoked: o.revoked,
            },
            observed,
        ))
    }
}

/// Dropping a live grant without a verified drain leaves durable quarantine.
pub struct ActiveSlot {
    guard: DeviceLease,
    plan: DevicePlan,
    grant: LeaseGrant,
    observed: Freshness,
}

impl VerifiedSlot {
    pub fn acquire(
        self,
        plan: DevicePlan,
        idle: impl FnOnce() -> Result<String>,
    ) -> Result<ActiveSlot> {
        ensure!(
            self.0.device == plan.uuid_sha256(),
            "unassigned physical device"
        );
        ensure!(self.1.current(), "expired accelerator observation");
        let guard = DeviceLease::acquire(self.0, || {
            DevicePlan::require_idle(&idle()?)?;
            ensure!(self.1.current(), "expired during device lookup");
            Ok(())
        })?;
        let mut slot = ActiveSlot {
            guard,
            plan,
            grant: self.0,
            observed: self.1,
        };
        slot.check()?;
        Ok(slot)
    }

    /// Require a freshly signed fence, empty workload cgroup, no surviving
    /// mounts or private nodes and an idle device. Retain the lock while
    /// confirming the release with the remote authority.
    pub fn recover(self, drain: impl FnOnce() -> Result<()>) -> Result<impl Send + 'static> {
        ensure!(self.1.current(), "expired recovery observation");
        DeviceLease::recover(&self.0, || {
            drain()?;
            ensure!(self.1.current(), "expired during recovery");
            Ok(())
        })
    }
}

fn observation_fresh(expires_ms: u64, observed: &Freshness) -> bool {
    expires_ms == asp_protocol::accelerator::NO_EXPIRY_MS || observed.current()
}

impl ActiveSlot {
    pub fn generation(&self) -> u64 {
        self.grant.generation
    }
    pub fn plan(&self) -> &DevicePlan {
        &self.plan
    }
    pub fn check(&mut self) -> Result<()> {
        if !observation_fresh(self.grant.expires_ms, &self.observed) {
            self.guard.fence()?;
            return Err(anyhow!("fresh accelerator observation required"));
        }
        self.guard.check(&self.grant)
    }
    pub fn observe(&mut self, next: VerifiedSlot) -> Result<()> {
        self.check()?;
        if !next.1.current()
            || next.1.started <= self.observed.started
            || next.1.deadline_ms < self.observed.deadline_ms
        {
            self.guard.fence()?;
            return Err(anyhow!("reordered or expired accelerator observation"));
        }
        if self.grant == next.0 {
            self.guard.check(&next.0)?;
        } else {
            self.guard.renew(next.0)?;
        }
        self.grant = next.0;
        self.observed = next.1;
        self.check()
    }
    pub fn fence(&mut self) -> Result<()> {
        self.guard.fence()
    }
    pub fn release(self, revoked: VerifiedSlot, drain: impl FnOnce() -> Result<()>) -> Result<()> {
        ensure!(revoked.1.current(), "expired revocation observation");
        self.guard.release(&revoked.0, || {
            drain()?;
            ensure!(revoked.1.current(), "expired during device cleanup");
            Ok(())
        })
    }
    #[cfg(target_os = "linux")]
    pub fn private_devices(&mut self, uid: u32) -> Result<device::PrivateDevices> {
        self.check()?;
        let nodes = device::PrivateDevices::create(&self.plan, uid)?;
        self.check()?;
        Ok(nodes)
    }
}
