use super::{Deployment, Policy, Reference, VerifyingKey, hex_bytes};
use crate::release_baseline::{BaselinePolicy, Expected};
use actr_protocol::verifier::now_ms;
use anyhow::Result;
use loran_server::service::http::attestation::release_baseline::{
    ApprovedReleaseBaseline, ReleaseBaselineAuthority,
};
use std::path::Path;

pub(super) struct Authority {
    policy: BaselinePolicy,
    expected: Expected,
    launch_digest: [u8; 32],
    boot_digest: [u8; 32],
}

impl Authority {
    pub(super) fn new(
        directory: &Path,
        minimum_generation: u64,
        operator: &VerifyingKey,
        deployment: &Deployment,
        reference: &Reference,
        policy: &Policy,
    ) -> Result<Self> {
        Ok(Self {
            policy: BaselinePolicy::open(directory, deployment.service)?,
            expected: Expected {
                reference_sha256: deployment.reference,
                inventory_sha256: deployment.inventory,
                operator: *operator,
                boot_pins: [
                    hex_bytes(&reference.uki_pe_sha384)?,
                    hex_bytes(&reference.kernel_pe_sha384)?,
                    hex_bytes(&reference.load_options_sha384)?,
                    hex_bytes(&reference.initrd_sha384)?,
                ],
                minimum_generation,
            },
            launch_digest: policy.measurements.launch,
            boot_digest: policy.boot_digest,
        })
    }

    fn checked(&self) -> Result<ApprovedReleaseBaseline> {
        let snapshot = self.policy.check(&self.expected, now_ms())?;
        // This is the lifetime of a fresh status observation, not an expiry
        // of the independently administered approval.
        let deadline = now_ms()
            .checked_add(15_000)
            .filter(|deadline| *deadline < (1 << 53))
            .ok_or_else(|| anyhow::anyhow!("baseline status deadline overflow"))?;
        Ok(ApprovedReleaseBaseline {
            version: snapshot.version,
            statement_sha256: snapshot.statement_sha256,
            debug_enabled: snapshot.debug_enabled,
            provision_trust_sha256: snapshot.manifest_sha256,
            provision_trust: snapshot.manifest,
            inventory: snapshot.inventory,
            reference_digest: self.expected.reference_sha256,
            launch_digest: self.launch_digest,
            boot_digest: self.boot_digest,
            revision: snapshot.generation,
            expires_ms: deadline,
        })
    }
}

#[async_trait::async_trait]
impl ReleaseBaselineAuthority for Authority {
    async fn current(&self, reference_digest: [u8; 32]) -> Result<Option<ApprovedReleaseBaseline>> {
        if reference_digest != self.expected.reference_sha256 {
            return Ok(None);
        }
        self.checked().map(Some)
    }
}
