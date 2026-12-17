//! Private adapter for Loran's signed, single-H20 Test profile.
//! Every claim originates from the vendor validators. Policy remains in Loran.
use actr_protocol::verifier::{
    compute::evidence::{Coverage, EvidenceCoverage},
    hash_bytes,
};
use anyhow::ensure;
use loran_server::service::http::attestation::provider::{
    AppraiseRequest, AttestationProvider, HardwareFacts, Measurements, ProviderError, Tcb,
    launch_digest,
};
use nahwa_appraiser::{Appraiser, Config, Observations};
use nahwa_evidence::{
    hex_bytes,
    profile::{H20Evidence, cloud_h20},
};
use std::fmt;
use tokio::time::Instant;

pub(super) struct Hardware {
    verifier: Appraiser,
    boot: nahwa_evidence::ccel::BootPins,
    reference: [u8; 32],
    profile_digest: [u8; 32],
}

impl fmt::Debug for Hardware {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hardware").finish_non_exhaustive()
    }
}

impl Hardware {
    pub(super) fn new(
        config: Config,
        reference: [u8; 32],
        boot: nahwa_evidence::ccel::BootPins,
    ) -> anyhow::Result<Self> {
        ensure!(
            config.service_td.is_some(),
            "missing approved service TD pin"
        );
        nahwa_evidence::ccel::validate_pins(&boot)?;
        let profile_digest = cloud_h20(reference).digest().map_err(anyhow::Error::msg)?;
        Ok(Self {
            verifier: Appraiser::new(config)?,
            boot,
            reference,
            profile_digest,
        })
    }

    fn decode(&self, request: &AppraiseRequest<'_>) -> Result<H20Evidence, ProviderError> {
        if request.now_ms == 0 || Instant::now() >= request.deadline {
            return Err(ProviderError::Timeout);
        }
        if request.profile != &cloud_h20(self.reference) {
            return Err(ProviderError::Unsupported);
        }
        if request.request_id == [0; 16] {
            return Err(ProviderError::InvalidEvidence);
        }
        // Policy::evaluate verified the launcher commitment before constructing
        // this envelope. Decode the original bytes again under the locally
        // selected adapter, independent of the caller's profile fields.
        let decoded = H20Evidence::decode(
            request.envelope.encode(),
            request.binding,
            self.reference,
            self.profile_digest,
            request.envelope.digest(),
        )
        .map_err(|_| ProviderError::InvalidEvidence)?;
        if decoded.report_data != request.report_data {
            return Err(ProviderError::Mismatch);
        }
        nahwa_evidence::ccel::require_boot(decoded.envelope.boot_log(), self.boot)
            .map_err(|_| ProviderError::Mismatch)?;
        Ok(decoded)
    }
}

fn failure(error: anyhow::Error) -> ProviderError {
    if error.is::<tokio::time::error::Elapsed>() {
        return ProviderError::Timeout;
    }
    if error.is::<std::io::Error>()
        || error.is::<tokio::task::JoinError>()
        || error.is::<tokio::sync::TryAcquireError>()
    {
        return ProviderError::Unavailable;
    }
    // Preserve a stable, redacted code at the public boundary. Underlying
    // vendor diagnostics can contain machine-specific identifiers.
    match error.to_string().as_str() {
        "collateral unavailable"
        | "expired DCAP collateral"
        | "DCAP collateral outside its validity window" => ProviderError::CollateralUnavailable,
        "appraisal deadline exceeded" | "expired appraisal" => ProviderError::Timeout,
        "vendor digest mismatch"
        | "unsafe vendor source"
        | "unapproved nvattest version"
        | "appraisal capacity exhausted" => ProviderError::Unavailable,
        _ => ProviderError::InvalidEvidence,
    }
}

#[async_trait::async_trait]
impl AttestationProvider for Hardware {
    async fn appraise(&self, request: AppraiseRequest<'_>) -> Result<HardwareFacts, ProviderError> {
        let decoded = self.decode(&request)?;
        let facts = self
            .verifier
            .appraise(
                request.request_id,
                &decoded,
                request.now_ms,
                request.deadline,
            )
            .await
            .map_err(failure)?;
        project(&request, self.profile_digest, facts)
    }
}

fn field<const N: usize>(value: &str) -> Result<[u8; N], ProviderError> {
    hex_bytes(value).map_err(|_| ProviderError::InvalidEvidence)
}

fn project(
    request: &AppraiseRequest<'_>,
    profile_digest: [u8; 32],
    result: Observations,
) -> Result<HardwareFacts, ProviderError> {
    if Instant::now() >= request.deadline {
        return Err(ProviderError::Timeout);
    }
    let request_id = field(&result.request_id)?;
    let report_data = field(&result.report_data)?;
    let accelerator_nonce = field(&result.gpu.gpu_nonce)?;
    let cpu_digest = field(&result.quote_digest)?;
    let boot_digest = field(&result.ccel_digest)?;
    let accelerator_digest = field(&result.gpu_digest)?;
    if request_id != request.request_id
        || report_data != request.report_data
        || accelerator_nonce != request.binding.gpu_nonce
        || cpu_digest != hash_bytes(request.envelope.cpu_report())
        || boot_digest != hash_bytes(request.envelope.boot_log())
        || accelerator_digest != hash_bytes(request.envelope.accelerator_report())
        || result.gpu.measres != "success"
        || result.gpu.attachment != "unknown"
        || !(1..=1024).contains(&result.events)
        || result.service_td.is_none()
    {
        return Err(ProviderError::Mismatch);
    }
    if result.intel_collateral_expires_ms <= request.now_ms
        || result
            .gpu_collateral_expires_ms
            .is_some_and(|t| t <= request.now_ms)
    {
        return Err(ProviderError::CollateralUnavailable);
    }
    let tcb = match result.tcb.as_str() {
        "UpToDate" => Tcb::UpToDate,
        "OutOfDate" => Tcb::OutOfDate,
        _ => return Err(ProviderError::Denied),
    };
    let launch = launch_digest(&result.mrtd, &result.rtmrs, result.service_td.as_deref())?;
    // Keep the exact nvattest hwmodel and SHA-256 of the UEID claim
    // string. The scheduler uses the separate SMI UUID fingerprint.
    let measurements = Measurements {
        launch,
        device: field(&result.gpu.device_digest)?,
        model: result.gpu.model,
        driver: result.gpu.driver,
        firmware: result.gpu.vbios,
    };
    Ok(HardwareFacts {
        request_id,
        profile_digest,
        report_data,
        accelerator_nonce,
        cpu_digest,
        boot_digest,
        accelerator_digest,
        boot_events: result.events,
        measurements,
        tcb,
        advisories: result.advisories,
        coverage: EvidenceCoverage {
            cpu: Coverage::Verified,
            boot: Coverage::Verified,
            accelerator: Coverage::Verified,
            attachment: Coverage::Unknown,
        },
        cpu_collateral_expires_ms: result.intel_collateral_expires_ms,
        accelerator_collateral_expires_ms: result.gpu_collateral_expires_ms,
        // Appraiser only returns Observations after all three distinct
        // endorsement chains pass OCSP status, response and nonce checks.
        accelerator_revocation_checked: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::compute::{Binding, evidence::EvidenceEnvelope};
    use nahwa_appraiser::{GpuFacts, PinnedFile};
    use std::time::Duration;

    #[test]
    fn project_authenticated_facts_without_escalating_coverage() {
        let binding = Binding::from_context_digest([1; 32]);
        let profile = cloud_h20([2; 32]);
        let e =
            EvidenceEnvelope::new(&profile, binding.context, b"quote", b"boot", b"gpu").unwrap();
        let input = AppraiseRequest {
            request_id: [3; 16],
            profile: &profile,
            binding: &binding,
            envelope: &e,
            report_data: binding.report_data(e.accelerator_report()),
            now_ms: 1234,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let observations = || Observations {
            request_id: hex::encode(input.request_id),
            gpu: GpuFacts {
                device_digest: hex::encode(hash_bytes(b"ueid-for-vendor")),
                gpu_nonce: hex::encode(binding.gpu_nonce),
                model: "hwmodel-claim".into(),
                driver: "driver".into(),
                vbios: "firmware".into(),
                measres: "success",
                attachment: "unknown",
            },
            tcb: "OutOfDate".into(),
            advisories: vec!["INTEL-SA-01099".into()],
            mrtd: "05".repeat(48),
            rtmrs: std::array::from_fn(|_| "04".repeat(48)),
            events: 14,
            report_data: hex::encode(input.report_data),
            service_td: Some("07".repeat(48)),
            quote_digest: hex::encode(hash_bytes(e.cpu_report())),
            ccel_digest: hex::encode(hash_bytes(e.boot_log())),
            gpu_digest: hex::encode(hash_bytes(e.accelerator_report())),
            intel_collateral_expires_ms: 3000,
            gpu_collateral_expires_ms: None,
            collateral_expires_ms: None,
        };
        let check = |o| project(&input, profile.digest().unwrap(), o);
        let facts = check(observations()).unwrap();
        assert_eq!(facts.tcb, Tcb::OutOfDate);
        assert_eq!(facts.advisories, ["INTEL-SA-01099"]);
        assert_eq!(facts.coverage.attachment, Coverage::Unknown);
        assert_eq!(facts.measurements.model, "hwmodel-claim");
        assert_eq!(facts.measurements.device, hash_bytes(b"ueid-for-vendor"));
        assert!(facts.accelerator_revocation_checked);
        assert_eq!(facts.cpu_collateral_expires_ms, 3000);
        assert_eq!(facts.accelerator_collateral_expires_ms, None);
        let changes: &[fn(&mut Observations)] = &[
            |v| v.gpu.attachment = "verified",
            |v| v.gpu.measres = "failed",
            |v| v.gpu.gpu_nonce = "12".repeat(32),
            |v| v.report_data = "ab".repeat(64),
            |v| v.request_id = "01".repeat(16),
            |v| v.gpu_digest = "11".repeat(32),
            |v| v.ccel_digest = "22".repeat(32),
            |v| v.quote_digest = "33".repeat(32),
            |v| v.gpu.device_digest = "AA".repeat(32),
            |v| v.events = 0,
            |v| v.service_td = None,
            |v| v.tcb = "Revoked".into(),
            |v| v.intel_collateral_expires_ms = 1234,
            |v| v.gpu_collateral_expires_ms = Some(1100),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut changed = observations();
            change(&mut changed);
            assert!(check(changed).is_err(), "accepted mutation {i}");
        }
    }

    #[test]
    fn missing_service_pin_never_initializes_the_hardware_provider() {
        let config = Config {
            nvattest: PinnedFile {
                path: "/missing/nvattest".into(),
                sha256: [9; 32],
            },
            libnvat: PinnedFile {
                path: "/missing/libnvat.so.2".into(),
                sha256: [8; 32],
            },
            pccs_url: "https://example.invalid".into(),
            work_dir: "/missing/home".into(),
            service_td: None,
        };
        let err = Hardware::new(config, [6; 32], [[7; 48]; 4]).unwrap_err();
        assert_eq!(err.to_string(), "missing approved service TD pin");
    }

    #[test]
    fn public_errors_preserve_failure_categories_and_redact_diagnostics() {
        assert_eq!(
            failure(anyhow::anyhow!("collateral unavailable")),
            ProviderError::CollateralUnavailable
        );
        assert_eq!(
            failure(anyhow::anyhow!("expired appraisal")),
            ProviderError::Timeout
        );
        assert_eq!(
            failure(anyhow::anyhow!("vendor digest mismatch")),
            ProviderError::Unavailable
        );
        let malformed = failure(anyhow::anyhow!("untrusted device claim"));
        assert_eq!(malformed, ProviderError::InvalidEvidence);
        assert!(!malformed.to_string().contains("untrusted device claim"));
    }
}
