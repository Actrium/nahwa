//! The first qualified transport shape. The verifier supplies the reference
//! digest from its own policy and replays the authenticated boot log separately.
use crate::{MAX_QUOTE, ccel, check_gpu, gpu_nonce, report_data};
use actr_protocol::verifier::compute::Binding;
pub use actr_protocol::verifier::compute::evidence::{EvidenceEnvelope, EvidenceProfile};
use anyhow::{Result, ensure};

/// Select this adapter only after authenticating the deployment and policy.
pub fn cloud_h20(reference_digest: [u8; 32]) -> EvidenceProfile {
    EvidenceProfile {
        infrastructure: "cloud/tdx-h20".into(),
        cpu_provider: "intel/tdx".into(),
        cpu_format: "dcap/tdx-quote/1".into(),
        boot_format: "edk2/ccel-sha384/1".into(),
        accelerator_provider: "nvidia/h20".into(),
        accelerator_format: "nvattest/2.1.0/raw-evidences-array".into(),
        accelerator_count: 1,
        reference_digest: hex::encode(reference_digest),
    }
}

/// These expectations are derived from the original authenticated frame.
/// Vendor verification must still check signatures, measurements and freshness.
pub struct H20Evidence {
    pub envelope: EvidenceEnvelope,
    pub nonce: String,
    pub report_data: [u8; 64],
    pub events: usize,
    pub rtmrs: [String; 4],
}

impl H20Evidence {
    /// The challenge and frame commitment must come from verified signatures.
    /// The profile digest must be independently authorized by deployment policy.
    pub fn decode(
        frame: &[u8],
        binding: &Binding,
        reference_digest: [u8; 32],
        approved_profile: [u8; 32],
        signed_commitment: [u8; 32],
    ) -> Result<Self> {
        let profile = cloud_h20(reference_digest);
        ensure!(
            profile.digest().map_err(anyhow::Error::msg)? == approved_profile,
            "unauthorized hardware profile"
        );
        let envelope =
            EvidenceEnvelope::decode_bound(frame, &profile, binding.context, signed_commitment)
                .map_err(anyhow::Error::msg)?;
        ensure!(
            (1024..=MAX_QUOTE).contains(&envelope.cpu_report().len()),
            "unsupported TDX quote length"
        );
        let nonce = gpu_nonce(&binding.context);
        ensure!(
            nonce == hex::encode(binding.gpu_nonce),
            "inconsistent GPU challenge"
        );
        check_gpu(envelope.accelerator_report(), &nonce)?;
        let report_data = report_data(&binding.context, envelope.accelerator_report());
        let (rtmrs, events) = ccel::replay(envelope.boot_log())?;
        Ok(Self {
            envelope,
            nonce,
            report_data,
            events,
            rtmrs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Vec<u8> {
        let mut log = vec![0; 65 + 66];
        log[0] = 1;
        log[4] = 3;
        log[28] = 33;
        log[32..48].copy_from_slice(b"Spec ID Event03\0");
        log[56..64].copy_from_slice(&[1, 0, 0, 0, 12, 0, 48, 0]);
        log[65] = 1;
        log[69] = 4;
        log[73..79].copy_from_slice(&[1, 0, 0, 0, 12, 0]);
        log
    }

    #[test]
    fn binds_the_approved_profile_and_the_original_vendor_bytes() {
        let reference = [7; 32];
        let profile = cloud_h20(reference);
        let pinned = profile.digest().unwrap();
        let binding = Binding::from_context_digest([1; 32]);
        let raw = format!(
            r#"[ {{ "arch":"HOPPER", "nonce":"{}", "certificate":"YQ==", "evidence":"Yg==" }} ]"#,
            hex::encode(binding.gpu_nonce)
        );
        let encode = |gpu: &[u8]| {
            EvidenceEnvelope::new(&profile, binding.context, &[0; 1024], &sample(), gpu).unwrap()
        };
        let env = encode(raw.as_bytes());
        let verify = |frame: &EvidenceEnvelope, r, p, d| {
            H20Evidence::decode(frame.encode(), &binding, r, p, d)
        };
        let valid = verify(&env, reference, pinned, env.digest()).unwrap();
        assert_eq!(valid.events, 1);
        assert_eq!(valid.report_data, binding.report_data(raw.as_bytes()));
        assert_eq!(valid.envelope.accelerator_report(), raw.as_bytes());
        assert!(verify(&env, [8; 32], pinned, env.digest()).is_err());
        let mut other = profile.clone();
        other.infrastructure = "self-hosted".into();
        assert!(verify(&env, reference, other.digest().unwrap(), env.digest()).is_err());
        let changed = encode(format!("{raw}\n").as_bytes());
        assert!(verify(&changed, reference, pinned, env.digest()).is_err());
        let wrong_nonce = encode(raw.replace(&valid.nonce, &"00".repeat(32)).as_bytes());
        assert!(verify(&wrong_nonce, reference, pinned, wrong_nonce.digest()).is_err());
        let other = Binding::from_context_digest([2; 32]);
        assert!(
            H20Evidence::decode(env.encode(), &other, reference, pinned, env.digest()).is_err()
        );
    }
}
