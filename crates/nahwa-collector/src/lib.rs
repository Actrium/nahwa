//! Single-GPU, TDX evidence collector for the measured workload launcher.
use anyhow::{Result, ensure};
use nahwa_evidence::{
    MAX_CCEL, MAX_INPUT, MAX_QUOTE, bounded_output, ccel, check_gpu, gpu_nonce,
    profile::{EvidenceEnvelope, cloud_h20},
    report_data,
};
use serde_json::value::RawValue;
use std::{fs, io::Read, time::Duration};

#[derive(serde::Deserialize)]
struct Envelope<'a> {
    result_code: u32,
    #[serde(borrow)]
    evidences: &'a RawValue,
}

// The quote commits to the original GPU array, including whitespace and object order.
// Parsing the inner report is a consistency check and never supplies the hashed bytes.
fn evidence_array<'a>(raw: &'a [u8], nonce: &str) -> Result<&'a [u8]> {
    let data: Envelope<'_> = serde_json::from_slice(raw)?;
    ensure!(data.result_code == 0, "NVIDIA collector failed");
    let raw = data.evidences.get().as_bytes();
    check_gpu(raw, nonce)?;
    Ok(raw)
}

struct Reports {
    gpu: Vec<u8>,
    quote: Vec<u8>,
    log: Vec<u8>,
}

async fn reports(context_digest: &[u8; 32], cli: &str) -> Result<Reports> {
    let inventory = lspci::sysfs::gpu_inventory()?;
    ensure!(
        inventory.total == 1 && inventory.nvidia == 1,
        "expected exactly one NVIDIA GPU"
    );
    let nonce = gpu_nonce(context_digest);
    ensure!(
        std::path::Path::new(cli).is_absolute(),
        "absolute nvattest path required"
    );
    let output = bounded_output(
        tokio::process::Command::new(cli).args([
            "collect-evidence",
            "--device",
            "gpu",
            "--nonce",
            &nonce,
            "--format",
            "json",
        ]),
        MAX_INPUT,
        Duration::from_secs(45),
    )
    .await?;
    nvattest::check_status(&output)?;
    let gpu = evidence_array(&output.stdout, &nonce)?;
    let rd = report_data(context_digest, gpu);
    let quote = tdx_attest::get_quote(&rd)?;
    ensure!(
        (1024..=MAX_QUOTE).contains(&quote.len()),
        "unsupported TDX quote size"
    );
    let mut log = Vec::new();
    fs::File::open("/sys/firmware/acpi/tables/data/CCEL")?
        .take(MAX_CCEL as u64 + 1)
        .read_to_end(&mut log)?;
    let (_, count) = ccel::replay(&log)?;
    ensure!(
        cc_eventlog::tdx::decode_ccel(&log)?.len() == count,
        "inconsistent CCEL parsers"
    );
    Ok(Reports {
        gpu: gpu.to_owned(),
        quote,
        log,
    })
}

/// Capture the original bytes for an approved challenge in the measured launcher.
/// The verifier independently selects the profile and appraises the actual reports.
pub async fn collect_bound(
    context_digest: [u8; 32],
    reference_digest: [u8; 32],
    approved_profile: [u8; 32],
    cli: &str,
) -> Result<EvidenceEnvelope> {
    let profile = cloud_h20(reference_digest);
    ensure!(
        context_digest != [0; 32]
            && profile.digest().map_err(anyhow::Error::msg)? == approved_profile,
        "unauthorized evidence profile"
    );
    let Reports { gpu, quote, log } = reports(&context_digest, cli).await?;
    EvidenceEnvelope::new(&profile, context_digest, &quote, &log, &gpu).map_err(anyhow::Error::msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn reject_wrong_profile_before_opening_a_device() {
        let error = collect_bound([1; 32], [2; 32], [3; 32], "/absent")
            .await
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "unauthorized evidence profile");
    }

    #[test]
    fn retain_vendor_bytes_and_reject_a_different_nonce() {
        let nonce = "ab".repeat(32);
        let array = format!(
            r#"[ {{ "arch":"HOPPER", "nonce":"{nonce}", "certificate":"YQ==", "evidence":"Yg==" }} ]"#
        );
        let raw = format!(r#"{{"result_code":0,"evidences":{array}}}"#);
        let selected = evidence_array(raw.as_bytes(), &nonce).unwrap();
        assert_eq!(selected, array.as_bytes());
        assert!(evidence_array(raw.as_bytes(), &"ff".repeat(32)).is_err());
        for invalid in [
            raw.replace("code\":0", "code\":1"),
            raw.replace("code\":0", "code\":1,\"result_code\":0"),
            raw.replace(&array, "[]"),
        ] {
            assert!(evidence_array(invalid.as_bytes(), &nonce).is_err());
        }
    }
}
