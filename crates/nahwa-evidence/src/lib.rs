//! Byte-preserving evidence framing for the single-accelerator profile.
//! Only the external verifier can decide whether the evidence is acceptable.

use actr_protocol::verifier::compute::Binding;
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::{
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};

pub mod ccel;
pub mod profile;

/// Maximum complete request consumed by the appraiser. The base64 fields
/// share this budget. Never admit a truncated transport frame.
pub const MAX_INPUT: usize = actr_protocol::verifier::MAX_BODY_BYTES;
pub const MAX_CCEL: usize = 64 * 1024;
pub const MAX_GPU: usize = 32 * 1024;
pub const MAX_QUOTE: usize = 64 * 1024;

pub fn hex_bytes<const N: usize>(text: &str) -> Result<[u8; N]> {
    ensure!(
        text.len() == N * 2
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "non-canonical hexadecimal field"
    );
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes)?;
    Ok(bytes)
}

pub fn gpu_nonce(context: &[u8; 32]) -> String {
    hex::encode(Binding::from_context_digest(*context).gpu_nonce)
}

pub fn report_data(context: &[u8; 32], gpu: &[u8]) -> [u8; 64] {
    Binding::from_context_digest(*context).report_data(gpu)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report<'a> {
    arch: &'a str,
    nonce: &'a str,
    certificate: &'a str,
    evidence: &'a str,
}

/// Enforce the NVAT 2.1 single-device transport profile on the original bytes.
/// A syntactically valid report still needs NVIDIA signature and RIM checks.
pub fn check_gpu(raw: &[u8], nonce: &str) -> Result<()> {
    ensure!(raw.len() <= MAX_GPU, "oversized GPU evidence");
    hex_bytes::<32>(nonce)?;
    let [report]: [Report<'_>; 1] =
        serde_json::from_slice(raw).context("invalid single-GPU envelope")?;
    ensure!(report.arch == "HOPPER", "wrong GPU architecture");
    ensure!(report.nonce == nonce, "wrong GPU challenge");
    for value in [report.certificate, report.evidence] {
        ensure!(
            !value.is_empty() && STANDARD.decode(value).is_ok(),
            "invalid NVIDIA evidence encoding"
        );
    }
    Ok(())
}

/// Cap vendor output as it arrives. The timeout includes waiting for EOF and
/// process exit. A cancellation also terminates the child.
pub async fn bounded_output(
    command: &mut Command,
    limit: usize,
    deadline: Duration,
) -> Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("start vendor tool")?;
    let mut pipe = child
        .stdout
        .take()
        .context("missing tool output")?
        .take(limit as u64 + 1);
    let result = tokio::time::timeout(deadline, async {
        let mut stdout = Vec::new();
        pipe.read_to_end(&mut stdout).await?;
        ensure!(stdout.len() <= limit, "oversized vendor output");
        let status = child.wait().await?;
        ensure!(status.success(), "vendor tool failed");
        Ok(Output {
            status,
            stdout,
            stderr: Vec::new(),
        })
    })
    .await;
    if !matches!(result, Ok(Ok(_))) {
        let _ = child.kill().await;
    }
    result.context("vendor tool deadline exceeded")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_bytes_are_bound_by_the_public_protocol() {
        let context = actr_protocol::verifier::hash_bytes(b"generated challenge");
        let binding = Binding::from_context_digest(context);
        assert_eq!(gpu_nonce(&context), hex::encode(binding.gpu_nonce));
        let sample = serde_json::to_vec(&serde_json::json!({"synthetic":true})).unwrap();
        let changed = [sample.as_slice(), b"\n"].concat();
        assert_ne!(
            report_data(&context, &sample),
            report_data(&context, &changed)
        );
        assert_eq!(binding.report_data(&sample), report_data(&context, &sample));
    }

    #[test]
    fn strict_framing_rejects_ambiguous_gpu_reports() {
        let nonce = "ab".repeat(32);
        let one = format!(
            r#"{{"nonce":"{nonce}","arch":"HOPPER","evidence":"AQ==","certificate":"Ag=="}}"#
        );
        let valid = format!("[{one}]");
        check_gpu(valid.as_bytes(), &nonce).unwrap();
        for altered in [
            "[]".into(),
            format!("[{one},{one}]"),
            valid.replace("HOPPER", "BLACKWELL"),
            valid.replace("AQ==", "***"),
            valid.replace(r#""arch""#, r#""arch":"HOPPER","arch""#),
            valid.replace(&nonce, &"cd".repeat(32)),
            valid.replace("Ag==", ""),
        ] {
            assert!(check_gpu(altered.as_bytes(), &nonce).is_err());
        }
        assert!(check_gpu(&vec![0; MAX_GPU + 1], &nonce).is_err());
        assert!(hex_bytes::<32>(&nonce.to_uppercase()).is_err());
        assert!(hex_bytes::<32>(&nonce[1..]).is_err());
    }

    #[tokio::test]
    async fn vendor_output_and_time_are_bounded() {
        let mut cmd = Command::new("/bin/echo");
        cmd.arg("123");
        assert_eq!(
            bounded_output(&mut cmd, 4, Duration::from_secs(2))
                .await
                .unwrap()
                .stdout,
            b"123\n"
        );
        assert!(
            bounded_output(&mut cmd, 3, Duration::from_secs(2))
                .await
                .is_err()
        );
        let mut slow = Command::new("/bin/sleep");
        slow.arg("5");
        let start = std::time::Instant::now();
        assert!(
            bounded_output(&mut slow, 16, Duration::from_millis(100))
                .await
                .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(
            bounded_output(
                &mut Command::new("/usr/bin/false"),
                16,
                Duration::from_secs(2)
            )
            .await
            .is_err()
        );
    }
}
