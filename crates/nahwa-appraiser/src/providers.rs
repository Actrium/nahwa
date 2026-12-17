//! Providers are chosen by the verifier. This composition accepts exactly
//! the typed evidence pair decoded for the supported hardware profile.
use super::{Clock, CollateralHttp, Evidence, FreshAt, GpuFacts, Observations, nvidia};
use anyhow::{Context, Result, ensure};
use dcap_qvl::{
    QuoteCollateralV3,
    collateral::CollateralClient,
    configs::DefaultConfig,
    quote::{Quote, Report},
};
use parity_scale_codec::Encode;
use sha2::{Digest, Sha256};
use tokio::time::{Duration, timeout};

trait CpuTeeProvider {
    type Input;
    type Collateral;
    type Facts;
    async fn collateral(&self, input: &Self::Input) -> Result<Self::Collateral>;
    async fn verify(
        &self,
        input: Self::Input,
        collateral: Self::Collateral,
        clock: Clock,
    ) -> Result<Self::Facts>;
}

trait AcceleratorProvider {
    type Input;
    type Facts;
    async fn verify(self, input: &Self::Input) -> Result<Self::Facts>;
}

/// Keep the original quote, expected report data and replayed boot log together.
pub(super) struct TdxEvidence {
    pub(super) report_data: [u8; 64],
    pub(super) quote: Vec<u8>,
    pub(super) ccel: Vec<u8>,
    pub(super) rtmrs: [String; 4],
    pub(super) events: usize,
}

impl TdxEvidence {
    fn check_report(&self, report: &Report, pin: Option<[u8; 48]>) -> Result<()> {
        ensure!(
            report.as_td15_ex().is_none(),
            "TDX 1.5ex is outside this profile"
        );
        let td = report.as_td10().context("expected TDX")?;
        ensure!(td.td_attributes[0] & 1 == 0, "debug TD");
        let observed = report
            .as_td15()
            .map(|r| r.mr_service_td)
            .filter(|value| *value != [0; 48]);
        ensure!(observed == pin, "wrong service TD");
        ensure!(
            self.rtmrs == [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3].map(hex::encode),
            "CCEL replay mismatch"
        );
        ensure!(
            self.report_data == td.report_data,
            "TDX report data mismatch"
        );
        Ok(())
    }

    pub(super) fn preflight(&self, pin: Option<[u8; 48]>) -> Result<()> {
        // Reject inconsistent inputs before vendor calls. Repeat against the
        // cryptographically verified report before emitting any observation.
        let decoded = Quote::parse(&self.quote)?;
        ensure!(
            decoded.encode() == self.quote,
            "non-canonical or trailing quote bytes"
        );
        self.check_report(&decoded.report, pin)
    }
}

pub(super) struct AcceleratorEvidence {
    pub(super) nonce: String,
    pub(super) report: Vec<u8>,
}

struct CpuFacts {
    tcb: String,
    advisories: Vec<String>,
    mrtd: String,
    rtmrs: [String; 4],
    events: usize,
    report_data: String,
    service_td: Option<String>,
    quote_digest: String,
    ccel_digest: String,
    expires_ms: u64,
}

pub(super) struct TdxProvider {
    client: CollateralClient<DefaultConfig, CollateralHttp>,
    pin: Option<[u8; 48]>,
}

impl TdxProvider {
    pub(super) fn new(pccs_url: &str, pin: Option<[u8; 48]>) -> Result<Self> {
        ensure!(pin != Some([0; 48]), "invalid service TD pin");
        let http = CollateralHttp::new(pccs_url)?;
        Ok(Self {
            client: CollateralClient::new(http, pccs_url),
            pin,
        })
    }
}

fn digest(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}

impl CpuTeeProvider for TdxProvider {
    type Input = TdxEvidence;
    type Collateral = QuoteCollateralV3;
    type Facts = CpuFacts;

    async fn collateral(&self, input: &TdxEvidence) -> Result<QuoteCollateralV3> {
        timeout(Duration::from_secs(45), self.client.fetch(&input.quote))
            .await
            .context("collateral timeout")?
            .map_err(|_| anyhow::anyhow!("collateral unavailable"))
    }

    async fn verify(
        &self,
        input: TdxEvidence,
        collateral: QuoteCollateralV3,
        clock: Clock,
    ) -> Result<CpuFacts> {
        let pin = self.pin;
        tokio::task::spawn_blocking(move || {
            let now = clock.now()? / 1000;
            let verified = dcap_qvl::verify::QuoteVerifier::new_prod()
                .allow_service_td(pin.is_some())
                .verify_with_policy(&input.quote, collateral, now, &FreshAt(now))?;
            input.check_report(&verified.report, pin)?;
            let td = verified.report.as_td10().context("expected TDX")?;
            Ok(CpuFacts {
                tcb: verified.tcb.status.to_string(),
                advisories: verified.tcb.advisory_ids,
                mrtd: hex::encode(td.mr_td),
                rtmrs: input.rtmrs,
                events: input.events,
                report_data: hex::encode(td.report_data),
                service_td: pin.map(hex::encode),
                quote_digest: digest(&input.quote),
                ccel_digest: digest(&input.ccel),
                expires_ms: verified
                    .earliest_expiration_date
                    .checked_mul(1000)
                    .context("invalid collateral deadline")?,
            })
        })
        .await
        .context("appraiser worker failed")?
    }
}

impl AcceleratorProvider for nvidia::Driver<'_> {
    type Input = AcceleratorEvidence;
    type Facts = GpuFacts;
    async fn verify(self, input: &AcceleratorEvidence) -> Result<GpuFacts> {
        nvidia::appraise(&input.report, &input.nonce, self).await
    }
}

pub(super) async fn verify(
    cpu: &TdxProvider,
    evidence: Evidence,
    driver: nvidia::Driver<'_>,
    clock: Clock,
) -> Result<Observations> {
    verify_pair(cpu, evidence, driver, clock).await
}

async fn verify_pair(
    cpu: &impl CpuTeeProvider<Input = TdxEvidence, Facts = CpuFacts>,
    evidence: Evidence,
    accelerator: impl AcceleratorProvider<Input = AcceleratorEvidence, Facts = GpuFacts>,
    clock: Clock,
) -> Result<Observations> {
    // Sample verification time after both network-bound operations. If either
    // fails, drop its sibling and never publish partial observations.
    let (collateral, gpu) = tokio::try_join!(
        cpu.collateral(&evidence.cpu),
        accelerator.verify(&evidence.accelerator),
    )?;
    let verified = cpu.verify(evidence.cpu, collateral, clock).await?;
    let output = Observations {
        request_id: evidence.request_id,
        gpu,
        tcb: verified.tcb,
        advisories: verified.advisories,
        mrtd: verified.mrtd,
        rtmrs: verified.rtmrs,
        events: verified.events,
        report_data: verified.report_data,
        service_td: verified.service_td,
        gpu_digest: digest(&evidence.accelerator.report),
        quote_digest: verified.quote_digest,
        ccel_digest: verified.ccel_digest,
        intel_collateral_expires_ms: verified.expires_ms,
        gpu_collateral_expires_ms: None,
        collateral_expires_ms: None,
    };
    ensure!(
        clock.now()? < output.intel_collateral_expires_ms,
        "expired DCAP collateral"
    );
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::time::Instant;

    struct Cpu<'a>(&'a AtomicBool);

    impl CpuTeeProvider for Cpu<'_> {
        type Input = TdxEvidence;
        type Collateral = ();
        type Facts = CpuFacts;
        async fn collateral(&self, _: &TdxEvidence) -> Result<()> {
            Ok(())
        }
        async fn verify(&self, _: TdxEvidence, _: (), _: Clock) -> Result<CpuFacts> {
            self.0.store(true, Ordering::SeqCst);
            anyhow::bail!("CPU rejected")
        }
    }

    struct Rejected;
    impl AcceleratorProvider for Rejected {
        type Input = AcceleratorEvidence;
        type Facts = GpuFacts;
        async fn verify(self, input: &AcceleratorEvidence) -> Result<GpuFacts> {
            assert_eq!(input.nonce, "expected");
            assert_eq!(input.report, b"raw");
            anyhow::bail!("accelerator rejected")
        }
    }

    #[tokio::test]
    async fn accelerator_rejection_never_becomes_partial_cpu_success() {
        let called = AtomicBool::new(false);
        let evidence = Evidence {
            request_id: "example".into(),
            cpu: TdxEvidence {
                report_data: [0; 64],
                quote: Vec::new(),
                ccel: Vec::new(),
                rtmrs: Default::default(),
                events: 0,
            },
            accelerator: AcceleratorEvidence {
                nonce: "expected".into(),
                report: b"raw".to_vec(),
            },
        };
        let error = verify_pair(
            &Cpu(&called),
            evidence,
            Rejected,
            Clock {
                now_ms: 1,
                started: Instant::now(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "accelerator rejected");
        assert!(!called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    #[ignore = "set DCAP_QVL_SAMPLES to dcap-qvl 0.7.1's sample directory"]
    async fn verified_quote_rechecks_report_data_and_boot_measurements() -> Result<()> {
        let root = std::path::PathBuf::from(std::env::var("DCAP_QVL_SAMPLES")?);
        let padded = std::fs::read(root.join("tdx_quote"))?;
        let collateral = std::fs::read(root.join("tdx_quote_collateral.json"))?;
        let decoded = Quote::parse(&padded)?;
        // The archive contains a zero-padded buffer. Exercise both the
        // canonical signed prefix and the production rejection of padding.
        let quote = decoded.encode();
        let padding = padded
            .strip_prefix(quote.as_slice())
            .context("changed sample")?;
        assert!(!padding.is_empty() && padding.iter().all(|b| *b == 0));
        let td = decoded.report.as_td10().context("expected sample TDX")?;
        let pin = decoded
            .report
            .as_td15()
            .map(|r| r.mr_service_td)
            .filter(|v| *v != [0; 48]);
        let provider = TdxProvider::new(super::super::INTEL_PCS_URL, pin)?;
        // The upstream sample lacks a boot log. Model the expected replay
        // values here; the envelope tests cover replay from actual bytes.
        let sample = || TdxEvidence {
            report_data: td.report_data,
            quote: quote.clone(),
            ccel: Vec::new(),
            rtmrs: [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3].map(hex::encode),
            events: 0,
        };
        let clock = Clock {
            now_ms: 1_750_329_147_000,
            started: Instant::now(),
        };
        let mut noncanonical = sample();
        noncanonical.quote = padded;
        assert!(noncanonical.preflight(pin).is_err());
        let evidence = sample();
        evidence.preflight(pin)?;
        let facts = provider
            .verify(evidence, serde_json::from_slice(&collateral)?, clock)
            .await?;
        assert_eq!(facts.tcb, "UpToDate");
        assert!(facts.expires_ms > clock.now()?);
        for mutate in [
            (|e: &mut TdxEvidence| e.report_data[0] ^= 1) as fn(&mut TdxEvidence),
            |e| e.rtmrs[1].clear(),
        ] {
            let mut other = sample();
            mutate(&mut other);
            assert!(other.preflight(pin).is_err());
            assert!(
                provider
                    .verify(other, serde_json::from_slice(&collateral)?, clock)
                    .await
                    .is_err()
            );
        }
        Ok(())
    }
}

/// Verify a verifier-generated, single-use diagnostic challenge. No admission.
pub async fn verify_boot(
    quote: Vec<u8>,
    ccel: Vec<u8>,
    nonce: [u8; 32],
    boot: nahwa_evidence::ccel::BootPins,
    service_td: Option<[u8; 48]>,
    origin: &str,
) -> Result<serde_json::Value> {
    ensure!(
        nonce != [0; 32] && (1024..=nahwa_evidence::MAX_QUOTE).contains(&quote.len()),
        "invalid challenge or quote"
    );
    let (rtmrs, events) = nahwa_evidence::ccel::replay(&ccel)?;
    nahwa_evidence::ccel::require_boot(&ccel, boot)?;
    let report_data = sha2::Sha512::new()
        .chain_update(b"actrium.boot.diagnostic.v1:")
        .chain_update(hex::encode(nonce))
        .finalize()
        .into();
    let evidence = TdxEvidence {
        report_data,
        quote,
        ccel,
        rtmrs,
        events,
    };
    evidence.preflight(service_td)?;
    let provider = TdxProvider::new(origin, service_td)?;
    let clock = Clock {
        now_ms: actr_protocol::verifier::now_ms(),
        started: tokio::time::Instant::now(),
    };
    let collateral = provider.collateral(&evidence).await?;
    let facts = provider.verify(evidence, collateral, clock).await?;
    Ok(serde_json::json!({
        "scope":"tdx-boot-diagnostic", "admission":false,
        "boot_sha384":boot.map(hex::encode), "tcb":facts.tcb, "advisories":facts.advisories,
        "mrtd":facts.mrtd,"rtmrs":facts.rtmrs,"ccel_digest":facts.ccel_digest,
        "service_td":facts.service_td,"events":facts.events,"collateral_expires_ms":facts.expires_ms
    }))
}
