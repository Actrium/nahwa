//! Appraise TDX and a single NVIDIA report. Only Loran may authorize use.
mod nvidia;
mod providers;
pub use nvidia::GpuFacts;
pub use providers::verify_boot;
use providers::{AcceleratorEvidence, TdxEvidence, TdxProvider};

use anyhow::{Context, Result, ensure};
#[cfg(test)]
use dcap_qvl::collateral::INTEL_PCS_URL;
use dcap_qvl::http::{HttpClient, HttpResponse};
use nahwa_evidence::{MAX_QUOTE, ccel, check_gpu, hex_bytes, profile::H20Evidence};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::Mutex,
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};

struct Evidence {
    request_id: String,
    cpu: TdxEvidence,
    accelerator: AcceleratorEvidence,
}

#[derive(Clone)]
pub struct PinnedFile {
    pub path: PathBuf,
    pub sha256: [u8; 32],
}

#[derive(Clone)]
pub struct Config {
    pub nvattest: PinnedFile,
    pub libnvat: PinnedFile,
    pub work_dir: PathBuf,
    pub pccs_url: String,
    pub service_td: Option<[u8; 48]>,
}

/// Cryptographic observations only. Missing accelerator freshness coverage
/// remains explicit. A CPU collateral deadline is not a GPU OCSP deadline.
#[derive(Debug, Serialize)]
pub struct Observations {
    pub request_id: String,
    pub gpu: GpuFacts,
    pub tcb: String,
    pub advisories: Vec<String>,
    pub mrtd: String,
    pub rtmrs: [String; 4],
    pub events: usize,
    pub report_data: String,
    pub service_td: Option<String>,
    pub gpu_digest: String,
    pub quote_digest: String,
    pub ccel_digest: String,
    pub intel_collateral_expires_ms: u64,
    pub gpu_collateral_expires_ms: Option<u64>,
    pub collateral_expires_ms: Option<u64>,
}

const ROOT_CRL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
const MAX_COLLATERAL_RESPONSE: usize = 2 * 1024 * 1024;

struct CollateralHttp {
    client: reqwest::Client,
    origin: reqwest::Url,
}

impl CollateralHttp {
    fn new(url: &str) -> Result<Self> {
        let origin = reqwest::Url::parse(url)?;
        ensure!(
            origin.scheme() == "https"
                && origin.host_str().is_some()
                && origin.username().is_empty()
                && origin.password().is_none()
                && origin.fragment().is_none()
                && origin.query().is_none()
                && origin.path() == "/"
                && url.trim_end_matches('/') == origin.origin().ascii_serialization(),
            "expected operator-approved HTTPS collateral origin"
        );
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(45))
            .build()?;
        Ok(Self { client, origin })
    }

    fn allowed(&self, raw: &str) -> Result<reqwest::Url> {
        let url = reqwest::Url::parse(raw)?;
        // The DCAP client may obtain the CRL URL from an as-yet unverified
        // certificate. Never let that certificate select an arbitrary URL.
        ensure!(
            raw == ROOT_CRL
                || (url.origin() == self.origin.origin()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
                    && matches!(
                        url.path(),
                        "/sgx/certification/v4/pckcrl"
                            | "/sgx/certification/v4/rootcacrl"
                            | "/sgx/certification/v4/pckcert"
                            | "/tdx/certification/v4/tcb"
                            | "/tdx/certification/v4/qe/identity"
                    )),
            "unapproved collateral source"
        );
        Ok(url)
    }
}

impl HttpClient for CollateralHttp {
    async fn get(&self, raw: &str) -> Result<HttpResponse> {
        let mut reply = self
            .client
            .get(self.allowed(raw)?)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = reply.status().as_u16();
        ensure!(
            reply.status().is_success(),
            "collateral HTTP status {status}"
        );
        ensure!(
            reply
                .content_length()
                .is_none_or(|n| n <= MAX_COLLATERAL_RESPONSE as u64),
            "oversized collateral"
        );
        let mut headers = BTreeMap::new();
        for (k, v) in reply.headers() {
            if k.as_str().starts_with("sgx-") || k.as_str().starts_with("tcb-") {
                ensure!(
                    headers
                        .insert(k.to_string(), v.to_str()?.to_owned())
                        .is_none(),
                    "duplicate collateral header"
                );
            }
        }
        let mut body = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(reqwest::Error::without_url)? {
            ensure!(
                chunk.len() <= MAX_COLLATERAL_RESPONSE - body.len(),
                "oversized collateral"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            body,
            headers,
        })
    }
}

struct FreshAt(u64);
impl dcap_qvl::Policy for FreshAt {
    fn validate(&self, claims: &dcap_qvl::QuoteClaims) -> Result<()> {
        ensure!(
            claims.latest_issue_date <= self.0 && self.0 < claims.earliest_expiration_date,
            "DCAP collateral outside its validity window"
        );
        ensure!(
            claims.tcb.status != dcap_qvl::TcbStatus::Revoked,
            "revoked TCB"
        );
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Clock {
    now_ms: u64,
    started: Instant,
}
impl Clock {
    fn now(&self) -> Result<u64> {
        self.now_ms
            .checked_add(self.started.elapsed().as_millis().try_into()?)
            .context("clock overflow")
    }
}

impl Evidence {
    fn from_bound(request_id: [u8; 16], e: &H20Evidence) -> Result<Self> {
        ensure!(request_id != [0; 16], "missing appraisal ID");
        let gpu = e.envelope.accelerator_report();
        let ccel = e.envelope.boot_log();
        let quote = e.envelope.cpu_report();
        let frame = actr_protocol::signed_json::parse(e.envelope.encode())?;
        let c = hex_bytes::<32>(frame["context"].as_str().context("missing binding")?)?;
        ensure!(
            nahwa_evidence::gpu_nonce(&c) == e.nonce
                && nahwa_evidence::report_data(&c, gpu) == e.report_data,
            "inconsistent bound evidence"
        );
        check_gpu(gpu, &e.nonce)?;
        let (rtmrs, events) = ccel::replay(ccel)?;
        ensure!(
            events == e.events && rtmrs == e.rtmrs,
            "CCEL replay mismatch"
        );
        ensure!(
            (1024..=MAX_QUOTE).contains(&quote.len()),
            "unsupported TDX quote size"
        );
        Ok(Self {
            request_id: hex::encode(request_id),
            cpu: TdxEvidence {
                report_data: e.report_data,
                quote: quote.to_owned(),
                ccel: ccel.to_owned(),
                rtmrs,
                events,
            },
            accelerator: AcceleratorEvidence {
                nonce: e.nonce.clone(),
                report: gpu.to_owned(),
            },
        })
    }
}

/// This short in-process replay guard supplements Loran's durable challenge
/// transaction. A provider restart cannot invalidate or replace that transaction.
#[derive(Default)]
struct Recent(VecDeque<(Instant, [u8; 16], [u8; 32])>);
impl Recent {
    fn consume(&mut self, id: [u8; 16], nonce: [u8; 32], now: Instant) -> Result<()> {
        while self
            .0
            .front()
            .is_some_and(|&(at, _, _)| now.duration_since(at) >= Duration::from_secs(120))
        {
            self.0.pop_front();
        }
        ensure!(self.0.len() < 2048, "appraisal capacity exhausted");
        ensure!(
            !self.0.iter().any(|(_, req, n)| *req == id || *n == nonce),
            "duplicate appraisal"
        );
        self.0.push_back((now, id, nonce));
        Ok(())
    }
}

pub struct Appraiser {
    config: Config,
    cpu: TdxProvider,
    recent: Mutex<Recent>,
    workers: Semaphore,
}
impl Appraiser {
    pub fn new(config: Config) -> Result<Self> {
        ensure!(
            config.nvattest.path.is_absolute()
                && config.libnvat.path.is_absolute()
                && config.nvattest.path != config.libnvat.path
                && config.nvattest.sha256 != [0; 32]
                && config.libnvat.sha256 != [0; 32]
                && config.nvattest.sha256 != config.libnvat.sha256,
            "invalid NVIDIA deployment"
        );
        let md = config.work_dir.symlink_metadata()?;
        ensure!(
            config.work_dir.is_absolute()
                && config.work_dir.canonicalize()? == config.work_dir
                // The snapshot directory is also the sole loader search path.
                && config.work_dir.as_os_str().as_encoded_bytes().iter().all(|b|
                    b.is_ascii_alphanumeric() || b"/._-".contains(b))
                && md.is_dir()
                && md.uid() == rustix::process::geteuid().as_raw()
                && md.mode() & 0o077 == 0,
            "appraisal scratch directory must be private"
        );
        let cpu = TdxProvider::new(&config.pccs_url, config.service_td)?;
        Ok(Self {
            config,
            cpu,
            recent: Mutex::new(Recent::default()),
            workers: Semaphore::new(4),
        })
    }

    /// The caller first authenticates the M1 envelope and its expected profile.
    /// now_ms and the deadline belong to the verifier, never to the submitting VM.
    pub async fn appraise(
        &self,
        request_id: [u8; 16],
        evidence: &H20Evidence,
        now_ms: u64,
        deadline: Instant,
    ) -> Result<Observations> {
        let started = Instant::now();
        ensure!(deadline > started && now_ms > 0, "expired appraisal");
        let deadline = deadline.min(started + Duration::from_secs(95));
        let budget = self
            .workers
            .try_acquire()
            .context("appraisal workers busy")?;
        let result = timeout_at(deadline, async {
            let e = Evidence::from_bound(request_id, evidence)?;
            e.cpu.preflight(self.config.service_td)?;
            self.recent
                .lock()
                .map_err(|_| anyhow::anyhow!("appraiser locked"))?
                .consume(request_id, hex_bytes(&e.accelerator.nonce)?, Instant::now())?;
            providers::verify(
                &self.cpu,
                e,
                nvidia::Driver(&self.config),
                Clock { now_ms, started },
            )
            .await
        })
        .await
        .context("appraisal deadline exceeded")??;
        drop(budget);
        ensure!(Instant::now() < deadline, "appraisal deadline exceeded");
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "set DCAP_QVL_SAMPLES to dcap-qvl 0.7.1's sample directory"]
    fn archived_intel_signatures_and_validity_windows() -> Result<()> {
        use dcap_qvl::{QuoteCollateralV3, verify::QuoteVerifier};
        let root = PathBuf::from(std::env::var("DCAP_QVL_SAMPLES")?);
        for (name, now) in [
            ("tdx_quote", 1_750_329_147),
            ("tdx_quote_outdated", 1_771_412_331),
        ] {
            let mut raw = std::fs::read(root.join(name))?;
            let collateral: QuoteCollateralV3 = serde_json::from_slice(&std::fs::read(
                root.join(format!("{name}_collateral.json")),
            )?)?;
            let verify = |bytes: &[u8], at| {
                QuoteVerifier::new_prod().verify_with_policy(bytes, &collateral, at, &FreshAt(at))
            };
            // The second upstream fixture requires a TCB override to match
            // any level. Never downgrade this failure to an OutOfDate finding.
            if name == "tdx_quote_outdated" {
                let error = verify(&raw, now).unwrap_err();
                assert!(error.to_string().contains("No matching TCB level"));
                continue;
            }
            let verified = verify(&raw, now).with_context(|| name)?;
            assert_eq!(verified.tcb.status.to_string(), "UpToDate");
            assert!(verified.report.as_td10().is_some());
            assert!(verified.earliest_expiration_date > now);
            assert!(verify(&raw, verified.earliest_expiration_date).is_err());
            assert!(verify(&raw, verified.latest_issue_date - 1).is_err());
            let body = if raw[0] == 4 {
                48 + 584
            } else {
                54 + u32::from_le_bytes(raw[50..54].try_into()?) as usize
            };
            raw[body + 4] ^= 1;
            assert!(verify(&raw, now).is_err());
        }
        Ok(())
    }

    fn sample_frame() -> Result<H20Evidence> {
        use actr_protocol::verifier::compute::Binding;
        use nahwa_evidence::profile::{EvidenceEnvelope, cloud_h20};
        let profile = cloud_h20([7; 32]);
        let binding = Binding::from_context_digest([9; 32]);
        let raw = format!(
            r#"[ {{ "arch":"HOPPER", "nonce":"{}", "certificate":"YQ==", "evidence":"Yg==" }} ]"#,
            hex::encode(binding.gpu_nonce)
        );
        let mut log = vec![0; 131];
        log[0] = 1;
        log[4] = 3;
        log[28] = 33;
        log[32..48].copy_from_slice(b"Spec ID Event03\0");
        log[56..64].copy_from_slice(&[1, 0, 0, 0, 12, 0, 48, 0]);
        log[65] = 1;
        log[69] = 4;
        log[73..79].copy_from_slice(&[1, 0, 0, 0, 12, 0]);
        let env =
            EvidenceEnvelope::new(&profile, binding.context, &[0; 1024], &log, raw.as_bytes())
                .map_err(anyhow::Error::msg)?;
        let item = H20Evidence::decode(
            env.encode(),
            &binding,
            [7; 32],
            profile.digest().unwrap(),
            env.digest(),
        )?;
        assert_eq!(
            Evidence::from_bound([1; 16], &item)?.accelerator.report,
            raw.as_bytes()
        );
        Ok(item)
    }

    #[test]
    fn never_trust_mutable_decoded_bindings() -> Result<()> {
        let mut item = sample_frame()?;
        item.rtmrs[0] = "11".repeat(48);
        assert!(Evidence::from_bound([1; 16], &item).is_err());
        let mut item = sample_frame()?;
        item.report_data[0] ^= 1;
        assert!(Evidence::from_bound([1; 16], &item).is_err());
        assert!(Evidence::from_bound([0; 16], &sample_frame()?).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn an_expired_challenge_never_reaches_the_provider() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let work = tmp.path().canonicalize()?;
        let config = Config {
            nvattest: PinnedFile {
                path: work.join("missing-cli"),
                sha256: [1; 32],
            },
            libnvat: PinnedFile {
                path: work.join("missing-library"),
                sha256: [2; 32],
            },
            work_dir: work.clone(),
            pccs_url: INTEL_PCS_URL.into(),
            service_td: Some([3; 48]),
        };
        let appraiser = Appraiser::new(config.clone())?;
        fn require_send<T: Send>(v: T) -> T {
            v
        }
        let item = sample_frame()?;
        let result = require_send(appraiser.appraise([1; 16], &item, 1, Instant::now())).await;
        assert_eq!(result.unwrap_err().to_string(), "expired appraisal");
        assert!(appraiser.recent.lock().unwrap().0.is_empty());
        assert_eq!(work.read_dir()?.count(), 0);
        std::fs::set_permissions(work, std::fs::Permissions::from_mode(0o755))?;
        assert!(Appraiser::new(config).is_err());
        Ok(())
    }
    #[test]
    fn a_nonce_or_id_cannot_be_consumed_twice() {
        let mut cache = Recent::default();
        let start = Instant::now();
        cache.consume([1; 16], [2; 32], start).unwrap();
        assert!(cache.consume([1; 16], [3; 32], start).is_err());
        assert!(cache.consume([4; 16], [2; 32], start).is_err());
        cache.consume([5; 16], [6; 32], start).unwrap();
        cache
            .consume([7; 16], [8; 32], start + Duration::from_secs(120))
            .unwrap();
        assert_eq!(cache.0.len(), 1);
    }

    #[tokio::test]
    async fn a_vendor_certificate_cannot_redirect_collateral_requests() {
        let http = CollateralHttp::new(INTEL_PCS_URL).unwrap();
        assert!(http.allowed(ROOT_CRL).is_ok());
        assert!(
            http.allowed(&format!(
                "{INTEL_PCS_URL}/tdx/certification/v4/tcb?fmspc=ABC"
            ))
            .is_ok()
        );
        for bad in [
            "http://localhost",
            "https://example.invalid/path",
            "https://user@example.invalid",
            "https://example.invalid?x=1",
        ] {
            assert!(CollateralHttp::new(bad).is_err());
        }
        for bad in [
            "http://127.0.0.1/private",
            "https://api.trustedservices.intel.com.evil.test/tdx/certification/v4/tcb",
            "https://certificates.trustedservices.intel.com/other",
            "https://api.trustedservices.intel.com/v1/private",
        ] {
            assert!(http.allowed(bad).is_err());
        }
    }
}
