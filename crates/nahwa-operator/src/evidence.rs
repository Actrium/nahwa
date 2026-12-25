//! Report framing, diagnostic appraisal and historical receipt verification.
//! None of these operations is an online freshness or admission check.
use super::release::read;
use actr_protocol::{
    app_profile::jcs,
    signed_json,
    verifier::{
        ActrStateRef, check_proof,
        compute::{
            Binding, NO_EXPIRY_MS, TICKET_DOMAIN,
            context::{Context as Transcript, Purpose},
            execution::{Deployment, Grant},
            proofs::ResultClaims,
        },
        hash_bytes, now_ms,
    },
};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
use nahwa_appraiser::{Appraiser, Config, PinnedFile};
use nahwa_evidence::{MAX_INPUT, hex_bytes, profile::H20Evidence};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{self, BufRead, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

fn input(reader: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(MAX_INPUT as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        (1..=MAX_INPUT).contains(&bytes.len()),
        "invalid evidence length"
    );
    Ok(bytes)
}

fn bound(
    bytes: &[u8],
    context: &str,
    reference: &str,
    profile: &str,
    frame: &str,
) -> Result<H20Evidence> {
    H20Evidence::decode(
        bytes,
        &Binding::from_context_digest(hex_bytes(context)?),
        hex_bytes(reference)?,
        hex_bytes(profile)?,
        hex_bytes(frame)?,
    )
    .context("evidence framing")
}

pub(super) fn inspect(context: &str, reference: &str, profile: &str, frame: &str) -> Result<Value> {
    let bytes = input(io::stdin().lock())?;
    let parsed = bound(&bytes, context, reference, profile, frame)?;
    Ok(json!({
        "scope":"framing-only", "frame_bytes":bytes.len(),
        "quote_bytes":parsed.envelope.cpu_report().len(),
        "accelerator_bytes":parsed.envelope.accelerator_report().len(),
        "boot_events":parsed.events, "vendor_signatures_checked":false,
        "live_status_checked":false,"admission":false,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticConfig {
    nvattest: PathBuf,
    libnvat: PathBuf,
    cli_sha256: String,
    lib_sha256: String,
    work_dir: PathBuf,
    collateral_origin: String,
    service_td: Option<String>,
}

fn diagnostic_config(path: &Path) -> Result<Config> {
    ensure!(
        path.is_absolute() && path.canonicalize()? == path,
        "expected canonical diagnostic config path"
    );
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_file() && md.nlink() == 1 && md.mode() & 0o077 == 0,
        "diagnostic config must be private"
    );
    let raw = read(path, 16384)?;
    let after = path.symlink_metadata()?;
    ensure!(
        (md.dev(), md.ino(), md.ctime(), md.ctime_nsec())
            == (after.dev(), after.ino(), after.ctime(), after.ctime_nsec()),
        "diagnostic config changed"
    );
    let settings: DiagnosticConfig =
        serde_json::from_value(signed_json::parse(&raw)?).context("invalid diagnostic settings")?;
    // Appraiser::new also checks the scratch directory against the effective UID.
    ensure!(
        settings.work_dir.symlink_metadata()?.uid() == md.uid(),
        "unexpected diagnostic config owner"
    );
    let service_td = settings
        .service_td
        .as_deref()
        .map(hex_bytes::<48>)
        .transpose()?;
    ensure!(service_td != Some([0; 48]), "invalid service TD pin");
    let cli = hex_bytes::<32>(&settings.cli_sha256)?;
    let lib = hex_bytes::<32>(&settings.lib_sha256)?;
    ensure!(
        cli != [0; 32] && lib != [0; 32] && cli != lib,
        "invalid vendor digests"
    );
    Ok(Config {
        nvattest: PinnedFile {
            path: settings.nvattest,
            sha256: cli,
        },
        libnvat: PinnedFile {
            path: settings.libnvat,
            sha256: lib,
        },
        work_dir: settings.work_dir,
        pccs_url: settings.collateral_origin,
        service_td,
    })
}

pub(super) async fn verify(
    context: &str,
    reference: &str,
    profile: &str,
    frame: &str,
    config: &Path,
) -> Result<Value> {
    let bytes = input(io::stdin().lock())?;
    let evidence = bound(&bytes, context, reference, profile, frame)?;
    let provider = Appraiser::new(diagnostic_config(config)?)?;
    // A fresh local correlation ID is never a Loran challenge or a serving grant.
    let id = uuid::Uuid::new_v4().into_bytes();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(95);
    let facts = provider
        .appraise(id, &evidence, now_ms(), deadline)
        .await
        .context("hardware appraisal failed")?;
    Ok(json!({
        "scope":"hardware-diagnostic","vendor_signatures_checked":true,
        "admission":false,"live_status_checked":false,"observations":facts,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    context: [String; 24],
    grant: Grant,
}

fn field<const N: usize>(value: &Value) -> Result<[u8; N]> {
    hex_bytes(value.as_str().context("missing signed field")?)
}

impl Record {
    // The journal omits credentials, raw reports and the live ASP transaction.
    // Reconstruct what the two signatures can authenticate, taking the
    // deployment and authority keys exclusively from the offline trust input.
    fn transcript(&self, d: &Deployment) -> Result<Transcript> {
        let x = &self.context;
        let c = &self.grant.challenge;
        let ticket = &self.grant.ticket["claims"];
        let guest_sign = field::<32>(&ticket["guest_sign"])?;
        let guest_dh = field::<32>(&ticket["guest_dh"])?;
        let instance = x[9].parse::<uuid::Uuid>()?;
        ensure!(
            !VerifyingKey::from_bytes(&guest_sign)?.is_weak()
                && guest_sign != guest_dh
                && guest_dh != [0; 32],
            "invalid Guest keys"
        );
        let channel = json!(["control", instance, hex::encode(d.launcher)]);
        let ctx = Transcript {
            challenge_id: c.id,
            nonce: c.nonce,
            realm: d.realm.clone(),
            subject: ActrStateRef {
                actr_id: x[4].clone(),
                principal_id: x[5].clone(),
                revision: x[6].parse()?,
                actr_state_digest: hex_bytes::<32>(&x[7])?.to_vec().into(),
            },
            actr_key_digest: hex_bytes(&x[8])?,
            instance_id: instance,
            service_id: d.service,
            deployment_revision: x[11].parse()?,
            lease_generation: x[12].parse()?,
            profile_sequence: d.profile_sequence,
            policy_digest: hex_bytes(&x[14])?,
            deployment_digest: d.digest().map_err(anyhow::Error::msg)?,
            reference_digest: d.reference,
            launch_digest: hex_bytes(&x[17])?,
            audience: "runtime-verifier".into(),
            purpose: Purpose::RuntimeAdmission,
            model_digest: d.model,
            archive_digest: d.archive,
            recipient_key_digest: hash_bytes(&d.launcher),
            channel_digest: hash_bytes(jcs(&channel).as_bytes()),
            expires_at_ms: c.expires_ms,
        };
        ensure!(
            ctx.fields().map_err(anyhow::Error::msg)? == *x,
            "inconsistent historical context"
        );
        Ok(ctx)
    }

    fn verify(&self, d: &Deployment, allow_missing_expiry: bool) -> Result<Transcript> {
        let g = &self.grant;
        let claims = &g.claims;
        let a = &g.assessment;
        let verifier = VerifyingKey::from_bytes(&d.verifier)?;
        let signed = &g.ticket["claims"];
        check_proof(
            &verifier,
            jcs(signed).as_bytes(),
            &field::<64>(&g.ticket["signature"])?,
        )
        .map_err(anyhow::Error::msg)?;
        let ctx = self.transcript(d)?;
        let binding = ctx
            .verify(&self.context, claims.issued_at_ms)
            .map_err(anyhow::Error::msg)?;
        ensure!(
            claims.id == ctx.challenge_id
                && claims.revocation_generation == ctx.lease_generation
                && claims.issued_at_ms <= now_ms()
                && g.current.deadline_ms == claims.not_after_ms,
            "inconsistent historical result"
        );
        // The embedded pointer is a snapshot only. Never use it to authorize
        // an operation today, even while the original time window is open.
        g.receipt(&g.signature_bytes().map_err(anyhow::Error::msg)?)
            .verify_default(
                &ctx,
                &g.current,
                d.hardware_profile,
                &verifier,
                claims.issued_at_ms,
            )
            .map_err(anyhow::Error::msg)?;
        let x = &self.context;
        let expected = json!({
            "domain":TICKET_DOMAIN,"id":x[1],"lease":x[1],"context":hex::encode(binding.context),
            "subject":x[4],"principal":x[5],"state":x[7],"instance":x[9],"epoch":ctx.lease_generation,
            "policy":x[14],"deployment":x[15],"reference":x[16],"launch":x[17],
            "audience":x[18],"purpose":x[19],"scope":x[20],"recipient":x[21],"channel":x[22],
            "model_digest":hex::encode(d.model),"archive_digest":hex::encode(d.archive),"profile":hex::encode(d.profile),
            "release_digest":hex::encode(d.release),"manifest_digest":hex::encode(d.manifest),
            "issued":claims.issued_at_ms,"expires":claims.not_after_ms,"evidence":hex::encode(claims.evidence_digest)
        });
        let facts = json!({
            "previous":a.previous.map(hex::encode),"admission":a.admission.map(hex::encode),
            "findings":hex::encode(a.findings_digest),"decision":a.permission,"policy_version":a.policy_version,
            "attachment":a.coverage.attachment,"tcb":a.tcb,"advisories":a.advisories,"warnings":a.warnings,
            "gpu":"success","model_visibility":"public","private_release":false,"gpu_ocsp_verified":true
        });
        let covers = |v: &Value| {
            v.as_u64().is_some_and(|ms| {
                if claims.not_after_ms == NO_EXPIRY_MS {
                    ms > claims.issued_at_ms
                } else {
                    ms >= claims.not_after_ms
                }
            })
        };
        let authority = field::<32>(&signed["authority_digest"])?;
        for name in ["release_debug_enabled", "guest_log_capture"] {
            ensure!(
                signed.get(name).is_none_or(Value::is_boolean),
                "invalid historical observation"
            );
        }
        if let Some(network) = signed.get("closed_oci_network") {
            let entries = network.as_array().context("invalid network observation")?;
            ensure!(entries.len() == 2, "invalid network observation");
            for entry in entries {
                ensure!(
                    field::<32>(entry)? != [0; 32],
                    "invalid network observation"
                );
            }
        }
        ensure!(
            authority != [0; 32]
                && signed["reporter_bound"].is_boolean()
                && signed.get("client_sign").is_none()
                && signed.get("client_dh").is_none()
                && signed.get("strict").is_none()
                && covers(&signed["cpu_collateral_expires"])
                && signed
                    .get("gpu_collateral_expires")
                    .is_some_and(|v| signed["gpu_expiry_exception"] == v.is_null()
                        && (covers(v) || (v.is_null() && allow_missing_expiry)))
                && signed["events"]
                    .as_u64()
                    .is_some_and(|n| (1..=1024).contains(&n))
                && [expected, facts].iter().all(|p| p
                    .as_object()
                    .is_some_and(|o| o.iter().all(|(k, v)| signed.get(k) == Some(v)))),
            "Guest ticket differs from signed assessment"
        );
        Ok(ctx)
    }
}

#[derive(Default)]
struct History {
    generation: u64,
    instance: [u8; 32],
    ids: BTreeSet<[u8; 16]>,
    nonces: BTreeSet<[u8; 32]>,
    evidence: BTreeSet<[u8; 32]>,
    runtime: Option<ResultClaims>,
}

impl History {
    fn push(&mut self, row: &Record, ctx: &Transcript) -> Result<()> {
        let g = &row.grant;
        let c = g.claims;
        ensure!(
            self.ids.insert(c.id)
                && self.nonces.insert(ctx.nonce)
                && self.evidence.insert(c.evidence_digest),
            "replayed projection"
        );
        let signed = &g.ticket["claims"];
        let identity = hash_bytes(
            jcs(&json!([
                &row.context[3..18],
                signed["guest_sign"],
                signed["guest_dh"]
            ]))
            .as_bytes(),
        );
        if ctx.lease_generation > self.generation {
            self.instance = identity;
            self.generation = ctx.lease_generation;
            self.runtime = None;
        }
        ensure!(
            ctx.lease_generation == self.generation && self.instance == identity,
            "stale or inconsistent launch"
        );
        let previous = self.runtime;
        ensure!(
            g.assessment.previous == previous.map(|p| p.id)
                && previous.is_none_or(|p| p.not_after_ms != NO_EXPIRY_MS
                    && c.not_after_ms != NO_EXPIRY_MS
                    && p.issued_at_ms < c.issued_at_ms
                    && c.issued_at_ms < p.not_after_ms
                    && p.not_after_ms < c.not_after_ms),
            "invalid renewal chain"
        );
        self.runtime = Some(c);
        Ok(())
    }
}

pub(super) fn audit(operator: &str, dir: &Path) -> Result<Value> {
    let key = VerifyingKey::from_bytes(&hex_bytes(operator)?)?;
    let deployment: Deployment = serde_json::from_value(signed_json::parse(&read(
        &dir.join("deployment.json"),
        65536,
    )?)?)?;
    let signature = read(&dir.join("deployment.sig"), 64)?;
    let scope = hex::encode(deployment.digest().map_err(anyhow::Error::msg)?);
    let pins = dir.join("endorsements.json");
    let allow_missing_expiry = if pins.try_exists()? {
        let policy = signed_json::parse(&read(&pins, 65536)?)?;
        policy["development_deployment"] == scope && policy["missing_expiry_deployment"] == scope
    } else {
        false
    };
    let mut history = History::default();
    let mut reports = Vec::new();
    let mut input = io::stdin().lock();
    loop {
        let mut line = Vec::new();
        if (&mut input)
            .take(MAX_INPUT as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        ensure!(
            line.len() <= MAX_INPUT && reports.len() < 1024,
            "journal limit exceeded"
        );
        let row: Record = serde_json::from_value(signed_json::parse(&line)?)?;
        let g = &row.grant;
        deployment
            .verify(&key, &signature, g.claims.issued_at_ms)
            .map_err(anyhow::Error::msg)?;
        let ctx = row.verify(&deployment, allow_missing_expiry)?;
        history.push(&row, &ctx)?;
        let a = &g.assessment;
        let signed = &g.ticket["claims"];
        reports.push(json!({"purpose":ctx.purpose.as_str(),"renewal":a.previous.is_some(),"policy_version":a.policy_version,
            "recorded_decision":a.permission,"tcb":a.tcb,"advisories":a.advisories,"attachment":a.coverage.attachment,
            "warnings":a.warnings,"events":signed["events"],"gpu_expiry_exception":signed["gpu_expiry_exception"],
            "authority_digest":signed["authority_digest"],"reporter_bound":signed["reporter_bound"],
            "release_debug_enabled":signed["release_debug_enabled"],"guest_log_capture":signed["guest_log_capture"],
            "closed_oci_network":signed["closed_oci_network"]}));
    }
    ensure!(!reports.is_empty(), "no receipts supplied");
    Ok(
        json!({"scope":"historical-receipts","admission":false,"live_status_checked":false,"receipts":reports}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::compute::{
        POLICY_VERSION,
        evidence::{Coverage, EvidenceCoverage},
        execution::{Challenge, Launch, Registration},
        proofs::CurrentResult,
        receipt::{Assessment, Permission, Tcb, expected_warnings},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use uuid::Uuid;

    #[test]
    fn both_diagnostics_require_the_same_approved_frame() -> Result<()> {
        use nahwa_evidence::profile::{EvidenceEnvelope, cloud_h20};

        let profile = cloud_h20([7; 32]);
        let context = [9; 32];
        let gpu = json!([{
            "arch":"HOPPER",
            "nonce":nahwa_evidence::gpu_nonce(&context),
            "certificate":"YQ==",
            "evidence":"Yg=="
        }])
        .to_string();
        let mut log = vec![0; 131];
        log[0] = 1;
        log[4] = 3;
        log[28] = 33;
        log[32..48].copy_from_slice(b"Spec ID Event03\0");
        log[56..64].copy_from_slice(&[1, 0, 0, 0, 12, 0, 48, 0]);
        log[65] = 1;
        log[69] = 4;
        log[73..79].copy_from_slice(&[1, 0, 0, 0, 12, 0]);
        let frame =
            EvidenceEnvelope::new(&profile, context, &[0; 1024], &log, gpu.as_bytes()).unwrap();
        let pins = [context, [7; 32], profile.digest().unwrap(), frame.digest()].map(hex::encode);
        let decode = |raw: &[u8], [c, r, p, f]: &[String; 4]| bound(raw, c, r, p, f);
        let parsed = decode(frame.encode(), &pins)?;
        assert_eq!(parsed.envelope.accelerator_report(), gpu.as_bytes());
        assert_eq!(parsed.events, 1);
        for i in 0..4 {
            let mut wrong = pins.clone();
            wrong[i] = hex::encode([4; 32]);
            assert!(decode(frame.encode(), &wrong).is_err());
        }
        let mut edited = frame.encode().to_vec();
        edited.push(b'\n');
        assert!(decode(&edited, &pins).is_err());
        assert!(decode(br#"{"quote":"YQ==","gpu":"Yg=="}"#, &pins).is_err());
        Ok(())
    }

    #[test]
    fn diagnostic_pins_are_external_and_fail_closed() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let folder = tempfile::tempdir()?;
        let root = folder.path().canonicalize()?;
        let path = root.join("config");
        let pins = json!({"nvattest":root.join("nvattest"), "libnvat":root.join("libnvat"),
            "cli_sha256":"12".repeat(32),"lib_sha256":"34".repeat(32),
            "work_dir":root,"collateral_origin":"https://example.invalid"});
        std::fs::write(&path, pins.to_string())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let config = diagnostic_config(&path)?;
        assert_eq!(config.service_td, None);
        assert_eq!(config.nvattest.sha256, [0x12; 32]);
        assert_eq!(config.libnvat.sha256, [0x34; 32]);
        let mut with_pin = pins.clone();
        with_pin["service_td"] = json!("56".repeat(48));
        std::fs::write(&path, with_pin.to_string())?;
        assert_eq!(diagnostic_config(&path)?.service_td, Some([0x56; 48]));
        for (name, value) in [
            ("service_td", json!("00".repeat(48))),
            ("service_td", json!("ab".repeat(47))),
            ("cli_sha256", json!("AB".repeat(32))),
            ("lib_sha256", json!("")),
            ("cli_sha256", json!("00".repeat(32))),
            ("lib_sha256", json!("12".repeat(32))),
            ("wrapper", json!("/untrusted")),
            ("missing_expiry_deployment", json!("unapproved")),
        ] {
            let mut changed = pins.clone();
            changed[name] = value;
            std::fs::write(&path, changed.to_string())?;
            assert!(diagnostic_config(&path).is_err(), "{name}");
        }
        let duplicate = format!(
            r#"{{"cli_sha256":"{}",{}"#,
            "12".repeat(32),
            &pins.to_string()[1..]
        );
        std::fs::write(&path, duplicate)?;
        assert!(diagnostic_config(&path).is_err());
        std::fs::write(&path, pins.to_string())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert!(diagnostic_config(&path).is_err());
        assert!(diagnostic_config(Path::new("config")).is_err());
        Ok(())
    }

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn vk(n: u8) -> [u8; 32] {
        key(n).verifying_key().to_bytes()
    }

    fn deployment() -> Deployment {
        Deployment {
            package_ref: "backend".into(),
            realm: "example1@example.invalid".into(),
            service: Uuid::from_u128(1),
            pool: Uuid::from_u128(2),
            release: [1; 32],
            profile: [2; 32],
            profile_sequence: 4,
            archive: [3; 32],
            manifest: [4; 32],
            model: [5; 32],
            guest: [6; 32],
            reference: [7; 32],
            hardware_profile: [8; 32],
            inventory: [9; 32],
            device: [10; 32],
            launcher: vk(1),
            verifier: vk(2),
            generation: 1,
        }
    }
    fn sign(v: &Value) -> String {
        hex::encode(key(2).sign(jcs(v).as_bytes()).to_bytes())
    }

    fn fixture(d: &Deployment, id: u8, prev: Option<u8>) -> Record {
        fixture_for(d, id, prev, 8, Uuid::from_u128(5))
    }

    fn fixture_for(
        d: &Deployment,
        id: u8,
        prev: Option<u8>,
        generation: u64,
        instance: Uuid,
    ) -> Record {
        let launch = Launch {
            actor: format!("1.{}", d.realm),
            operation: Uuid::from_u128(4),
            revision: 9,
            generation,
            instance,
            deployment: d.digest().unwrap(),
            inventory: d.inventory,
            entry: d.guest,
            applied_config: [12; 32],
            guest_sign: vk(4),
            guest_dh: [13; 32],
            sandbox: "syd-oci/1".into(),
            closed_network_syd_policy: None,
            guest_log_capture: None,
        };
        let registration = Registration {
            principal: hex::encode([14; 32]),
            actor_key: vk(5),
            state: [15; 32],
            revision: 6,
            policy: [16; 32],
        };
        let challenge = Challenge {
            id: [id; 16],
            nonce: [id; 32],
            expires_ms: 70_000,
        };
        let ctx = challenge.context(d, &launch, &registration).unwrap();
        let coverage = EvidenceCoverage {
            cpu: Coverage::Verified,
            boot: Coverage::Verified,
            accelerator: Coverage::Verified,
            attachment: Coverage::Unknown,
        };
        let assessment = Assessment {
            permission: Permission::Allow,
            policy_version: POLICY_VERSION.into(),
            tcb: Tcb::OutOfDate,
            advisories: vec!["NEW-ADVISORY".into()],
            warnings: expected_warnings(Tcb::OutOfDate, coverage).unwrap(),
            coverage,
            profile_digest: d.hardware_profile,
            findings_digest: [18; 32],
            previous: prev.map(|n| [n; 16]),
            admission: None,
        };
        let issued = u64::from(id) * 1000;
        let expires = issued + 300_000;
        let claims = ResultClaims {
            id: challenge.id,
            revocation_generation: generation,
            issued_at_ms: issued,
            not_after_ms: expires,
            evidence_digest: [id; 32],
            assessment_digest: assessment.digest().unwrap(),
        };
        let current = CurrentResult {
            id: claims.id,
            revocation_generation: generation,
            deadline_ms: expires,
        };
        let signature = hex::encode(key(2).sign(&claims.signing_input(&ctx).unwrap()).to_bytes());
        let x = ctx.fields().unwrap();
        let mut t = json!({
            "domain":TICKET_DOMAIN,"id":x[1],"lease":x[1],"context":hex::encode(Binding::parse(&x).unwrap().context),
            "instance":launch.instance,"epoch":generation,"subject":x[4],"principal":x[5],"state":x[7],
            "policy":x[14],"deployment":x[15],"reference":x[16],"launch":x[17],
            "audience":x[18],"purpose":x[19],"scope":x[20],"recipient":x[21],"channel":x[22],
            "model_digest":hex::encode(d.model),"archive_digest":hex::encode(d.archive),"profile":hex::encode(d.profile),
            "authority_digest":hex::encode([17; 32]),"reporter_bound":true,
            "release_digest":hex::encode(d.release),"manifest_digest":hex::encode(d.manifest),
            "release_debug_enabled":false,"guest_log_capture":false,
            "closed_oci_network":[hex::encode([19; 32]),hex::encode([20; 32])],
            "guest_sign":hex::encode(launch.guest_sign),"guest_dh":hex::encode(launch.guest_dh),
            "issued":issued,"expires":expires,"evidence":hex::encode(claims.evidence_digest)
        });
        let facts = json!({
            "policy_version":"default-v1","tcb":"OutOfDate","advisories":["NEW-ADVISORY"],"decision":"ALLOW",
            "warnings":[],"attachment":"unknown",
            "admission":assessment.admission.map(hex::encode),"previous":assessment.previous.map(hex::encode),
            "findings":hex::encode(assessment.findings_digest),"model_visibility":"public","private_release":false,
            "gpu":"success","gpu_ocsp_verified":true,"gpu_expiry_exception":true,"events":1,
            "cpu_collateral_expires":400_000,"gpu_collateral_expires":null
        });
        t.as_object_mut()
            .unwrap()
            .extend(facts.as_object().unwrap().clone());
        Record {
            context: x,
            grant: Grant {
                challenge,
                claims,
                assessment,
                current,
                signature,
                ticket: json!({"claims":t,"signature":sign(&t)}),
            },
        }
    }

    #[test]
    fn historical_chain_requires_matching_renewals_and_unique_evidence() {
        let d = deployment();
        let mut history = History::default();
        let mut append = |id, previous| {
            let row = fixture(&d, id, previous);
            history.push(&row, &row.verify(&d, true).unwrap())
        };
        assert!(append(7, Some(1)).is_err());
        append(1, None).unwrap();
        append(2, Some(1)).unwrap();
        append(3, Some(2)).unwrap();
        assert!(append(3, Some(2)).is_err());
        assert!(append(4, Some(1)).is_err());
        append(5, Some(3)).unwrap();
        assert!(append(6, None).is_err());
    }

    #[test]
    fn history_rejects_old_generations_and_instance_replacement() {
        let d = deployment();
        let mut history = History::default();
        let first = fixture(&d, 1, None);
        history
            .push(&first, &first.verify(&d, true).unwrap())
            .unwrap();
        let replacement = fixture_for(&d, 2, Some(1), 8, Uuid::from_u128(6));
        assert!(
            history
                .push(&replacement, &replacement.verify(&d, true).unwrap())
                .is_err()
        );
        let next = fixture_for(&d, 3, None, 9, Uuid::from_u128(6));
        history
            .push(&next, &next.verify(&d, true).unwrap())
            .unwrap();
        let stale = fixture(&d, 4, Some(1));
        assert!(
            history
                .push(&stale, &stale.verify(&d, true).unwrap())
                .is_err()
        );
    }

    #[test]
    fn reject_mixed_signed_versions_facts_and_unapproved_expiry() {
        let d = deployment();
        assert!(fixture(&d, 1, None).verify(&d, false).is_err());
        for (name, value) in [
            ("policy_version", json!("v0")),
            ("decision", json!("DENY")),
            ("warnings", json!(["UNEXPECTED_WARNING"])),
            ("strict", json!("UNKNOWN")),
            ("advisories", json!(["DIFFERENT"])),
            ("gpu_ocsp_verified", json!(false)),
            ("attachment", json!("verified")),
            ("cpu_collateral_expires", json!(3)),
            ("gpu_expiry_exception", json!(false)),
            ("authority_digest", json!("00".repeat(32))),
            ("authority_digest", json!("AB".repeat(32))),
            ("authority_digest", json!("ab".repeat(31))),
            ("authority_digest", Value::Null),
            ("release_digest", json!(hex::encode([99; 32]))),
            ("manifest_digest", json!(hex::encode([99; 32]))),
            ("reporter_bound", json!("true")),
            ("reporter_bound", Value::Null),
            ("client_sign", json!(hex::encode(vk(3)))),
            ("client_dh", json!(null)),
            ("release_debug_enabled", json!("false")),
            ("guest_log_capture", json!(0)),
            ("closed_oci_network", json!([hex::encode([19; 32])])),
            (
                "closed_oci_network",
                json!([hex::encode([19; 32]), hex::encode([0; 32])]),
            ),
        ] {
            let mut row = fixture(&d, 1, None);
            row.grant.ticket["claims"][name] = value;
            row.grant.ticket["signature"] = json!(sign(&row.grant.ticket["claims"]));
            assert!(row.verify(&d, true).is_err(), "{name}");
        }
    }

    #[test]
    fn signed_history_never_claims_optional_observations_or_current_authority() {
        let d = deployment();
        let mut row = fixture(&d, 1, None);
        for name in [
            "release_debug_enabled",
            "guest_log_capture",
            "closed_oci_network",
        ] {
            row.grant.ticket["claims"]
                .as_object_mut()
                .unwrap()
                .remove(name);
        }
        row.grant.ticket["claims"]["reporter_bound"] = json!(false);
        row.grant.ticket["signature"] = json!(sign(&row.grant.ticket["claims"]));
        assert!(row.verify(&d, true).is_ok());
        row.grant.ticket["signature"] = json!(hex::encode(
            key(9)
                .sign(jcs(&row.grant.ticket["claims"]).as_bytes())
                .to_bytes()
        ));
        assert!(row.verify(&d, true).is_err());
    }

    #[test]
    fn both_signatures_scope_and_ledger_snapshot_are_mandatory() {
        let d = deployment();
        for change in [
            (|r: &mut Record| r.grant.signature.clear()) as fn(&mut Record),
            |r| r.grant.ticket["claims"]["events"] = json!(5),
            |r| r.grant.current.deadline_ms += 1,
            |r| r.grant.current.revocation_generation += 1,
            |r| r.grant.assessment.advisories.clear(),
            |r| r.context[15] = hex::encode([0; 32]),
            |r| r.grant.challenge.nonce[1] ^= 1,
        ] {
            let mut row = fixture(&d, 1, None);
            change(&mut row);
            assert!(row.verify(&d, true).is_err());
        }
        assert!(input([0; 0].as_slice()).is_err());
        assert!(input(io::repeat(1)).is_err());
    }

    #[test]
    fn historical_admissions_keep_their_lifetime_limit() {
        let d = deployment();
        for (extra, accepted) in [(0, true), (1, false)] {
            let mut row = fixture(&d, 2, None);
            let ctx = row.transcript(&d).unwrap();
            let expiry = row.grant.claims.issued_at_ms + 600_000 + extra;
            row.grant.claims.not_after_ms = expiry;
            row.grant.current.deadline_ms = expiry;
            row.grant.signature = hex::encode(
                key(2)
                    .sign(&row.grant.claims.signing_input(&ctx).unwrap())
                    .to_bytes(),
            );
            row.grant.ticket["claims"]["expires"] = json!(expiry);
            row.grant.ticket["claims"]["cpu_collateral_expires"] = json!(expiry);
            row.grant.ticket["signature"] = json!(sign(&row.grant.ticket["claims"]));
            assert_eq!(row.verify(&d, true).is_ok(), accepted);
        }
    }

    #[test]
    fn startup_once_receipt_verifies_collateral_and_forbids_chained_renewal() {
        let d = deployment();
        let make_startup_once = |id: u8| {
            let mut row = fixture(&d, id, None);
            let ctx = row.transcript(&d).unwrap();
            row.grant.claims.not_after_ms = NO_EXPIRY_MS;
            row.grant.current.deadline_ms = NO_EXPIRY_MS;
            row.grant.signature = hex::encode(
                key(2)
                    .sign(&row.grant.claims.signing_input(&ctx).unwrap())
                    .to_bytes(),
            );
            row.grant.ticket["claims"]["expires"] = json!(NO_EXPIRY_MS);
            row.grant.ticket["claims"]["cpu_collateral_expires"] =
                json!(row.grant.claims.issued_at_ms + 1_000);
            row.grant.ticket["claims"]["gpu_collateral_expires"] =
                json!(row.grant.claims.issued_at_ms + 1_000);
            row.grant.ticket["claims"]["gpu_expiry_exception"] = json!(false);
            row.grant.ticket["signature"] = json!(sign(&row.grant.ticket["claims"]));
            row
        };

        let valid = make_startup_once(1);
        let verified = valid.verify(&d, true).unwrap();

        // Expired CPU collateral at startup is rejected.
        let mut expired_cpu = make_startup_once(1);
        expired_cpu.grant.ticket["claims"]["cpu_collateral_expires"] =
            json!(expired_cpu.grant.claims.issued_at_ms);
        expired_cpu.grant.ticket["signature"] = json!(sign(&expired_cpu.grant.ticket["claims"]));
        assert!(expired_cpu.verify(&d, true).is_err());

        // Expired non-null GPU collateral at startup is rejected.
        let mut expired_gpu = make_startup_once(1);
        expired_gpu.grant.ticket["claims"]["gpu_collateral_expires"] =
            json!(expired_gpu.grant.claims.issued_at_ms);
        expired_gpu.grant.ticket["signature"] = json!(sign(&expired_gpu.grant.ticket["claims"]));
        assert!(expired_gpu.verify(&d, true).is_err());

        // History accepts startup-once receipt, then rejects any chained renewal.
        let mut history = History::default();
        history.push(&valid, &verified).unwrap();
        let renewal = fixture(&d, 2, Some(1));
        assert!(
            history
                .push(&renewal, &renewal.verify(&d, true).unwrap())
                .is_err()
        );
    }
}
