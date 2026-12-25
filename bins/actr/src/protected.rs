//! Runtime-side transport for an ASP-owned Guest. The isolated launcher
//! authenticates the assignment and retains all hardware and model privileges.
use crate::{Stage, inputs, managed};
use actr_hyper::{
    ActrRef,
    oci::{ExternalGuest, SessionGate},
};
use actr_protocol::{
    app_profile::jcs,
    prost::Message,
    signed_json,
    verifier::{
        ActrStateRef,
        compute::{
            NO_EXPIRY_MS,
            context::{Context as Claim, Purpose},
            proofs::{CurrentResult, ResultClaims, verify_challenge},
            receipt::{Assessment, Receipt},
        },
        decode_digest, now_ms,
    },
};
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::VerifyingKey;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path, sync::Arc, time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore},
    task::JoinSet,
};

fn digest(s: &str) -> Result<[u8; 32]> {
    decode_digest(s).context("invalid compute digest")
}

struct Authority {
    verifier: VerifyingKey,
    model: [u8; 32],
    archive: [u8; 32],
    profile: u64,
    hardware_profile: [u8; 32],
    deployment_digest: [u8; 32],
    instance: uuid::Uuid,
    grants: Mutex<Grants>,
    gate: Arc<SessionGate>,
}

#[derive(Default)]
struct Grants {
    // Keep consumed IDs until challenge expiry, including failed authorization attempts.
    pending: BTreeMap<[u8; 16], (Claim, bool)>,
    admission: Option<([u8; 16], u64, [u8; 32], u64)>,
    report_deadline: Option<u64>,
    closed: bool,
    fenced: bool,
}

impl Grants {
    fn remember(&mut self, ctx: Claim, now: u64) -> Result<()> {
        self.pending.retain(|_, (c, _)| c.expires_at_ms > now);
        ensure!(
            !self.closed
                && !self.admission.is_some_and(|g| g.1 == NO_EXPIRY_MS)
                && self.report_deadline.is_some_and(|until| until > now)
                && ctx.purpose == Purpose::RuntimeAdmission
                && ctx.expires_at_ms > now
                && self.pending.len() < 128
                && !self.pending.contains_key(&ctx.challenge_id),
            "expired, repeated or excessive challenge"
        );
        self.pending.insert(ctx.challenge_id, (ctx, false));
        Ok(())
    }

    fn consume(&mut self, id: [u8; 16], now: u64) -> Result<Claim> {
        ensure!(
            !self.closed && self.report_deadline.is_some_and(|until| until > now),
            "missing live runtime report"
        );
        let (ctx, used) = self.pending.get_mut(&id).context("unrecognized grant")?;
        ensure!(ctx.expires_at_ms > now && !*used, "expired or reused grant");
        *used = true;
        Ok(ctx.clone())
    }
}

impl Authority {
    fn set_report(&self, state: &mut Grants, deadline: Option<u64>) -> Result<bool> {
        ensure!(!state.closed, "runtime authorization closed");
        let Some(deadline) = deadline else {
            // Temporarily missing (e.g., control-plane outage or lock contention):
            // keep SessionGate alive (it fails closed once its current deadline
            // expires) so the relay recovers automatically on the next fresh report.
            return Ok(false);
        };
        if deadline <= now_ms() || state.report_deadline.is_some_and(|old| deadline < old) {
            return Ok(false);
        }
        if state.report_deadline != Some(deadline) {
            if let Err(err) = self.gate.set_report_deadline(deadline) {
                if deadline <= now_ms() {
                    return Ok(false);
                }
                return Err(err.into());
            }
            state.report_deadline = Some(deadline);
        }
        Ok(true)
    }

    async fn refresh_report(&self, live: &ActrRef) -> Result<bool> {
        // This deadline comes only from Hyper's verified live state, never the
        // launcher control frame or an unverified Verifier response. Read it
        // under this lock so concurrent refreshes cannot reorder reports.
        let mut state = self.grants.lock().await;
        self.set_report(&mut state, live.verifier_state_deadline_ms())
    }

    async fn fence(&self) -> Result<()> {
        let mut state = self.grants.lock().await;
        state.closed = true;
        state.fenced = true;
        state.pending.clear();
        self.gate.close()?;
        Ok(())
    }

    // Hyper only signs for its live credential. The launcher and verifier
    // separately reconstruct the assignment, lease, measurements and channel.
    async fn prove(&self, live: &ActrRef, req: &Value) -> Result<Value> {
        ensure!(
            self.refresh_report(live).await?,
            "missing live runtime report"
        );
        let x: [String; 24] = serde_json::from_value(req["context"].clone())?;
        let now = now_ms();
        let expected = Claim {
            challenge_id: hex::decode(&x[1])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad challenge ID"))?,
            nonce: digest(&x[2])?,
            realm: live.actr_id().realm,
            subject: ActrStateRef {
                actr_id: live.actr_id().to_string_repr(),
                principal_id: x[5].clone(),
                revision: x[6].parse()?,
                actr_state_digest: digest(&x[7])?.to_vec().into(),
            },
            actr_key_digest: digest(&x[8])?,
            instance_id: self.instance,
            service_id: x[10].parse()?,
            deployment_revision: x[11].parse()?,
            lease_generation: x[12].parse()?,
            profile_sequence: self.profile,
            policy_digest: digest(&x[14])?,
            deployment_digest: self.deployment_digest,
            reference_digest: digest(&x[16])?,
            launch_digest: digest(&x[17])?,
            audience: x[18].clone(),
            purpose: runtime_purpose(&x[19])?,
            model_digest: self.model,
            archive_digest: self.archive,
            recipient_key_digest: digest(&x[21])?,
            channel_digest: digest(&x[22])?,
            expires_at_ms: x[23].parse()?,
        };
        ensure!(
            expected.expires_at_ms.saturating_sub(now) <= 120_000
                && expected.audience == "runtime-verifier",
            "invalid challenge lifetime"
        );
        let signature = hex::decode(
            req["signature"]
                .as_str()
                .context("missing challenge signature")?,
        )?;
        let challenge = verify_challenge(
            &expected,
            jcs(&json!(x)).as_bytes(),
            &self.verifier,
            &signature,
            now,
        )
        .map_err(anyhow::Error::msg)?;
        let proof = live.compute_possession(&challenge).await?;
        ensure!(
            self.refresh_report(live).await?,
            "missing live runtime report"
        );
        self.grants.lock().await.remember(expected, now_ms())?;
        Ok(
            json!({"signature":hex::encode(proof.signature),"credential":hex::encode(proof.credential)}),
        )
    }
    /// Only the root supervisor can advance an authorization. Bind each
    /// signed result to one challenge proved by this live Hyper identity.
    async fn authorize(&self, req: &Value) -> Result<()> {
        let claims: ResultClaims = serde_json::from_value(req["claims"].clone())?;
        let assessment: Assessment = serde_json::from_value(req["assessment"].clone())?;
        let current: CurrentResult = serde_json::from_value(req["current"].clone())?;
        let sig = hex::decode(
            req["signature"]
                .as_str()
                .context("missing result signature")?,
        )?;
        let mut state = self.grants.lock().await;
        let now = now_ms();
        let ctx = state.consume(claims.id, now)?;
        Receipt {
            claims: &claims,
            assessment: &assessment,
            signature: &sig,
        }
        .verify_default(&ctx, &current, self.hardware_profile, &self.verifier, now)
        .map_err(anyhow::Error::msg)?;
        let startup_once = claims.not_after_ms == NO_EXPIRY_MS;
        ensure!(
            ctx.purpose == Purpose::RuntimeAdmission
                && ctx.instance_id == self.instance
                && assessment.admission.is_none()
                && assessment.previous == state.admission.map(|g| g.0)
                && if startup_once {
                    state.admission.is_none()
                } else {
                    state
                        .admission
                        .is_none_or(|(_, until, launch, generation)| {
                            until != NO_EXPIRY_MS
                                && now < until
                                && until < claims.not_after_ms
                                && launch == ctx.launch_digest
                                && generation == ctx.lease_generation
                        })
                },
            "broken runtime grant chain"
        );
        self.gate.admit(
            ctx.instance_id,
            ctx.launch_digest,
            claims.id,
            assessment.previous,
            claims.not_after_ms,
            ctx.lease_generation,
        )?;
        state.admission = Some((
            claims.id,
            claims.not_after_ms,
            ctx.launch_digest,
            ctx.lease_generation,
        ));
        Ok(())
    }
}

// The control channel accepts signed authorization, never application RPCs.
fn operation(value: &Value) -> Result<&str> {
    let obj = value.as_object().context("invalid control frame")?;
    let op = value["op"].as_str().context("missing operation")?;
    let fields: &[&str] = match op {
        "capabilities" | "identity" | "fence" => &["op"],
        "prove" => &["op", "context", "signature"],
        "authorize" => &["op", "claims", "assessment", "current", "signature"],
        _ => bail!("unsupported control operation"),
    };
    ensure!(
        obj.len() == fields.len() && fields.iter().all(|name| obj.contains_key(*name)),
        "unexpected control fields"
    );
    Ok(op)
}

async fn client(socket: UnixStream, actor: ActrRef, authority: Arc<Authority>) -> Result<()> {
    let mut socket = BufReader::new(socket);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = tokio::time::timeout(
            Duration::from_secs(60),
            (&mut socket).take(131_072).read_until(b'\n', &mut buf),
        )
        .await??;
        if n == 0 {
            return Ok(());
        }
        ensure!(
            buf.last() == Some(&b'\n') && !actor.is_shutting_down(),
            "incomplete managed operation"
        );
        let value = signed_json::parse(&buf)?;
        let op = operation(&value)?;
        let reply = match op {
            "capabilities" => json!({"measured_rpc":true}),
            "identity" => {
                if authority.refresh_report(&actor).await? {
                    let credential = actor
                        .session_state()
                        .context("no active identity")?
                        .credential()
                        .await;
                    json!({"id":actor.actr_id().to_string_repr(),"credential":hex::encode(credential.encode_to_vec())})
                } else {
                    json!({"pending":true})
                }
            }
            "prove" => authority.prove(&actor, &value).await?,
            "authorize" => {
                ensure!(
                    authority.refresh_report(&actor).await?,
                    "missing live runtime report"
                );
                authority.authorize(&value).await?;
                json!({"ok":true})
            }
            "fence" => {
                authority.fence().await?;
                json!({"ok":true})
            }
            _ => bail!("unsupported protected operation"),
        };
        let mut out = serde_json::to_vec(&reply)?;
        out.push(b'\n');
        tokio::time::timeout(Duration::from_secs(10), socket.get_mut().write_all(&out)).await??;
        if op == "fence" {
            actor.shutdown();
            return Ok(());
        }
    }
}

struct Service {
    actor: ActrRef,
    gate: Arc<SessionGate>,
}
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.gate.close();
        self.actor.shutdown();
    }
}

// Reopen the executable selected by the kernel. A correct filename or
// version string alone cannot establish which Runtime accepted this launch.
fn verify_running_runtime(input: &Path) -> Result<()> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;

    let approved = digest(std::str::from_utf8(&inputs::load(
        input,
        "runtime.sha256",
        64,
    )?)?)?;
    let mut program = fs::File::open("/proc/self/exe")?;
    let identity = |md: &fs::Metadata| (md.dev(), md.ino(), md.len(), md.ctime(), md.ctime_nsec());
    let before = program.metadata()?;
    ensure!(
        before.is_file()
            && before.nlink() == 1
            && before.uid() == 0
            && before.mode() & 0o6022 == 0
            && (64..=512 << 20).contains(&before.len()),
        "unsafe Runtime executable"
    );
    let mut hash = Sha256::new();
    ensure!(
        std::io::copy(&mut program, &mut hash)? == before.len()
            && <[u8; 32]>::from(hash.finalize()) == approved
            && identity(&before) == identity(&program.metadata()?)
            && identity(&before) == identity(&fs::metadata("/proc/self/exe")?),
        "unexpected running Runtime"
    );
    Ok(())
}

pub(super) async fn managed_service(
    dir: &Path,
    ipc: &Path,
    guest_uid: u32,
    input: &Path,
) -> Result<()> {
    ensure!(
        guest_uid != 0 && dir != ipc && dir.canonicalize()? == dir && ipc.canonicalize()? == ipc,
        "invalid private channel layout"
    );
    use std::os::unix::fs::MetadataExt;
    let uid = dir.metadata()?.uid();
    // The only supported entry runs as a dedicated OS account.
    ensure!(
        uid == std::fs::metadata("/proc/self")?.uid(),
        "wrong relay account"
    );
    ensure!(
        uid != 0
            && uid != guest_uid
            && dir.metadata()?.mode() & 0o7777 == 0o700
            && ipc.metadata()?.uid() == uid
            && ipc.metadata()?.mode() & 0o7777 == 0o2750
            && input.is_absolute()
            && input.canonicalize()? == input
            && input.is_dir(),
        "unsafe channel ownership"
    );
    for path in input.ancestors() {
        let md = path.symlink_metadata()?;
        ensure!(
            md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
            "untrusted deployment path"
        );
    }
    verify_running_runtime(input)?;
    let verifier = VerifyingKey::from_bytes(&digest(std::str::from_utf8(&inputs::load(
        input,
        "verifier.pub",
        64,
    )?)?)?)?;
    ensure!(!verifier.is_weak(), "invalid verifier key");
    let control = UnixListener::bind(dir.join("control.sock"))?;
    fs::set_permissions(dir.join("control.sock"), fs::Permissions::from_mode(0o600))?;
    let path = ipc.join("guest.sock");
    let incoming = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
    let shared = Arc::new(Mutex::new(None));
    let gate = Arc::new(SessionGate::default());
    let managed::Registration {
        actor,
        profile,
        model,
        archive,
        hardware_profile,
        deployment_digest,
        instance,
        capabilities,
        dependencies,
    } = managed::register(input, dir, shared.clone(), &verifier).await?;
    let authority = Arc::new(Authority {
        verifier,
        model,
        archive,
        profile,
        hardware_profile,
        deployment_digest,
        instance,
        grants: Mutex::default(),
        gate,
    });
    let running = Service {
        actor,
        gate: authority.gate.clone(),
    };
    let actor = &running.actor;
    let (guest, _) = tokio::time::timeout(Duration::from_secs(120), incoming.accept()).await??;
    ensure!(
        guest.peer_cred()?.uid() == guest_uid,
        "wrong sandbox identity"
    );
    let relay = ExternalGuest::start_with_dependencies(
        guest,
        actor.actr_id(),
        capabilities,
        authority.gate.clone(),
        dependencies,
    )
    .await
    .context(Stage("Guest initialization"))?;
    *shared.lock().await = Some(relay);
    // IPC startup permits identity proofs. Application RPCs require the
    // live Runtime admission and the physical channel's Verifier ticket.
    tokio::select! {
        result=serve_clients(control,actor,authority.clone())=>result,
        result=monitor_report(actor,authority)=>result,
        _=actor.wait_for_shutdown()=>bail!("managed Service stopped"),
        _=actor.clone().wait_for_ctrl_c_and_shutdown()=>Ok(()),
    }
}

async fn monitor_report(actor: &ActrRef, authority: Arc<Authority>) -> Result<()> {
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    loop {
        interval.tick().await;
        if let Err(error) = authority.refresh_report(actor).await {
            let fenced = authority.grants.lock().await.fenced;
            if fenced {
                // The control task sends the fence acknowledgement before it
                // shuts down the actor. Do not abort that task mid-reply.
                actor.wait_for_shutdown().await;
                return Ok(());
            }
            return Err(error);
        }
    }
}

async fn serve_clients(
    control: UnixListener,
    actor: &ActrRef,
    authority: Arc<Authority>,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(160));
    let mut clients = JoinSet::new();
    loop {
        while clients.try_join_next().is_some() {}
        let guard = permits.clone().acquire_owned().await?;
        let (socket, _) = control.accept().await?;
        if socket.peer_cred()?.uid() != 0 {
            continue;
        }
        let actor = actor.clone();
        let authority = authority.clone();
        clients.spawn(async move {
            let _permit = guard;
            // Errors are intentionally scoped to this connection. Never log
            // credential bytes, ciphertext, prompts or raw attestation data.
            let _ = client(socket, actor, authority).await;
        });
    }
}

fn runtime_purpose(value: &str) -> Result<Purpose> {
    ensure!(value == "runtime-admission", "unsupported compute purpose");
    Ok(Purpose::RuntimeAdmission)
}
#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::compute::{
        POLICY_VERSION,
        evidence::{Coverage, EvidenceCoverage},
        receipt::{Permission, Tcb},
    };
    use ed25519_dalek::{Signer, SigningKey};

    fn authority(key: &SigningKey) -> Authority {
        Authority {
            verifier: key.verifying_key(),
            profile: 7,
            hardware_profile: [5; 32],
            model: [20; 32],
            archive: [21; 32],
            instance: uuid::Uuid::new_v4(),
            deployment_digest: [15; 32],
            gate: Arc::default(),
            grants: Mutex::default(),
        }
    }

    async fn set_report(authority: &Authority, deadline: Option<u64>) -> Result<bool> {
        let mut state = authority.grants.lock().await;
        authority.set_report(&mut state, deadline)
    }

    fn request(
        authority: &Authority,
        key: &SigningKey,
        now: u64,
        id: u8,
        previous: Option<[u8; 16]>,
        (launch, generation): ([u8; 32], u64),
        expires: u64,
    ) -> (Claim, Value) {
        let ctx = Claim {
            challenge_id: [id; 16],
            nonce: [2; 32],
            realm: "fixture@example.test".into(),
            subject: ActrStateRef {
                actr_id: "1.fixture@example.test".into(),
                principal_id: "ab".repeat(32),
                revision: 12,
                actr_state_digest: vec![7; 32].into(),
            },
            actr_key_digest: [8; 32],
            instance_id: authority.instance,
            service_id: uuid::Uuid::from_u128(2),
            deployment_revision: 27,
            lease_generation: generation,
            profile_sequence: authority.profile,
            policy_digest: [14; 32],
            deployment_digest: authority.deployment_digest,
            reference_digest: [16; 32],
            launch_digest: launch,
            audience: "runtime-verifier".into(),
            purpose: Purpose::RuntimeAdmission,
            model_digest: authority.model,
            archive_digest: authority.archive,
            recipient_key_digest: [22; 32],
            channel_digest: [23; 32],
            expires_at_ms: now + 60_000,
        };
        let assessment = Assessment {
            permission: Permission::Allow,
            policy_version: POLICY_VERSION.into(),
            tcb: Tcb::UpToDate,
            advisories: vec![],
            warnings: vec![],
            coverage: EvidenceCoverage {
                cpu: Coverage::Verified,
                boot: Coverage::Verified,
                accelerator: Coverage::Verified,
                attachment: Coverage::Unknown,
            },
            profile_digest: authority.hardware_profile,
            findings_digest: [6; 32],
            previous,
            admission: None,
        };
        let current = CurrentResult {
            id: ctx.challenge_id,
            revocation_generation: generation,
            deadline_ms: if expires == NO_EXPIRY_MS {
                NO_EXPIRY_MS
            } else {
                now + 500_000
            },
        };
        let claims = ResultClaims {
            id: current.id,
            revocation_generation: generation,
            issued_at_ms: now,
            not_after_ms: expires,
            evidence_digest: [4; 32],
            assessment_digest: assessment.digest().unwrap(),
        };
        let signature = key.sign(&claims.signing_input(&ctx).unwrap()).to_bytes();
        (
            ctx,
            json!({"op":"authorize","claims":claims,"assessment":assessment,"signature":hex::encode(signature),"current":current}),
        )
    }

    #[test]
    fn control_rejects_unverified_identity_and_legacy_session_operations() {
        for invalid in [
            json!({"op":"rpc","method":"fixture.v1.Example.Two","data":"01"}),
            json!({"op":"front-identity"}),
            json!({"op":"identity_without_report"}),
            json!({"op":"identity","caller":"untrusted"}),
            json!({"op":"prove","context":[],"signature":"","target":"other"}),
            json!({"op":"authorize","claims":{},"assessment":{},"current":{},"signature":"","caller":"spoofed"}),
            json!({"op":"revoke","channel":"other","id":"other"}),
            json!({"op":"fence","channel":"other"}),
        ] {
            assert!(operation(&invalid).is_err());
        }
        for op in ["identity", "capabilities", "fence"] {
            assert_eq!(operation(&json!({"op":op})).unwrap(), op);
        }
        assert_eq!(
            runtime_purpose("runtime-admission").unwrap(),
            Purpose::RuntimeAdmission
        );
        assert!(runtime_purpose("serve-session").is_err());
    }

    #[tokio::test]
    async fn runtime_admission_requires_report_proof_and_same_launch_and_lease() -> Result<()> {
        let key = SigningKey::from_bytes(&[33; 32]);
        let authority = authority(&key);
        let now = now_ms();
        let (first, first_request) =
            request(&authority, &key, now, 1, None, ([17; 32], 9), now + 180_000);
        assert!(!set_report(&authority, None).await?);
        assert!(
            authority
                .grants
                .lock()
                .await
                .remember(first.clone(), now)
                .is_err()
        );
        assert!(authority.authorize(&first_request).await.is_err());
        assert!(set_report(&authority, Some(now + 90_000)).await?);
        authority.grants.lock().await.remember(first.clone(), now)?;
        authority.authorize(&first_request).await?;
        assert!(authority.authorize(&first_request).await.is_err());
        assert!(authority.grants.lock().await.remember(first, now).is_err());

        for (id, launch, generation) in [(3, [18; 32], 9), (4, [17; 32], 10)] {
            let (ctx, req) = request(
                &authority,
                &key,
                now,
                id,
                Some([1; 16]),
                (launch, generation),
                now + 240_000,
            );
            authority.grants.lock().await.remember(ctx, now)?;
            assert!(authority.authorize(&req).await.is_err());
        }
        let (ctx, mut bad_signature) = request(
            &authority,
            &key,
            now,
            5,
            Some([1; 16]),
            ([17; 32], 9),
            now + 240_000,
        );
        authority.grants.lock().await.remember(ctx, now)?;
        bad_signature["signature"] = json!("00".repeat(64));
        assert!(authority.authorize(&bad_signature).await.is_err());

        let (renewal, req) = request(
            &authority,
            &key,
            now,
            6,
            Some([1; 16]),
            ([17; 32], 9),
            now + 300_000,
        );
        authority.grants.lock().await.remember(renewal, now)?;
        authority.authorize(&req).await?;
        authority.fence().await?;
        authority.fence().await?;
        assert!(set_report(&authority, Some(now + 120_000)).await.is_err());
        let (after_close, req) = request(
            &authority,
            &key,
            now,
            7,
            Some([6; 16]),
            ([17; 32], 9),
            now + 360_000,
        );
        assert!(
            authority
                .grants
                .lock()
                .await
                .remember(after_close, now)
                .is_err()
        );
        assert!(authority.authorize(&req).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn startup_once_admission_succeeds_once_and_rejects_overwrite() -> Result<()> {
        let key = SigningKey::from_bytes(&[35; 32]);
        let authority = authority(&key);
        let now = now_ms();
        assert!(set_report(&authority, Some(now + 90_000)).await?);
        let (first, first_request) =
            request(&authority, &key, now, 1, None, ([17; 32], 9), NO_EXPIRY_MS);
        let (second, second_request) = request(
            &authority,
            &key,
            now,
            2,
            Some([1; 16]),
            ([17; 32], 9),
            NO_EXPIRY_MS,
        );
        let (third, third_request) =
            request(&authority, &key, now, 3, None, ([17; 32], 9), NO_EXPIRY_MS);
        let (fourth, fourth_request) = request(
            &authority,
            &key,
            now,
            4,
            Some([1; 16]),
            ([17; 32], 9),
            now + 240_000,
        );
        {
            let mut grants = authority.grants.lock().await;
            grants.remember(first, now)?;
            grants.remember(second, now)?;
            grants.remember(third, now)?;
            grants.remember(fourth, now)?;
        }
        authority.authorize(&first_request).await?;
        // Pre-staged follow-up grants are rejected at authorize() regardless of previous/expiry.
        assert!(authority.authorize(&second_request).await.is_err());
        assert!(authority.authorize(&third_request).await.is_err());
        assert!(authority.authorize(&fourth_request).await.is_err());
        // New prove challenges are also rejected once startup-once admission is installed.
        let (fifth, _) = request(&authority, &key, now, 5, None, ([17; 32], 9), NO_EXPIRY_MS);
        assert!(authority.grants.lock().await.remember(fifth, now).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn report_outage_or_regression_keeps_authority_alive_until_explicit_fence() -> Result<()>
    {
        let key = SigningKey::from_bytes(&[34; 32]);
        let now = now_ms();
        let auth = authority(&key);
        assert!(set_report(&auth, Some(now + 60_000)).await?);
        assert!(set_report(&auth, Some(now + 60_000)).await?);
        assert!(set_report(&auth, Some(now + 90_000)).await?);
        // Temporary missing, expired, or regressed reports do not permanently close.
        assert!(!set_report(&auth, None).await?);
        assert!(!set_report(&auth, Some(now)).await?);
        assert!(!set_report(&auth, Some(now + 30_000)).await?);
        // Fresh report recovers seamlessly.
        assert!(set_report(&auth, Some(now + 120_000)).await?);
        // Explicit fence permanently closes.
        auth.fence().await?;
        assert!(set_report(&auth, Some(now + 180_000)).await.is_err());
        Ok(())
    }
}
