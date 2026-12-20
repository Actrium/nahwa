use super::*;
use actr_protocol::{
    ActrType,
    verifier::{
        compute::{
            POLICY_VERSION,
            evidence::{Coverage, EvidenceCoverage},
            proofs::{ResultClaims, challenge_input},
            receipt::{Assessment, Permission, Tcb, expected_warnings},
        },
        hash_bytes,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use uuid::Uuid;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn vk(n: u8) -> [u8; 32] {
    key(n).verifying_key().to_bytes()
}

const DIGEST: [u8; 32] = [0xbb; 32];

struct Fixture {
    client: Client,
    d: Deployment,
    l: Launch,
    r: Registration,
    issued: Issued,
    ctx: ComputeContext,
    now: u64,
}

impl Fixture {
    fn new(peer_dh: Option<[u8; 32]>) -> Self {
        let now = now_ms();
        let d = Deployment {
            package_ref: "backend".into(),
            realm: "testapp1@example.invalid".into(),
            service: Uuid::from_u128(2),
            pool: Uuid::from_u128(3),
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
            peer: vk(3),
            generation: 1,
        };
        let client =
            Client::new(d.service, d.realm.clone(), key(1), key(2).verifying_key()).unwrap();
        let l = Launch {
            actor: format!("1.{}", d.realm),
            operation: Uuid::from_u128(4),
            revision: 9,
            generation: 8,
            instance: Uuid::from_u128(5),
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
        let r = Registration {
            principal: principal_id(&d.realm, "member"),
            actor_key: vk(5),
            state: [14; 32],
            revision: 5,
            policy: [15; 32],
        };
        let challenge = Challenge {
            id: [16; 16],
            nonce: [17; 32],
            expires_ms: now + 60_000,
            peer_dh,
        };
        let ctx = challenge.context(&d, &l, &r).unwrap();
        let signature = key(2).sign(&challenge_input(&ctx, now).unwrap());
        let issued = Issued {
            challenge,
            signature: hex::encode(signature.to_bytes()),
        };
        Self {
            client,
            d,
            l,
            r,
            issued,
            ctx,
            now,
        }
    }

    fn input(&self) -> Inputs<'_> {
        Inputs {
            client: &self.client,
            deployment: &self.d,
            launch: &self.l,
            registration: &self.r,
            root: Path::new("/wrong/root"),
            pins: Pins {
                collector: [0; 32],
                nvattest: [0; 32],
                libnvat: [0; 32],
            },
        }
    }

    fn proof(&self) -> VerifiedChallenge<'_> {
        self.issued
            .verify(
                &self.ctx,
                &key(2).verifying_key(),
                self.issued.challenge.peer_dh,
                self.now,
            )
            .unwrap()
    }

    fn actor(&self, member: &str) -> Value {
        let claims = IdentityClaims {
            protocol_version: 1,
            realm: self.d.realm.clone(),
            issuer: self.d.realm.clone(),
            actr_id: self.l.actor.clone(),
            audience: "actr.signaling".into(),
            member: member.into(),
            provider: "example.invalid".into(),
            actr_type: ActrType::from_string_repr("example.invalid/service@0.1.0").unwrap(),
            client_key: "test-client".into(),
            role: MemberRole::Viewer as i32,
            development: Some(true),
            actr_public_key: Some(vk(5).to_vec().into()),
            expires_at: self.now / 1000 + 600,
        }
        .encode_to_vec();
        let aid = AIdCredential {
            key_id: 1,
            signature: key(8).sign(&claims).to_bytes().to_vec().into(),
            claims: claims.into(),
        };
        let sig = self
            .proof()
            .sign(Possession::Actr, &key(5), self.now)
            .unwrap();
        json!({"credential":hex::encode(aid.encode_to_vec()),"signature":hex::encode(sig)})
    }

    fn grant(&self) -> Grant {
        self.result(Tcb::OutOfDate, Coverage::Unknown)
    }

    fn result(&self, tcb: Tcb, attachment: Coverage) -> Grant {
        let x = self.ctx.fields().unwrap();
        let coverage = EvidenceCoverage {
            cpu: Coverage::Verified,
            boot: Coverage::Verified,
            accelerator: Coverage::Verified,
            attachment,
        };
        let assessment = Assessment {
            permission: Permission::Allow,
            policy_version: POLICY_VERSION.into(),
            tcb,
            advisories: vec!["TEST-SA-99999".into()],
            warnings: expected_warnings(tcb, coverage).unwrap(),
            coverage,
            profile_digest: self.d.hardware_profile,
            findings_digest: [23; 32],
            previous: None,
            admission: self.issued.challenge.peer_dh.map(|_| [24; 16]),
        };
        let claims = ResultClaims {
            id: self.ctx.challenge_id,
            revocation_generation: 5,
            issued_at_ms: self.now,
            not_after_ms: self.now + 110_000,
            evidence_digest: DIGEST,
            assessment_digest: assessment.digest().unwrap(),
        };
        let current = CurrentResult {
            id: claims.id,
            revocation_generation: 5,
            deadline_ms: claims.not_after_ms,
        };
        let signature = key(2).sign(&claims.signing_input(&self.ctx).unwrap());
        let mut projection = json!({
            "domain":TICKET_DOMAIN,"context":hex::encode(hash_bytes(jcs(&json!(x)).as_bytes())),
            "id":x[1],"lease":x[1],"subject":x[4],"principal":x[5],"state":x[7],
            "instance":x[9],"epoch":self.l.generation,"profile":hex::encode(self.d.profile),
            "policy":x[14],"deployment":x[15],"reference":x[16],"launch":x[17],
            "audience":x[18],"purpose":x[19],"scope":x[20],"recipient":x[21],"channel":x[22],
            "guest_sign":hex::encode(self.l.guest_sign),"guest_dh":hex::encode(self.l.guest_dh),
            "client_dh":self.issued.challenge.peer_dh.map(hex::encode),"client_sign":hex::encode(self.d.peer),
            "model_digest":hex::encode(self.d.model), "issued":self.now,"expires":claims.not_after_ms,
            "archive_digest":hex::encode(self.d.archive), "findings":hex::encode(assessment.findings_digest),
            "previous":null,"admission":assessment.admission.map(hex::encode),"evidence":hex::encode(DIGEST),
        });
        let observations = json!({
            "decision":"ALLOW","gpu":"success","tcb":tcb,"private_release":false,
            "policy_version":POLICY_VERSION,"warnings":assessment.warnings,"advisories":assessment.advisories,
            "cpu_collateral_expires":claims.not_after_ms, "gpu_collateral_expires":null,
            "gpu_expiry_exception":true,"gpu_ocsp_verified":true,
            "model_visibility":"public","attachment":attachment
        });
        projection
            .as_object_mut()
            .unwrap()
            .extend(observations.as_object().unwrap().clone());
        Grant {
            challenge: self.issued.challenge.clone(),
            claims,
            assessment,
            current,
            signature: hex::encode(signature.to_bytes()),
            ticket: signed(projection),
        }
    }
}

fn signed(claims: Value) -> Value {
    let sig = key(2).sign(jcs(&claims).as_bytes());
    json!({"claims":claims,"signature":hex::encode(sig.to_bytes())})
}

#[test]
fn challenge_requires_the_authorized_peer_and_local_context() {
    let f = Fixture::new(Some([32; 32]));
    let verify = |ctx: &ComputeContext, signer: u8, endpoint, now| {
        f.issued
            .verify(ctx, &key(signer).verifying_key(), endpoint, now)
            .is_ok()
    };
    let peer = f.issued.challenge.peer_dh;
    assert!(verify(&f.ctx, 2, peer, f.now));
    assert!(!verify(&f.ctx, 2, None, f.now));
    assert!(!verify(&f.ctx, 2, Some([33; 32]), f.now));
    assert!(!verify(&f.ctx, 2, peer, f.ctx.expires_at_ms));
    assert!(!verify(&f.ctx, 1, peer, f.now));
    let mut altered = f.ctx.clone();
    altered.lease_generation += 1;
    assert!(!verify(&altered, 2, peer, f.now));
}

#[tokio::test]
async fn actor_requires_the_registered_identity_and_one_complete_frame() {
    let f = Fixture::new(None);
    let proof = f.proof();
    let fields = f.ctx.fields().unwrap();
    let (client, server) = UnixStream::pair().unwrap();
    let response = f.actor("member");
    let expected = json!({"op":"prove","context":fields,"signature":f.issued.signature});
    let task = tokio::spawn(async move {
        let mut io = BufReader::new(server);
        let mut line = String::new();
        io.read_line(&mut line).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), expected);
        io.get_mut()
            .write_all(format!("{response}\n").as_bytes())
            .await
            .unwrap();
    });
    actor_proof(client, &f.issued, &proof, &f.r).await.unwrap();
    task.await.unwrap();
    for (member, signer) in [("member", 4), ("other", 5)] {
        let mut reply = f.actor(member);
        if signer != 5 {
            reply["signature"] = json!(hex::encode(key(signer).sign(b"foreign").to_bytes()));
        }
        let actor: ActorProof = serde_json::from_value(reply).unwrap();
        assert!(actor.verify(&proof, &f.r.actor_key, f.now).is_err());
    }
    let (client, mut server) = UnixStream::pair().unwrap();
    server
        .write_all(f.actor("member").to_string().as_bytes())
        .await
        .unwrap();
    server.shutdown().await.unwrap();
    assert!(actor_proof(client, &f.issued, &proof, &f.r).await.is_err());
    assert!(
        collector::collect(&f.input(), proof.binding())
            .await
            .is_err()
    );
}

#[test]
fn receipt_and_guest_ticket_must_agree_on_all_authorization_fields() {
    for endpoint in [None, Some([33; 32])] {
        let f = Fixture::new(endpoint);
        let grant = f.grant();
        let input = f.input();
        let proof = f.proof();
        let verify = |g: &Grant, digest, now| input.verify_grant(g, &f.issued, &proof, digest, now);
        verify(&grant, DIGEST, f.now).unwrap();
        assert!(verify(&grant, [8; 32], f.now).is_err());
        assert!(verify(&grant, DIGEST, f.ctx.expires_at_ms).is_err());
        let mut changed = grant.clone();
        changed.challenge.nonce[1] ^= 1;
        assert!(verify(&changed, DIGEST, f.now).is_err());
        let mut changed = grant.clone();
        changed.signature = hex::encode([0; 64]);
        assert!(verify(&changed, DIGEST, f.now).is_err());
        let mut changed = grant.clone();
        changed.ticket["signature"] = json!(hex::encode([0; 64]));
        assert!(verify(&changed, DIGEST, f.now).is_err());
        for name in grant.ticket["claims"].as_object().unwrap().keys() {
            let mut changed = grant.clone();
            let mut claims = changed.ticket["claims"].clone();
            claims.as_object_mut().unwrap().remove(name);
            changed.ticket = signed(claims);
            assert!(verify(&changed, DIGEST, f.now).is_err(), "{name}");
        }
        for (name, value) in [
            ("tcb", json!("Revoked")),
            ("tcb", json!("UpToDate")),
            ("advisories", json!(["TEST-SA-99998"])),
            (
                "warnings",
                json!(["GPU_PHYSICAL_BINDING_UNKNOWN", "CPU_TCB_OUT_OF_DATE"]),
            ),
            ("domain", json!("actrium/compute-ticket/0")),
            ("decision", json!("DENY")),
            ("policy_version", json!("default-v0")),
            ("findings", json!(hex::encode([92; 32]))),
            ("gpu_expiry_exception", json!(false)),
            ("strict", json!("SUCCESS")),
            ("gpu_ocsp_verified", json!(false)),
            ("attachment", json!("verified")),
            (
                "cpu_collateral_expires",
                json!(grant.claims.not_after_ms - 1),
            ),
            (
                "gpu_collateral_expires",
                json!(grant.claims.not_after_ms - 1),
            ),
            ("admission", json!(hex::encode([99; 16]))),
        ] {
            let mut changed = grant.clone();
            let mut claims = changed.ticket["claims"].clone();
            claims[name] = value;
            changed.ticket = signed(claims);
            assert!(verify(&changed, DIGEST, f.now).is_err(), "{name}");
        }
        let old = grant.current;
        for pointer in [
            CurrentResult { id: [1; 16], ..old },
            CurrentResult {
                revocation_generation: old.revocation_generation + 1,
                ..old
            },
            CurrentResult {
                deadline_ms: old.deadline_ms - 1,
                ..old
            },
        ] {
            assert!(
                input
                    .verify_receipt(&grant, &f.ctx, &pointer, f.now)
                    .is_err()
            );
        }
    }
}

#[test]
fn admission_and_session_keep_independent_short_lifetimes() {
    for (endpoint, ttl) in [(None, 600_000), (Some([33; 32]), 120_000)] {
        let f = Fixture::new(endpoint);
        let proof = f.proof();
        for (extra, accepted) in [(0, true), (1, false)] {
            let mut grant = f.grant();
            grant.claims.not_after_ms = f.now + ttl + extra;
            grant.current.deadline_ms = grant.claims.not_after_ms;
            grant.signature = hex::encode(
                key(2)
                    .sign(&grant.claims.signing_input(&f.ctx).unwrap())
                    .to_bytes(),
            );
            let mut claims = grant.ticket["claims"].clone();
            claims["expires"] = json!(grant.claims.not_after_ms);
            claims["cpu_collateral_expires"] = json!(grant.claims.not_after_ms);
            grant.ticket = signed(claims);
            assert_eq!(
                f.input()
                    .verify_grant(&grant, &f.issued, &proof, DIGEST, f.now)
                    .is_ok(),
                accepted
            );
        }
    }
}

#[test]
fn signed_results_bind_all_default_policy_combinations() {
    for endpoint in [None, Some([33; 32])] {
        let f = Fixture::new(endpoint);
        let input = f.input();
        let proof = f.proof();
        let verify = |g: &Grant| input.verify_grant(g, &f.issued, &proof, DIGEST, f.now);
        for tcb in [Tcb::UpToDate, Tcb::OutOfDate] {
            for binding in [Coverage::Verified, Coverage::Unknown] {
                let g = f.result(tcb, binding);
                verify(&g).unwrap();
                let mut changed = g.clone();
                changed.assessment.advisories.push("TEST-SA-NEW".into());
                assert!(verify(&changed).is_err());
                let mut changed = g.clone();
                changed.assessment.warnings.push("UNEXPECTED".into());
                assert!(verify(&changed).is_err());
                let mut changed = g.clone();
                changed.assessment.coverage.accelerator = Coverage::Unknown;
                assert!(verify(&changed).is_err());
                let mut changed = g.clone();
                changed.assessment.policy_version = "default-v0".into();
                assert!(verify(&changed).is_err());
                let mut changed = g.clone();
                let mut projection = g.ticket["claims"].clone();
                projection["gpu_collateral_expires"] = json!(g.claims.not_after_ms);
                changed.ticket = signed(projection.clone());
                assert!(verify(&changed).is_err());
                projection["gpu_expiry_exception"] = json!(false);
                changed.ticket = signed(projection);
                verify(&changed).unwrap();
            }
        }
    }
}

#[test]
fn remote_proof_binds_authorized_signer_endpoint_and_each_challenge() {
    let dh = [7; 32];
    let f = Fixture::new(Some(dh));
    let role = Possession::Peer { agreement_key: dh };
    let valid = f.proof().sign(role, &key(3), f.now).unwrap();
    let fresh = || Issued {
        challenge: f.issued.challenge.clone(),
        signature: f.issued.signature.clone(),
    };
    let checked = f.input().peer_proof(fresh(), dh, valid).unwrap();
    assert_eq!(checked.issued.challenge, f.issued.challenge);
    assert_eq!(checked.signature, valid);
    assert_eq!(checked.agreement_key, dh);
    let other = f.proof().sign(role, &key(9), f.now).unwrap();
    assert!(f.input().peer_proof(fresh(), dh, other).is_err());
    assert!(f.input().peer_proof(fresh(), [8; 32], valid).is_err());
    let wrong_dh = f
        .proof()
        .sign(
            Possession::Peer {
                agreement_key: [8; 32],
            },
            &key(3),
            f.now,
        )
        .unwrap();
    assert!(f.input().peer_proof(fresh(), dh, wrong_dh).is_err());
    let mut second = fresh();
    second.challenge.nonce = [42; 32];
    second.challenge.id = [92; 16];
    let ctx = f.input().transcript(&second).unwrap();
    second.signature = hex::encode(
        key(2)
            .sign(&challenge_input(&ctx, f.now).unwrap())
            .to_bytes(),
    );
    assert!(f.input().peer_proof(second, dh, valid).is_err());
    let mut forged = fresh();
    forged.signature = hex::encode([0; 64]);
    assert!(f.input().peer_proof(forged, dh, valid).is_err());
    let admission = Fixture::new(None);
    assert!(f.input().peer_proof(admission.issued, dh, valid).is_err());
}
