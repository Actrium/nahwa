use super::*;
use ed25519_dalek::{Signer, SigningKey};

fn key(value: u8) -> SigningKey {
    SigningKey::from_bytes(&[value; 32])
}
fn h(value: u8) -> String {
    hex::encode([value; 32])
}

fn peer() -> Peer {
    Peer::hello(
        &encode(&json!({"sign":hex::encode(key(1).verifying_key().as_bytes()),"dh":h(2)})).unwrap(),
        Uuid::from_u128(51),
        [3; 32],
        4,
    )
    .unwrap()
}

fn trial(peer: &Peer, purpose: Purpose, n: u8, expires: u64) -> Value {
    let sign = hex::encode(peer.key.as_bytes());
    let guest_dh = hex::encode(peer.dh);
    json!({
        "purpose":purpose.as_str(),"instance":peer.instance,"epoch":peer.epoch,
        "context":h(n),"issued":100,"expires":expires,"id":hex::encode([n;16]),"previous":null,
        "domain":TICKET_DOMAIN,"decision":"ALLOW","policy_version":POLICY_VERSION,"model_visibility":"public","model_digest":hex::encode(peer.model),
        "admission":null,
        "cpu_collateral_expires":expires,"gpu_collateral_expires":null,
        "gpu_expiry_exception":true,"gpu_ocsp_verified":true,
        "archive_digest":h(18),"findings":h(19),"advisories":["TEST-SA-99999"],
        "warnings":[],
        "private_release":false,"gpu":"success","tcb":"OutOfDate","attachment":"unknown",
        "audience":"runtime-verifier",
        "state":h(12),"launch":h(13),"reference":h(14),"deployment":h(15),"policy":h(16),
        "subject":"1.testapp1@example.invalid",
        "guest_sign":sign,"guest_dh":guest_dh,"channel":h(20),"recipient":hex::encode(hash_bytes(&peer.dh))
    })
}

fn signed(c: &Value) -> Value {
    let sig = key(7).sign(jcs(c).as_bytes());
    json!({"claims":c,"signature":hex::encode(sig.to_bytes())})
}

#[test]
fn canonical_controls_only() {
    let p = peer();
    let ordered = format!(
        "{{\"sign\":\"{}\",\"dh\":\"{}\"}}\n",
        hex::encode(p.key.as_bytes()),
        h(2)
    );
    assert!(Peer::hello(ordered.as_bytes(), p.instance, p.model, p.epoch).is_ok());
    for input in [
        &b"{\"proof\":0,\"proof\":1}\n"[..],
        b"{\"ready\": true}\n",
        b"{\"ready\":true}",
        b"{\"ready\":true}\n{}\n",
        b"[1]\n",
        b"{\"proof\":{\"k\":1,\"k\":2}}\n",
    ] {
        assert!(decode(input, false).is_err());
    }
    assert!(decode(&vec![b'\n'; MAX_FRAME + 1], false).is_err());
    assert!(encode(&json!({"proof":"a".repeat(MAX_FRAME)})).is_err());
    let wrong = encode(&json!({"sign":h(0),"dh":h(1)})).unwrap();
    assert!(Peer::hello(&wrong, p.instance, p.model, p.epoch).is_err());
    assert!(field::<32>(&json!(h(255).to_uppercase())).is_err());
}

#[test]
fn proof_binds_the_exact_context_and_endpoint() {
    let mut p = peer();
    let purpose = Purpose::RuntimeAdmission;
    let bytes = jcs(&json!([
        "actrium/guest-proof/2",
        p.instance,
        h(4),
        hex::encode(p.key.as_bytes()),
        h(2),
        purpose.as_str(),
        h(3)
    ]));
    let signature = key(1).sign(bytes.as_bytes()).to_bytes();
    let reply = json!({"proof":hex::encode(signature)});
    assert_eq!(p.proof(&reply, purpose, [4; 32]).unwrap(), signature);
    assert!(p.proof(&reply, purpose, [5; 32]).is_err());
    p.instance = Uuid::from_u128(52);
    assert!(p.proof(&reply, purpose, [4; 32]).is_err());
    p.instance = Uuid::from_u128(51);
    p.dh = [6; 32];
    assert!(p.proof(&reply, purpose, [4; 32]).is_err());
    assert!(p.proof(&json!({"proof":h(11)}), purpose, [4; 32]).is_err());
}

#[test]
fn challenge_lifetime_signature_and_renewal_are_enforced() {
    let p = peer();
    let runtime = Purpose::RuntimeAdmission;
    let issuer = key(7).verifying_key();
    let mut grants = Grants::default();
    grants.challenge(runtime, [4; 32], 100).unwrap();
    assert!(grants.challenge(runtime, [4; 32], 100).is_err());
    let receipt = signed(&trial(&p, runtime, 4, 600));
    assert!(
        grants
            .ticket(&p, &key(5).verifying_key(), &receipt, runtime, 110)
            .is_err()
    );
    let t = grants.ticket(&p, &issuer, &receipt, runtime, 110).unwrap();
    grants.admission = Some(t.grant);
    grants.launch = Some(t.launch);
    assert!(grants.challenge(runtime, [4; 32], 110).is_err());
    assert!(grants.ticket(&p, &issuer, &receipt, runtime, 110).is_err());
    let mut renewed = trial(&p, runtime, 5, 700);
    renewed["previous"] = receipt["claims"]["id"].clone();
    renewed["issued"] = json!(130);
    grants.challenge(runtime, [5; 32], 130).unwrap();
    let t = grants
        .ticket(&p, &issuer, &signed(&renewed), runtime, 135)
        .unwrap();
    assert_eq!(t.grant.id, [5; 16]);
    grants.admission = Some(t.grant);
    for (index, (name, wrong)) in [
        ("previous", json!(null)),
        ("admission", json!(hex::encode([7; 16]))),
        ("archive_digest", json!(h(21))),
        ("epoch", json!(7)),
        ("attachment", json!("contradicted")),
        ("private_release", json!(true)),
        ("expires", json!(650)),
        ("model_digest", json!(h(11))),
        ("guest_dh", json!(h(7))),
        ("channel", json!(h(0))),
        ("client_sign", json!(h(5))),
        ("client_dh", json!(null)),
        ("state", json!(h(11))),
        ("reference", json!(h(12))),
    ]
    .into_iter()
    .enumerate()
    {
        let n = index as u8 + 10;
        let mut next = trial(&p, runtime, n, 750);
        next["previous"] = renewed["id"].clone();
        next["issued"] = json!(150);
        next[name] = wrong;
        grants.challenge(runtime, [n; 32], 140).unwrap();
        assert!(
            grants
                .ticket(&p, &issuer, &signed(&next), runtime, 151)
                .is_err(),
            "{name}"
        );
    }
    assert!(grants.challenge(runtime, [7; 32], 700).is_err());
}

#[test]
fn expired_proofs_and_cross_purpose_results_are_rejected() {
    let p = peer();
    let mut grants = Grants::default();
    grants
        .challenge(Purpose::RuntimeAdmission, [18; 32], 1)
        .unwrap();
    let ticket = trial(&p, Purpose::RuntimeAdmission, 18, 300_000);
    let issuer = key(7).verifying_key();
    assert!(
        grants
            .ticket(
                &p,
                &issuer,
                &signed(&ticket),
                Purpose::RuntimeAdmission,
                1 + CHALLENGE_TTL
            )
            .is_err()
    );
    grants
        .challenge(Purpose::RuntimeAdmission, [19; 32], 10)
        .unwrap();
    let mut other_purpose = trial(&p, Purpose::RuntimeAdmission, 19, 500);
    other_purpose["purpose"] = json!("serve-session");
    assert!(
        grants
            .ticket(
                &p,
                &issuer,
                &signed(&other_purpose),
                Purpose::RuntimeAdmission,
                110
            )
            .is_err()
    );
}

#[test]
fn guest_rejects_ambiguous_results_and_malformed_collateral() {
    let p = peer();
    let purpose = Purpose::RuntimeAdmission;
    let signed_ok = |claims: &Value| {
        let mut grants = Grants::default();
        grants.challenge(purpose, [4; 32], 90).unwrap();
        grants
            .ticket(&p, &key(7).verifying_key(), &signed(claims), purpose, 110)
            .is_ok()
    };
    let base = trial(&p, purpose, 4, 600);
    for (tcb, binding) in [
        ("UpToDate", "verified"),
        ("UpToDate", "unknown"),
        ("OutOfDate", "verified"),
        ("OutOfDate", "unknown"),
    ] {
        let mut claims = base.clone();
        claims["tcb"] = json!(tcb);
        claims["attachment"] = json!(binding);
        claims["warnings"] = json!([]);
        assert!(signed_ok(&claims));
        claims["warnings"]
            .as_array_mut()
            .unwrap()
            .push(json!("OTHER"));
        assert!(!signed_ok(&claims));
    }
    for (field, value) in [
        ("decision", json!("DENY")),
        ("policy_version", json!("default-v0")),
        ("strict", json!(null)),
        ("tcb", json!("Revoked")),
        ("tcb", json!({"OutOfDate":null})),
        ("gpu", json!("failed")),
        ("attachment", json!("contradicted")),
        ("attachment", json!(null)),
        ("advisories", json!(["A", "A"])),
        ("advisories", json!(["bad id"])),
        ("gpu_ocsp_verified", json!(false)),
        ("gpu_expiry_exception", json!(false)),
        ("gpu_collateral_expires", json!(1000)),
        ("cpu_collateral_expires", json!(599)),
        ("admission", json!(hex::encode([5; 16]))),
        ("findings", json!(h(0))),
    ] {
        let mut claims = base.clone();
        claims[field] = value;
        assert!(!signed_ok(&claims), "{field}");
    }
    let mut current = base;
    current["gpu_expiry_exception"] = json!(false);
    current["gpu_collateral_expires"] = json!(600);
    assert!(signed_ok(&current));
    current["gpu_collateral_expires"] = json!(599);
    assert!(!signed_ok(&current));
}

#[test]
fn startup_once_guest_ticket_has_no_expiry_and_rejects_second_admission() {
    let p = peer();
    let purpose = Purpose::RuntimeAdmission;
    let issuer = key(7).verifying_key();
    let mut grants = Grants::default();
    grants.challenge(purpose, [4; 32], 100).unwrap();
    let mut claims = trial(&p, purpose, 4, NO_EXPIRY_MS);
    claims["cpu_collateral_expires"] = json!(500);
    let receipt = signed(&claims);
    let ticket = grants.ticket(&p, &issuer, &receipt, purpose, 110).unwrap();
    grants.admission = Some(ticket.grant);
    grants.launch = Some(ticket.launch);
    assert!(grants.check_admission(9_999_999_999).is_ok());
    // Further admission challenges are refused after startup-once admission.
    assert!(grants.challenge(purpose, [5; 32], 120).is_err());

    // Expired startup collateral is still rejected.
    let mut fresh = Grants::default();
    fresh.challenge(purpose, [6; 32], 100).unwrap();
    let mut expired_collateral = trial(&p, purpose, 6, NO_EXPIRY_MS);
    expired_collateral["cpu_collateral_expires"] = json!(100);
    assert!(
        fresh
            .ticket(&p, &issuer, &signed(&expired_collateral), purpose, 110)
            .is_err()
    );
}
