//! Relying-party checks for the current public-data permission.
//! Callers obtain the current-result pointers from an authenticated verifier.
use crate::channel::{SessionScope, VerifiedSession};
use actr_protocol::verifier::{
    compute::{
        context::{Context, Purpose},
        proofs::CurrentResult,
        receipt::Receipt,
    },
    hash_bytes,
};
use anyhow::{Result, ensure};
use ed25519_dalek::VerifyingKey;

pub struct Trust<'a> {
    pub verifier: &'a VerifyingKey,
    pub approved_profile: [u8; 32],
    pub admission_audience: &'a str,
    pub session_audience: &'a str,
}

pub struct LiveGrant<'a> {
    pub context: &'a Context,
    pub current: &'a CurrentResult,
    pub receipt: Receipt<'a>,
}

impl Trust<'_> {
    /// Check both pointers again at session creation and at every renewal.
    /// No serving channel can outlive its prerequisite runtime admission.
    pub fn verify_session(
        &self,
        scope: &SessionScope,
        client_dh: [u8; 32],
        admission: &LiveGrant<'_>,
        session: &LiveGrant<'_>,
        now_ms: u64,
    ) -> Result<VerifiedSession> {
        let runtime = admission.context;
        let serving = session.context;
        let grant = session.receipt.claims;
        let prior = admission.receipt.claims;
        for item in [admission, session] {
            item.receipt
                .verify_default(
                    item.context,
                    item.current,
                    self.approved_profile,
                    self.verifier,
                    now_ms,
                )
                .map_err(anyhow::Error::msg)?;
        }
        ensure!(
            runtime.purpose == Purpose::RuntimeAdmission
                && serving.purpose == Purpose::ServeSession
                && runtime.audience == self.admission_audience
                && serving.audience == self.session_audience
                && runtime.fields().map_err(anyhow::Error::msg)?[3..18]
                    == serving.fields().map_err(anyhow::Error::msg)?[3..18]
                && runtime.archive_digest == serving.archive_digest
                && runtime.model_digest == serving.model_digest
                && runtime.challenge_id != serving.challenge_id
                && runtime.nonce != serving.nonce
                && prior.evidence_digest != grant.evidence_digest
                && session.receipt.assessment.admission == Some(prior.id)
                && prior.issued_at_ms <= grant.issued_at_ms
                && grant.not_after_ms <= prior.not_after_ms,
            "session does not belong to the current runtime admission"
        );
        ensure!(
            scope.instance == serving.instance_id.to_string()
                && scope.subject == serving.subject.actr_id
                && scope.generation == serving.lease_generation
                && scope.state.as_slice() == serving.subject.actr_state_digest.as_ref()
                && scope.policy == serving.policy_digest
                && scope.model == serving.model_digest
                && scope.archive == serving.archive_digest
                && serving.recipient_key_digest == hash_bytes(&scope.guest_dh)
                && serving.channel_digest == scope.transcript(&client_dh),
            "session does not match the authenticated endpoints"
        );
        Ok(VerifiedSession {
            scope: scope.clone(),
            client_dh,
            channel: serving.channel_digest,
            recipient: serving.recipient_key_digest,
            id: grant.id,
            previous: session.receipt.assessment.previous,
            issued_ms: grant.issued_at_ms,
            expires_ms: grant.not_after_ms,
            admission_expires_ms: prior.not_after_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::ClientHandshake;
    use actr_protocol::verifier::{
        ActrStateRef,
        compute::{
            evidence::{Coverage, EvidenceCoverage},
            proofs::ResultClaims,
            receipt::{Assessment, Permission},
        },
        principal_id,
    };
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn serving_requires_a_fresh_parent_from_the_same_launch() {
        let signer = SigningKey::from_bytes(&[18; 32]);
        let verifier = signer.verifying_key();
        let trust = Trust {
            verifier: &verifier,
            approved_profile: [11; 32],
            admission_audience: "runtime-verifier",
            session_audience: "session-peer",
        };
        let h = ClientHandshake::new().unwrap();
        let client_dh = h.public_key();
        let scope = SessionScope {
            instance: format!("00000000-0000-0000-0000-{:012x}", 1),
            subject: "1.fixture@example.test".into(),
            generation: 14,
            state: [1; 32],
            policy: [2; 32],
            model: [3; 32],
            archive: [4; 32],
            guest_sign: [5; 32],
            guest_dh: [6; 32],
            client_sign: [7; 32],
        };
        let realm = "fixture@example.test";
        let parent = Context {
            challenge_id: [9; 16],
            nonce: [10; 32],
            realm: realm.into(),
            subject: ActrStateRef {
                actr_id: scope.subject.clone(),
                principal_id: principal_id(realm, "alice"),
                revision: 19,
                actr_state_digest: scope.state.to_vec().into(),
            },
            actr_key_digest: [15; 32],
            instance_id: scope.instance.parse().unwrap(),
            service_id: format!("{:032x}", 2).parse().unwrap(),
            deployment_revision: 4,
            lease_generation: scope.generation,
            profile_sequence: 2,
            policy_digest: scope.policy,
            deployment_digest: [12; 32],
            reference_digest: [13; 32],
            launch_digest: [14; 32],
            audience: trust.admission_audience.into(),
            purpose: Purpose::RuntimeAdmission,
            model_digest: scope.model,
            archive_digest: scope.archive,
            recipient_key_digest: [8; 32],
            channel_digest: [9; 32],
            expires_at_ms: 1900,
        };
        let child = Context {
            challenge_id: [16; 16],
            nonce: [17; 32],
            recipient_key_digest: hash_bytes(&scope.guest_dh),
            channel_digest: h.transcript(&scope),
            audience: trust.session_audience.into(),
            purpose: Purpose::ServeSession,
            ..parent.clone()
        };
        let sign = |ctx: &Context, from: Option<[u8; 16]>, issued, expires| {
            let a = Assessment {
                permission: Permission::Allow,
                policy_version: actr_protocol::verifier::compute::POLICY_VERSION.into(),
                tcb: actr_protocol::verifier::compute::receipt::Tcb::UpToDate,
                advisories: vec![],
                warnings: vec!["GPU_PHYSICAL_BINDING_UNKNOWN".into()],
                coverage: EvidenceCoverage {
                    cpu: Coverage::Verified,
                    boot: Coverage::Verified,
                    accelerator: Coverage::Verified,
                    attachment: Coverage::Unknown,
                },
                profile_digest: trust.approved_profile,
                findings_digest: [13; 32],
                previous: None,
                admission: from,
            };
            let c = ResultClaims {
                id: ctx.challenge_id,
                revocation_generation: 5,
                issued_at_ms: issued,
                not_after_ms: expires,
                evidence_digest: ctx.nonce,
                assessment_digest: a.digest().unwrap(),
            };
            let signature = signer.sign(&c.signing_input(ctx).unwrap()).to_bytes();
            let current = CurrentResult {
                id: c.id,
                revocation_generation: 5,
                deadline_ms: expires,
            };
            (a, c, signature, current)
        };
        let (pa, pc, ps, mut status) = sign(&parent, None, 1000, 5000);
        let attempt = |ctx: &Context, previous, end, status: &CurrentResult| {
            let (a, c, s, now) = sign(ctx, Some(previous), 1050, end);
            let admission = LiveGrant {
                context: &parent,
                current: status,
                receipt: Receipt {
                    claims: &pc,
                    assessment: &pa,
                    signature: &ps,
                },
            };
            let serving = LiveGrant {
                context: ctx,
                current: &now,
                receipt: Receipt {
                    claims: &c,
                    assessment: &a,
                    signature: &s,
                },
            };
            trust.verify_session(&scope, client_dh, &admission, &serving, 1200)
        };
        let grant = attempt(&child, pc.id, 3000, &status).unwrap();
        assert!(attempt(&child, [19; 16], 3000, &status).is_err());
        assert!(attempt(&child, pc.id, 5001, &status).is_err());
        let mut forged = child.clone();
        forged.deployment_revision += 1;
        assert!(attempt(&forged, pc.id, 3000, &status).is_err());
        forged = child.clone();
        forged.channel_digest = [23; 32];
        assert!(attempt(&forged, pc.id, 3000, &status).is_err());
        status.revocation_generation += 1;
        assert!(attempt(&child, pc.id, 3000, &status).is_err());
        h.bind(scope, &grant, 1200).unwrap();
    }
}
