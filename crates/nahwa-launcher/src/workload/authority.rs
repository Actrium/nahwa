//! Connect live identity proofs to Loran's temporal ledger. No credential
//! bytes, raw attestation report or model input are emitted to logs.
use super::*;
use crate::assessment::{Inputs, Pins};
use actr_protocol::verifier::compute::{context::Context as Transcript, proofs::CurrentResult};
use nahwa_attestation::{
    authorization::{LiveGrant, Trust},
    channel::{SessionScope, VerifiedSession},
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub(super) struct Auth<'a> {
    pub boot: &'a Boot,
    pub relay: Arc<Relay>,
    pub launch: Launch,
    pub registry: Registration,
}
async fn control_request(relay: &Relay, request: &Value) -> Result<Value> {
    let mut socket = relay.connect().await?;
    let mut reply = Vec::new();
    let mut raw = serde_json::to_vec(request)?;
    raw.push(b'\n');
    ensure!(raw.len() <= 131072, "oversized control request");
    timeout(Duration::from_secs(10), async {
        socket.write_all(&raw).await?;
        BufReader::new(socket)
            .take(131072)
            .read_until(b'\n', &mut reply)
            .await
    })
    .await
    .context("control request timeout")??;
    ensure!(reply.last() == Some(&b'\n'), "incomplete control response");
    actr_protocol::signed_json::parse(&reply).context("invalid control response")
}
pub(super) fn subject(g: &Grant) -> Value {
    json!({"instance":g.ticket["claims"]["instance"],"challenge":g.challenge,"id":g.claims.id})
}
impl<'a> Auth<'a> {
    pub(super) async fn register(
        boot: &'a Boot,
        guest: &Guest,
        relay: Arc<Relay>,
        slot: &Slot,
        config: [u8; 32],
        closed_network_syd_policy: [u8; 32],
        guest_log_capture: bool,
    ) -> Result<Self> {
        let d = &boot.deployment;
        let launch = Launch {
            actor: relay.actor_id().to_string(),
            operation: boot.operation,
            revision: boot.revision,
            generation: slot.generation(),
            instance: boot.instance,
            deployment: d.digest().map_err(anyhow::Error::msg)?,
            inventory: boot.inventory.digest(),
            entry: d.guest,
            applied_config: config,
            guest_sign: guest.sign(),
            guest_dh: guest.dh(),
            sandbox: "syd-oci/1".into(),
            closed_network_syd_policy: Some(closed_network_syd_policy),
            guest_log_capture: Some(guest_log_capture),
        };
        launch.digest(d).map_err(anyhow::Error::msg)?;
        // Reporting is separate from admission. A fresh verified report enables
        // Discovery assurance, while the compute verifier can still admit the
        // verified public workload on its independently authenticated identity.
        let service = match timeout(Duration::from_secs(8), async {
            loop {
                let identity = control_request(&relay, &json!({"op":"identity"})).await?;
                if identity != json!({"pending":true}) {
                    break Ok::<_, anyhow::Error>(identity);
                }
                boot.check()?;
                slot.check()?;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        })
        .await
        {
            Ok(identity) => identity?,
            Err(_) => control_request(&relay, &json!({"op":"identity_without_report"})).await?,
        };
        ensure!(service["id"] == launch.actor, "different managed identity");
        let payload = json!({"launch":launch,"credential":service["credential"]});
        let registry = serde_json::from_value(boot.client.call("registration", payload).await?)?;
        Ok(Self {
            boot,
            relay,
            launch,
            registry,
        })
    }
    pub(super) fn inputs(&self) -> Result<Inputs<'_>> {
        let b = self.boot;
        let i = &b.inventory;
        Ok(Inputs {
            client: &b.client,
            deployment: &b.deployment,
            launch: &self.launch,
            registration: &self.registry,
            root: &b.root,
            pins: Pins {
                collector: i.tool("nahwa-collector")?,
                nvattest: hex_bytes(&i.nvat)?,
                libnvat: hex_bytes(&i.nvat_library)?,
            },
        })
    }
    async fn authorize_relay(&self, grant: &Grant) -> Result<()> {
        let request = json!({"op":"authorize","claims":grant.claims,"assessment":grant.assessment,
            "signature":grant.signature,"current":grant.current});
        ensure!(
            control_request(&self.relay, &request).await? == json!({"ok":true}),
            "relay rejected authorization"
        );
        Ok(())
    }
    pub(super) async fn fence_session(&self, grant: &Grant) -> Result<()> {
        let request = json!({"op":"revoke","channel":hex::encode(self.context(grant)?.channel_digest),
            "id":hex::encode(grant.claims.id)});
        ensure!(
            control_request(&self.relay, &request).await? == json!({"ok":true}),
            "relay rejected revocation"
        );
        Ok(())
    }
    pub(super) fn context(&self, g: &Grant) -> Result<Transcript> {
        g.challenge
            .context(&self.boot.deployment, &self.launch, &self.registry)
            .map_err(anyhow::Error::msg)
    }
    pub(super) async fn current(&self, g: &Grant) -> Result<()> {
        let live: CurrentResult =
            serde_json::from_value(self.boot.client.call("current", subject(g)).await?)?;
        let sig = g.signature_bytes().map_err(anyhow::Error::msg)?;
        g.receipt(&sig)
            .verify_default(
                &self.context(g)?,
                &live,
                self.boot.deployment.hardware_profile,
                &self.boot.verifier,
                now_ms(),
            )
            .map_err(anyhow::Error::msg)
    }
    pub(super) async fn ready(&self, g: &Grant) -> Result<()> {
        ensure!(
            self.boot.client.call("ready", subject(g)).await?["ok"] == true,
            "Loran refused model readiness"
        );
        self.current(g).await
    }
    async fn request(
        &self,
        guest: &mut Guest,
        origin: assessment::Origin,
        previous: Option<&Grant>,
    ) -> Result<Grant> {
        self.boot.check()?;
        let grant = assessment::request(self.inputs()?, guest, &self.relay, origin).await?;
        ensure!(
            grant.assessment.previous == previous.map(|g| g.claims.id)
                && previous.is_none_or(|prior| prior.claims.not_after_ms
                    < grant.claims.not_after_ms
                    && prior.claims.issued_at_ms < grant.claims.issued_at_ms
                    && prior.claims.not_after_ms > now_ms()),
            "broken renewal chain"
        );
        self.boot.check()?;
        Ok(grant)
    }
    pub(super) async fn admission(
        &self,
        guest: &mut Guest,
        view: &Volume,
        previous: Option<&Grant>,
    ) -> Result<Grant> {
        let grant = self
            .request(guest, assessment::Origin::Runtime, previous)
            .await?;
        ensure!(
            grant.assessment.admission.is_none(),
            "unexpected parent grant"
        );
        guest.admit(&grant.ticket).await?;
        self.current(&grant).await?;
        self.authorize_relay(&grant).await?;
        view.authorize(grant.claims.not_after_ms)?;
        eprintln!(
            "{}",
            json!({"event":"admission","policy":grant.assessment.policy_version,
            "decision":grant.assessment.permission,"tcb":grant.assessment.tcb,"attachment":grant.assessment.coverage.attachment,
            "advisories":grant.assessment.advisories,"warnings":grant.assessment.warnings,
            "renewed":previous.is_some(),"boot_events":grant.ticket["claims"]["events"]})
        );
        Ok(grant)
    }
    fn scope(&self) -> SessionScope {
        let d = &self.boot.deployment;
        let l = &self.launch;
        SessionScope {
            instance: l.instance.to_string(),
            subject: l.actor.clone(),
            generation: l.generation,
            state: self.registry.state,
            policy: self.registry.policy,
            model: d.model,
            archive: d.archive,
            guest_sign: l.guest_sign,
            guest_dh: l.guest_dh,
            client_sign: d.peer,
        }
    }
    pub(super) fn verify(
        &self,
        runtime: &Grant,
        g: &Grant,
        dh: [u8; 32],
    ) -> Result<VerifiedSession> {
        let a = self.context(runtime)?;
        let s = self.context(g)?;
        let ra = runtime.signature_bytes().map_err(anyhow::Error::msg)?;
        let rs = g.signature_bytes().map_err(anyhow::Error::msg)?;
        Trust {
            verifier: &self.boot.verifier,
            approved_profile: self.boot.deployment.hardware_profile,
            admission_audience: "runtime-verifier",
            session_audience: "session-peer",
        }
        .verify_session(
            &self.scope(),
            dh,
            &LiveGrant {
                context: &a,
                current: &runtime.current,
                receipt: runtime.receipt(&ra),
            },
            &LiveGrant {
                context: &s,
                current: &g.current,
                receipt: g.receipt(&rs),
            },
            now_ms(),
        )
    }
    pub(super) async fn session(
        &self,
        guest: &mut Guest,
        parent: &Grant,
        dh: [u8; 32],
        previous: Option<&Grant>,
        proof: assessment::PeerProof,
    ) -> Result<Grant> {
        let grant = self
            .request(guest, assessment::Origin::Remote(proof), previous)
            .await?;
        self.current(parent).await?;
        self.verify(parent, &grant, dh)?;
        guest.serve(&grant.ticket).await?;
        self.current(&grant).await?;
        self.authorize_relay(&grant).await?;
        Ok(grant)
    }
    pub(super) async fn close(&self, guest: &mut Guest, grant: &Grant) -> Result<()> {
        self.fence_session(grant).await?;
        ensure!(
            self.boot
                .client
                .call("revoke-session", subject(grant))
                .await?["ok"]
                == true,
            "missing session revocation"
        );
        guest
            .revoke_session(self.context(grant)?.channel_digest, grant.claims.id)
            .await?;
        ensure!(
            self.current(grant).await.is_err(),
            "revocation did not fence grant"
        );
        Ok(())
    }
}
