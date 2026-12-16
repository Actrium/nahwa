//! Connect live identity proofs to Loran's temporal ledger. No credential
//! bytes, raw attestation report or model input are emitted to logs.
use super::*;
use crate::assessment::{Inputs, Pins};
use actr_protocol::verifier::compute::{context::Context as Transcript, proofs::CurrentResult};
use nahwa_attestation::{
    authorization::{LiveGrant, Trust},
    channel::{ClientHandshake, SessionScope, VerifiedSession},
    multiplex::MultiplexChannel,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub(super) struct Auth<'a> {
    pub boot: &'a Boot,
    pub relay: Arc<Relay>,
    pub launch: Launch,
    pub registry: Registration,
}
async fn identity(relay: &Relay, front: bool) -> Result<Value> {
    let mut socket = relay.connect().await?;
    let mut reply = Vec::new();
    timeout(Duration::from_secs(if front { 119 } else { 10 }), async {
        let op = if front { "front-identity" } else { "identity" };
        socket
            .write_all(format!("{}\n", json!({"op":op})).as_bytes())
            .await?;
        BufReader::new(socket)
            .take(131072)
            .read_until(b'\n', &mut reply)
            .await
    })
    .await
    .context("identity timeout")??;
    ensure!(reply.last() == Some(&b'\n'), "incomplete identity response");
    actr_protocol::signed_json::parse(&reply).context("invalid identity")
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
        };
        launch.digest(d).map_err(anyhow::Error::msg)?;
        let service = identity(&relay, false).await?;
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
    pub(super) async fn viewer(&self) -> Result<()> {
        let f = identity(&self.relay, true).await?;
        let id =
            actr_protocol::verifier::canonical_actr_id(f["id"].as_str().context("missing viewer")?)
                .map_err(anyhow::Error::msg)?;
        ensure!(
            f["target"] == self.launch.actor
                && f["id"] != self.launch.actor
                && id.realm == self.boot.deployment.realm
                && f["credential"].as_str().is_some_and(|s| !s.is_empty()),
            "wrong Front identity"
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
        origin: assessment::Origin<'_>,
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
        remote: Option<assessment::PeerProof>,
    ) -> Result<(Grant, VerifiedSession)> {
        let origin = match (
            self.boot.spec.front_mode.as_str(),
            self.boot.peer.as_ref(),
            remote,
        ) {
            ("co-located", Some(key), None) => assessment::Origin::Local(dh, key),
            ("external", None, Some(proof)) => assessment::Origin::Remote(proof),
            _ => anyhow::bail!("unapproved session signer"),
        };
        let grant = self.request(guest, origin, previous).await?;
        self.current(parent).await?;
        let checked = self.verify(parent, &grant, dh)?;
        guest.serve(&grant.ticket).await?;
        self.current(&grant).await?;
        Ok((grant, checked))
    }
    pub(super) async fn open(
        &self,
        guest: &mut Guest,
        parent: &Grant,
    ) -> Result<(Grant, Arc<RelayTransport>)> {
        ensure!(
            self.boot.spec.front_mode == "co-located",
            "local Front disabled"
        );
        let handshake = ClientHandshake::new()?;
        let (grant, verified) = self
            .session(guest, parent, handshake.public_key(), None, None)
            .await?;
        let channel = MultiplexChannel::bind(handshake, self.scope(), &verified, now_ms())?;
        let t = RelayTransport::new(self.relay.clone(), vec![channel])?;
        Ok((grant, Arc::new(t)))
    }
    pub(super) async fn close(&self, guest: &mut Guest, grant: &Grant) -> Result<()> {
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
