//! Connect live identity proofs to Loran's temporal ledger. No credential
//! bytes, raw attestation report or model input are emitted to logs.
use super::*;
use crate::assessment::{Inputs, Pins};
use actr_protocol::verifier::compute::{context::Context as Transcript, proofs::CurrentResult};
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

fn check_capabilities(reply: &Value) -> Result<()> {
    ensure!(
        reply == &json!({"measured_rpc":true}),
        "Hyper runtime does not report supported confidential capabilities"
    );
    Ok(())
}

pub(super) async fn fence(relay: &Relay) -> Result<()> {
    ensure!(
        control_request(relay, &json!({"op":"fence"})).await? == json!({"ok":true}),
        "Hyper rejected fencing"
    );
    Ok(())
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
        // Wait for the managed relay control loop to come online after its
        // Guest IPC handshake completes before checking capabilities.
        let capabilities = timeout(Duration::from_secs(30), async {
            loop {
                match control_request(&relay, &json!({"op":"capabilities"})).await {
                    Ok(reply) => break Ok::<_, anyhow::Error>(reply),
                    Err(_) => {
                        boot.check()?;
                        slot.check()?;
                        relay.live()?;
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        })
        .await
        .context("Hyper control capabilities timed out")??;
        check_capabilities(&capabilities)?;
        // Registration must not fall back to an identity without fresh
        // verifier state. Runtime admission is still independently required.
        let service = timeout(Duration::from_secs(120), async {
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
        .context("fresh Hyper verification timed out")??;
        ensure!(service["id"] == launch.actor, "different managed identity");
        let payload = json!({"launch":launch,"credential":service["credential"]});
        let mut attempt = 0u32;
        let reply = loop {
            match boot.client.call("registration", payload.clone()).await {
                Ok(reply) => break reply,
                Err(err) if crate::authority::is_transient_verifier_error(&err) && attempt < 4 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                    boot.check()?;
                    slot.check()?;
                    relay.live()?;
                }
                Err(err) => return Err(err),
            }
        };
        let registry = serde_json::from_value(reply)?;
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
    pub(super) fn context(&self, g: &Grant) -> Result<Transcript> {
        g.challenge
            .context(&self.boot.deployment, &self.launch, &self.registry)
            .map_err(anyhow::Error::msg)
    }
    pub(super) async fn current(&self, g: &Grant) -> Result<()> {
        let mut attempt = 0u32;
        let reply = loop {
            match self.boot.client.call("current", subject(g)).await {
                Ok(reply) => break reply,
                Err(err) if crate::authority::is_transient_verifier_error(&err) && attempt < 4 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                    self.boot.check()?;
                    self.relay.live()?;
                }
                Err(err) => return Err(err),
            }
        };
        let live: CurrentResult = serde_json::from_value(reply)?;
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
    async fn request(&self, guest: &mut Guest) -> Result<Grant> {
        self.boot.check()?;
        let grant = assessment::request(self.inputs()?, guest, &self.relay).await?;
        self.boot.check()?;
        Ok(grant)
    }
    pub(super) async fn admission(&self, guest: &mut Guest, view: &Volume) -> Result<Grant> {
        let grant = self.request(guest).await?;
        ensure!(
            grant.assessment.admission.is_none(),
            "unexpected parent grant"
        );
        guest.admit(&grant.ticket).await?;
        self.current(&grant).await?;
        self.authorize_relay(&grant).await?;
        view.authorize()?;
        eprintln!(
            "{}",
            json!({"event":"admission","policy":grant.assessment.policy_version,
            "decision":grant.assessment.permission,"tcb":grant.assessment.tcb,"attachment":grant.assessment.coverage.attachment,
            "advisories":grant.assessment.advisories,"warnings":grant.assessment.warnings,
            "renewed":false,"boot_events":grant.ticket["claims"]["events"]})
        );
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_measured_rpc_protocol_is_accepted() {
        assert!(check_capabilities(&json!({"measured_rpc":true})).is_ok());
        for reply in [
            json!({}),
            json!({"measured_rpc":false}),
            json!({"measured_rpc":"true"}),
            json!({"measured_rpc":true,"legacy":true}),
        ] {
            assert!(check_capabilities(&reply).is_err());
        }
    }
}
