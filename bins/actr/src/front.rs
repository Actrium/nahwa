//! The Front has its own member proof, Actr key, Runtime and peer connection.
//! The controller supplies only opaque inner RPC frames, never caller identities.
use super::managed;
use actr_hyper::{ActrRef, Node, WorkloadPackage};
use actr_protocol::{
    AIdCredential, ActrError, ActrId, IdentityClaims, MemberRole,
    app_profile::AppProfile,
    prost::Message,
    verifier::{hash_bytes, now_ms},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::OnceLock,
    time::Duration,
};
use tokio::time::{sleep, timeout};

const MAX_FRONT: usize = 16 << 20;

pub(super) fn load(input: &Path, name: &str, limit: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(input.join(name))?;
    let md = file.metadata()?;
    ensure!(
        md.is_file()
            && md.uid() == 0
            && md.mode() & 0o022 == 0
            && md.nlink() == 1
            && (1..=limit as u64).contains(&md.len()),
        "unsafe deployment input"
    );
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 == md.len(), "changed deployment input");
    Ok(data)
}

pub(super) fn check_config(input: &Path, key: &[u8; 32], uid: u32, colocated: bool) -> Result<()> {
    let cfg = |name| -> Result<toml::Value> {
        Ok(toml::from_str(std::str::from_utf8(&load(
            input, name, 65536,
        )?)?)?)
    };
    let service = cfg("actr.toml")?;
    let front = colocated.then(|| cfg("front.toml")).transpose()?;
    let state = |doc: &toml::Value| -> Result<std::path::PathBuf> {
        let root = doc
            .get("hyper")
            .and_then(|v| v.get("data_dir"))
            .and_then(|v| v.as_str())
            .context("missing Runtime state")?;
        let root = Path::new(root);
        let md = root.symlink_metadata()?;
        ensure!(
            root.is_absolute()
                && root.canonicalize()? == root
                && md.is_dir()
                && md.uid() == uid
                && md.mode() & 0o7777 == 0o700,
            "unsafe Runtime state"
        );
        Ok(root.to_owned())
    };
    let base = state(&service)?;
    if let Some(doc) = &front {
        ensure!(
            state(doc)? == base.join("front"),
            "Front state must be separate"
        );
    }
    for doc in std::iter::once(&service).chain(front.as_ref()) {
        let root = state(doc)?;
        let hyper = doc.get("hyper").context("missing runtime config")?;
        let trust = hyper.get("trust").context("missing Front trust")?;
        ensure!(
            trust.get("kind").and_then(|v| v.as_str()) == Some("static")
                && trust.get("pubkey_b64").and_then(|v| v.as_str())
                    == Some(STANDARD.encode(key).as_str())
                && trust.get("pubkey_file").is_none()
                && doc.get("trust").is_none()
                && hyper
                    .get("storage_root")
                    .and_then(|v| v.as_str())
                    .map(Path::new)
                    == Some(root.join("storage").as_path()),
            "unapproved runtime configuration"
        );
    }
    Ok(())
}

fn verify_archive(bytes: &[u8], digest: &str, key: &[u8; 32], front: &str) -> Result<()> {
    ensure!(
        hex::encode(hash_bytes(bytes)) == digest,
        "wrong signed Front digest"
    );
    let trusted = VerifyingKey::from_bytes(key)?;
    ensure!(!trusted.is_weak(), "weak Front publisher");
    let verified = actr_pack::verify_actr_package(bytes, &trusted)?;
    let m = verified.manifest;
    ensure!(
        m.actr_type() == front
            && m.signature.key_id == actr_pack::compute_key_id(key)
            && m.workload.profile == "keel.guest/1"
            && m.workload.entry == "workload/guest.js",
        "unapproved signed Front"
    );
    Ok(())
}

fn check_viewer(
    profile: &AppProfile,
    id: &ActrId,
    client: &str,
    credential: &AIdCredential,
) -> Result<u64> {
    let issuer = profile
        .issuer_key(credential.key_id)
        .context("unknown Front issuer")?;
    ensure!(
        issuer.status == actr_protocol::KeyStatus::Active,
        "inactive issuer"
    );
    let key: [u8; 32] = STANDARD
        .decode(&issuer.public_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid issuer key length"))?;
    let issuer = VerifyingKey::from_bytes(&key)?;
    ensure!(!issuer.is_weak(), "weak issuer key");
    issuer.verify_strict(
        &credential.claims,
        &Signature::from_slice(&credential.signature)?,
    )?;
    let c = IdentityClaims::decode(credential.claims.clone())?;
    let selection = profile
        .selection
        .as_ref()
        .context("missing signed selection")?;
    let (_, entry) = selection.selected().map_err(anyhow::Error::msg)?;
    let expiry = c.expires_at.saturating_mul(1000);
    ensure!(
        c.encode_to_vec() == credential.claims.as_ref()
            && c.protocol_version == 1
            && c.actr_id == id.to_string_repr()
            && c.realm == id.realm
            && c.issuer == profile.app.name
            && c.realm == profile.app.name
            && c.provider == profile.provider.id
            && c.audience == "actr.signaling"
            && c.role == MemberRole::Viewer as i32
            && !c.member.is_empty()
            && c.client_key == client
            && c.actr_type.to_string_repr() == entry.r#type
            && c.actr_public_key
                .as_deref()
                .and_then(|k| <[u8; 32]>::try_from(k).ok())
                .is_some_and(|k| VerifyingKey::from_bytes(&k).is_ok_and(|v| !v.is_weak()))
            && expiry > now_ms(),
        "unexpected or expired Viewer credential"
    );
    Ok(expiry)
}

struct Running(ActrRef);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

pub(super) struct Front {
    node: Running,
    id: ActrId,
    service: ActrId,
    profile: AppProfile,
    client: String,
}

impl Front {
    pub(super) async fn connect(
        input: &Path,
        dir: &Path,
        service: ActrId,
        profile: AppProfile,
        key: [u8; 32],
        service_key: &str,
        bound: &OnceLock<ActrId>,
    ) -> Result<Self> {
        let (primary, entry) = profile
            .selection
            .as_ref()
            .context("missing package selection")?
            .selected()
            .map_err(anyhow::Error::msg)?;
        ensure!(service.realm == profile.app.name, "unexpected application");
        let ty = primary.actr_type().map_err(anyhow::Error::msg)?;
        let bytes = load(input, "front.actr", MAX_FRONT)?;
        verify_archive(
            &bytes,
            entry.fixed_digest().context("unpinned Front")?,
            &key,
            &entry.r#type,
        )?;

        let viewer = managed::credential(dir, "front-client.json", &profile)?;
        let client = viewer.key_id();
        ensure!(
            client != service_key,
            "Front cannot use the Service membership key"
        );
        let node = Node::from_config_file(input.join("front.toml")).await?;
        let config = node.runtime_config();
        ensure!(
            config.realm == profile.app.name
                && crate::discovery::endpoint(
                    config.signaling_url.as_str(),
                    "wss",
                    &profile.provider.id
                )
                .is_ok()
                && config.issuer_endpoint == profile.issuer.url
                && profile
                    .provider
                    .signaling
                    .iter()
                    .any(|s| s.url == config.signaling_url.as_str())
                && !config.visible_in_discovery
                && config.realm_client_key.is_none()
                && managed::same_realm_acl(config, &primary.r#type),
            "Front endpoints or ACL mismatch"
        );
        let attached = node
            .attach_front(&WorkloadPackage::new(bytes), &ty)
            .await?
            .with_realm_client_key(viewer)?
            .with_actr_key_namespace("managed-front")?;
        let started = timeout(Duration::from_secs(45), async {
            Ok::<_, anyhow::Error>(
                attached
                    .register(&profile.issuer.url)
                    .await?
                    .start()
                    .await?,
            )
        })
        .await
        .context("Front registration deadline")??;
        let node = Running(started);
        let id = node.0.actr_id();
        ensure!(
            id != service && id.realm == service.realm,
            "invalid Front identity"
        );
        let credential = node
            .0
            .session_state()
            .context("missing Front session")?
            .credential()
            .await;
        check_viewer(&profile, &id, &client, &credential)?;
        let target = timeout(Duration::from_secs(45), async {
            loop {
                match node.0.discover_service(&ty).await {
                    Ok(target) => return Ok::<_, anyhow::Error>(target),
                    Err(
                        ActrError::NotFound(_) | ActrError::Unavailable(_) | ActrError::TimedOut,
                    ) => {
                        sleep(Duration::from_millis(400)).await;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        })
        .await
        .context("waiting for registered Service")??;
        ensure!(target == service, "wrong discovered Service");
        bound
            .set(id.clone())
            .map_err(|_| anyhow::anyhow!("Front already bound"))?;
        node.0.prepare_peer_rpc(&target, 20_000).await?;
        ensure!(
            node.0.actr_id() == id && !node.0.is_shutting_down(),
            "Front changed during connection"
        );
        managed::write_id(dir, "front-id", &id.to_string_repr())?;
        Ok(Self {
            node,
            id,
            service,
            profile,
            client,
        })
    }

    fn live(&self, actor: &ActrRef) -> Result<()> {
        ensure!(
            actor.actr_id() == self.service
                && !actor.is_shutting_down()
                && self.node.0.actr_id() == self.id
                && !self.node.0.is_shutting_down(),
            "Front or Service identity changed"
        );
        Ok(())
    }

    pub(super) async fn request(
        &self,
        actor: &ActrRef,
        value: &Value,
        routes: &managed::Routes,
    ) -> Result<Value> {
        self.live(actor)?;
        let credential = self
            .node
            .0
            .session_state()
            .context("missing Front session")?
            .credential()
            .await;
        let expires = check_viewer(&self.profile, &self.id, &self.client, &credential)?;
        let result = match value["op"].as_str() {
            Some("front-identity") => {
                json!({"id":self.id.to_string_repr(),"target":self.service.to_string_repr(),"credential":hex::encode(credential.encode_to_vec())})
            }
            Some("rpc") => managed::request(&self.node.0, &self.service, value, routes).await?,
            _ => bail!("unknown Front operation"),
        };
        self.live(actor)?;
        ensure!(now_ms() < expires, "Front credential expired");
        Ok(result)
    }

    pub(super) async fn stopped(&self) {
        self.node.0.wait_for_shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::{ActrType, app_profile::sign_document};
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn viewer_proof_pins_member_key_type_and_role() -> Result<()> {
        let mut seed = [0; 32];
        for half in seed.chunks_exact_mut(16) {
            half.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        }
        let signer = SigningKey::from_bytes(&seed);
        let id = ActrId::from_string_repr("1.test@provider.example")?;
        let ty = ActrType::from_string_repr("provider.example/frontend@1.0.0")?;
        let mut doc = json!({
            "schema":"actr.app/v1","sequence":1,
            "app":{"name":id.realm,"display_name":"Test","status":"active","application_template_id":"sample"},
            "issuer":{"url":"https://provider.example/issuer","keys":[{"id":"3","algorithm":"Ed25519","public_key":STANDARD.encode(signer.verifying_key().as_bytes()),"status":"active"}]},
            "provider":{"id":"provider.example","signaling":[],"ice":[]},
            "policy":{"membership":"invite-only"},"issued_at":"2026-01-01T00:00:00Z",
            "primary_package":"service","front_package":"front",
            "packages":{
                "service":{"type":"provider.example/service@1.0.0","href":"https://provider.example/service.actr","sha256":hex::encode([8;32])},
                "front":{"type":ty.to_string_repr(),"href":"https://provider.example/front.actr","sha256":hex::encode([9;32])}
            }
        });
        sign_document(&mut doc, "fixture", &signer);
        let profile: AppProfile = serde_json::from_value(doc)?;
        let mut claims = IdentityClaims {
            realm: id.realm.clone(),
            actr_id: id.to_string_repr(),
            expires_at: now_ms() / 1000 + 60,
            protocol_version: 1,
            issuer: id.realm.clone(),
            provider: profile.provider.id.clone(),
            audience: "actr.signaling".into(),
            actr_type: ty,
            member: "viewer".into(),
            client_key: "client".into(),
            role: MemberRole::Viewer as i32,
            development: Some(true),
            actr_public_key: Some(signer.verifying_key().to_bytes().to_vec().into()),
        };
        let sign = |c: &IdentityClaims| {
            let raw = c.encode_to_vec();
            AIdCredential {
                key_id: 3,
                signature: signer.sign(&raw).to_bytes().to_vec().into(),
                claims: raw.into(),
            }
        };
        let mut proof = sign(&claims);
        check_viewer(&profile, &id, "client", &proof)?;
        assert!(check_viewer(&profile, &id, "other", &proof).is_err());
        proof.signature = Default::default();
        assert!(check_viewer(&profile, &id, "client", &proof).is_err());
        claims.role = MemberRole::Owner as i32;
        assert!(check_viewer(&profile, &id, "client", &sign(&claims)).is_err());
        claims.role = MemberRole::Viewer as i32;
        claims.actr_type.name = "service".into();
        assert!(check_viewer(&profile, &id, "client", &sign(&claims)).is_err());
        Ok(())
    }
}
