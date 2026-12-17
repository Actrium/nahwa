//! The Service accepts only Hyper-authenticated RPCs on live verified channels.
use crate::{
    Stage, discovery,
    inputs::{check_config, load},
};
use actr_framework::{Bytes, Context as ActrContext, MessageDispatcher, Workload};
use actr_hyper::{
    ActrRef, Node,
    issuer_client::RealmClientKey,
    oci::{ExternalGuest, exact_acl},
};
use actr_protocol::{
    ActrError, ActrResult, ReplyMode, RpcEnvelope,
    app_profile::AppProfile,
    verifier::{decode_digest, hash_bytes},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::{collections::BTreeSet, fs, os::unix::fs::MetadataExt, path::Path, sync::Arc};
use tokio::sync::Mutex;

type Shared = Arc<Mutex<Option<ExternalGuest>>>;
type Routes = BTreeSet<String>;

struct Actor {
    relay: Shared,
    routes: Routes,
}

pub(super) struct Registration {
    pub actor: ActrRef,
    pub profile: u64,
    pub hardware_profile: [u8; 32],
    pub deployment_digest: [u8; 32],
    pub instance: uuid::Uuid,
    pub model: [u8; 32],
    pub archive: [u8; 32],
    pub capabilities: Vec<String>,
}

struct Dispatch;

#[async_trait]
impl Workload for Actor {
    type Dispatcher = Dispatch;
    async fn on_start<C: ActrContext>(&self, _: &C) -> ActrResult<()> {
        Ok(())
    }
    async fn on_stop<C: ActrContext>(&self, _: &C) -> ActrResult<()> {
        Ok(())
    }
}

fn approved_routes(value: &Value, proto: &[u8]) -> Result<Routes> {
    let entries = value.as_array().context("missing approved routes")?;
    let available =
        actr_service_compat::spec_builder::validate_oci_rpc_routes(std::str::from_utf8(proto)?)?;
    ensure!(
        !entries.is_empty() && entries.len() <= available.len(),
        "invalid route count"
    );
    let mut routes = BTreeSet::new();
    for entry in entries {
        let route = entry.as_str().context("malformed approved route")?;
        ensure!(
            available.contains(route) && routes.insert(route.to_owned()),
            "undeclared or duplicate route"
        );
    }
    Ok(routes)
}

#[async_trait]
impl MessageDispatcher for Dispatch {
    type Workload = Actor;
    fn reply_mode_for_route(_: &str) -> ReplyMode {
        ReplyMode::Return
    }
    async fn dispatch<C: ActrContext>(
        service: &Actor,
        env: RpcEnvelope,
        ctx: &C,
    ) -> ActrResult<Bytes> {
        if !service.routes.contains(&env.route_key) {
            return Err(ActrError::UnknownRoute(env.route_key));
        }
        // Only a short IPC request/reply occupies this lock. The Guest
        // owns concurrent generation and the engine's batching strategy.
        let mut lock = service.relay.lock().await;
        let mut guest = lock
            .take()
            .ok_or_else(|| ActrError::Unavailable("Guest unavailable".into()))?;
        let reply = guest.dispatch_authenticated(env, ctx).await;
        // A cancelled dispatch never returns the stream to the transport.
        // ExternalGuest retires itself on malformed replies or I/O errors.
        *lock = Some(guest);
        reply.map(Bytes::from)
    }
}

pub(super) async fn register(input: &Path, dir: &Path, relay: Shared) -> Result<Registration> {
    let meta = actr_protocol::signed_json::parse(&load(input, "deployment.json", 65536)?)?;
    let fields = [
        "format",
        "audience",
        "realm",
        "instance",
        "deployment_digest",
        "issuer",
        "signaling",
        "open_join",
        "profile_sequence",
        "routes",
        "model_index",
        "package",
        "profile_sha256",
        "hardware_profile",
    ];
    ensure!(
        meta["format"] == "nahwa.managed-service/3"
            && meta.as_object().is_some_and(|obj| obj.len() == fields.len()
                && fields.iter().all(|name| obj.contains_key(*name)))
            && meta["package"]
                .as_object()
                .is_some_and(|package| package.len() == 1 && package.contains_key("service")),
        "unexpected managed profile"
    );
    let pin = |name: &str| -> Result<[u8; 32]> {
        decode_digest(meta[name].as_str().context("missing pin")?)
            .filter(|d| *d != [0; 32])
            .context("invalid pin")
    };
    let hardware_profile = pin("hardware_profile")?;
    let deployment_digest = pin("deployment_digest")?;
    let instance: uuid::Uuid = serde_json::from_value(meta["instance"].clone())?;
    ensure!(!instance.is_nil(), "invalid launch instance");
    let domain = meta["audience"]
        .as_str()
        .context("missing approved audience")?;
    let realm = meta["realm"].as_str().context("missing managed Realm")?;
    let endpoint = meta["issuer"].as_str().context("missing issuer")?;
    discovery::endpoint(endpoint, "https", domain)?;
    let signaling = meta["signaling"].as_str().context("missing signaling")?;
    discovery::endpoint(signaling, "wss", domain)?;
    let bytes = load(
        input,
        "profile.json",
        actr_protocol::app_profile::MAX_APP_PROFILE_BYTES,
    )?;
    ensure!(
        meta["profile_sha256"] == hex::encode(actr_protocol::verifier::hash_bytes(&bytes))
            && meta["open_join"] == false,
        "unapproved application profile"
    );
    let profile = tokio::time::timeout(
        std::time::Duration::from_secs(40),
        actr_hyper::discovery::verified_profile(realm, domain, &bytes),
    )
    .await
    .context(Stage("profile discovery timeout"))?
    .context(Stage("profile discovery"))?;
    let raw = load(input, "manifest.toml", 1 << 20)?;
    let sig = load(input, "manifest.sig", 64)?;
    let proto = load(input, "contract.proto", 1 << 20)?;
    let selection = profile.selection.as_ref().context("missing selection")?;
    selection.check().map_err(anyhow::Error::msg)?;
    let (pkg, front) = selection.selected().map_err(anyhow::Error::msg)?;
    // The client type comes from the authenticated Realm Profile. No local
    // metadata field may introduce a caller or widen the same-Realm ACL.
    let caller_type = front.r#type.as_str();
    ensure!(
        selection.packages.len() == 2
            && pkg.dependencies.is_empty()
            && front.local_path.is_none()
            && front
                .fixed_digest()
                .and_then(decode_digest)
                .is_some_and(|d| d != [0; 32])
            && front.dependencies.len() == 1
            && front.dependencies.get("service") == Some(&selection.primary_package)
            && !caller_type.contains('*')
            && front
                .actr_type()
                .map_err(anyhow::Error::msg)?
                .to_string_repr()
                == caller_type,
        "invalid protected Front binding"
    );
    let ty = pkg.actr_type().map_err(anyhow::Error::msg)?;
    let public: [u8; 32] = STANDARD
        .decode(
            meta["package"]["service"]["public_key"]
                .as_str()
                .context("missing service key")?,
        )?
        .try_into()
        .map_err(|_| anyhow::anyhow!("publisher key"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&public)?;
    ensure!(!key.is_weak(), "invalid service key");
    key.verify_strict(&raw, &ed25519_dalek::Signature::from_slice(&sig)?)?;
    let manifest = actr_pack::ActrPackageManifest::from_toml(std::str::from_utf8(&raw)?)?;
    manifest.validate()?;
    let contract = manifest.rpc_contract()?.context("no RPC contract")?;
    ensure!(
        manifest.files.iter().any(|entry| entry.path == contract
            && entry.role == "contract"
            && entry.size == proto.len() as u64
            && entry.sha256 == hex::encode(hash_bytes(&proto))),
        "unverified RPC contract"
    );
    let routes = approved_routes(&meta["routes"], &proto)?;
    let index = meta["model_index"]
        .as_str()
        .context("missing model index")?;
    let mut indices = manifest.files.iter().filter(|entry| entry.path == index);
    let file = indices.next().context("unsigned model index")?;
    ensure!(
        file.role == "resource" && file.size > 0 && indices.next().is_none(),
        "invalid model index"
    );
    let model = decode_digest(&file.sha256).context("invalid model commitment")?;
    let archive = decode_digest(pkg.fixed_digest().context("unpinned service")?)
        .context("invalid service commitment")?;
    ensure!(model != [0; 32] && archive != [0; 32], "empty commitment");
    let capabilities = manifest.host.required_capabilities.clone();
    let id = actr_pack::compute_key_id(&public);
    use actr_protocol::app_profile::{AppStatus, MembershipMode};
    ensure!(
        profile.issuer.url == endpoint
            && profile.app.name == realm
            && profile.app.status == AppStatus::Active
            && profile.provider.id == domain
            && profile.policy.membership == MembershipMode::InviteOnly
            && meta["profile_sequence"] == profile.sequence
            && pkg.r#type == manifest.actr_type()
            && meta["package"]["service"]["actor_type"] == pkg.r#type
            && meta["package"]["service"]["sha256"]
                == pkg.fixed_digest().context("unpinned service")?
            && meta["package"]["service"]["key_id"] == id
            && manifest.signature.key_id == id,
        "unapproved profile or artifacts"
    );
    check_config(input, &public, fs::metadata(dir)?.uid())?;
    let client_key = credential(dir, &profile)?;
    let node = Node::from_config_file(input.join("actr.toml"))
        .await
        .context(Stage("service configuration"))?;
    {
        let config = node.runtime_config();
        ensure!(
            config.realm == realm
                && config.realm_client_key.is_none()
                && config.signaling_url.as_str() == signaling
                && config.issuer_endpoint == endpoint
                && config.visible_in_discovery
                && profile
                    .provider
                    .signaling
                    .iter()
                    .any(|s| s.url == config.signaling_url.as_str())
                && exact_acl(config.acl.as_ref(), &config.realm, caller_type),
            "invalid protected Service endpoints or caller ACL"
        );
    }
    let node = node
        .with_actr_type(ty)
        .link(Actor { relay, routes })
        .await?
        .with_detached_oci_runtime(raw, sig, public, proto)
        .await
        .context(Stage("service metadata"))?
        .with_realm_client_key(client_key)?
        .with_actr_key_namespace("managed-runtime")?
        .register_managed(endpoint, false)
        .await
        .context(Stage("service registration"))?;
    let live = node.start().await.context(Stage("service startup"))?;
    let id = live.actr_id().to_string_repr();
    ensure!(live.actr_id().realm == realm, "wrong actor realm");
    write_id(dir, &id)?;
    Ok(Registration {
        actor: live,
        profile: profile.sequence,
        hardware_profile,
        deployment_digest,
        instance,
        archive,
        model,
        capabilities,
    })
}

fn credential(dir: &Path, profile: &AppProfile) -> Result<RealmClientKey> {
    let key_path = std::path::PathBuf::from(
        std::env::var_os("CREDENTIALS_DIRECTORY").context("credentials missing")?,
    )
    .join("realm-client.json");
    // systemd presents LoadCredential files on a private, read-only mount.
    // Parse the issued key in memory without making a second on-disk copy.
    let owner = fs::metadata(dir)?;
    let md = fs::symlink_metadata(&key_path)?;
    // systemd may grant a named user access with a POSIX ACL. In that
    // case the group bits encode the ACL mask and the owner stays root.
    let credentials = key_path.parent().context("credential directory")?;
    let root_mount = credentials.parent() == Some(Path::new("/run/credentials"))
        && fs::canonicalize(credentials)? == credentials
        && md.uid() == 0
        && md.gid() == 0;
    ensure!(
        md.is_file()
            && md.nlink() == 1
            && (1..=8192).contains(&md.len())
            && md.mode() & 0o037 == 0
            && (root_mount
                || (md.uid() == owner.uid()
                    && (md.mode() & 0o040 == 0 || md.gid() == owner.gid()))),
        "unexpected credential permissions"
    );
    let (file, secret) = actr_protocol::realm_membership::RealmClientKeyFile::parse(
        &fs::read_to_string(&key_path)?,
    )?;
    ensure!(
        file.realm == profile.app.name
            && file.issuer == profile.issuer.url
            && file.provider_id == profile.provider.id,
        "wrong managed credential"
    );
    Ok(RealmClientKey::new(file.realm, file.provider_id, secret))
}

fn write_id(dir: &Path, id: &str) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("managed-id"))?;
    file.write_all(id.as_bytes())?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_unique_declared_routes_survive() -> Result<()> {
        let proto=br#"syntax="proto3";package fixture.v1;message Request{} service Example {rpc One(Request) returns (Request);rpc Two(Request) returns (Request);}"#;
        let approved = approved_routes(&json!(["fixture.v1.Example.Two"]), proto)?;
        assert!(approved.contains("fixture.v1.Example.Two"));
        assert!(!approved.contains("fixture.v1.Example.One"));
        for bad in [
            json!([]),
            json!(["Two"]),
            json!(["fixture.v1.Example.Missing"]),
            json!(["fixture.v1.Example.One", "fixture.v1.Example.One"]),
            json!([null]),
            json!(null),
        ] {
            assert!(approved_routes(&bad, proto).is_err());
        }
        Ok(())
    }
}
