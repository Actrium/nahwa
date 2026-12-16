//! The managed actor accepts only encrypted RPCs from the registered Front.
use crate::{
    Stage, discovery,
    front::{check_config, load},
};
use actr_framework::{Bytes, Context as ActrContext, MessageDispatcher, Workload};
use actr_hyper::{ActrRef, Dest, Node, issuer_client::RealmClientKey, oci::ExternalGuest};
use actr_protocol::{
    ActrError, ActrId, ActrResult, PayloadType, ReplyMode, RpcEnvelope,
    app_profile::AppProfile,
    verifier::{decode_digest, hash_bytes},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, OnceLock},
};
use tokio::sync::Mutex;

type Shared = Arc<Mutex<Option<ExternalGuest>>>;
pub(super) type Routes = Arc<BTreeSet<String>>;

/// A local test Front requires its own enrolled Viewer. In external mode
/// the runtime authenticates each incoming peer against the exact type ACL.
#[derive(Clone)]
pub(super) enum Access {
    External,
    CoLocated(Arc<OnceLock<ActrId>>),
}

impl Access {
    fn from_metadata(value: &Value) -> Result<Self> {
        match value.as_str() {
            Some("external") => Ok(Self::External),
            Some("co-located") => Ok(Self::CoLocated(Arc::new(OnceLock::new()))),
            _ => anyhow::bail!("invalid Front mode"),
        }
    }

    fn caller(&self, service: &ActrId, caller: Option<&ActrId>) -> ActrResult<ActrId> {
        let denied = || ActrError::PermissionDenied("unauthorized Front".into());
        let peer = caller
            .filter(|id| id.realm == service.realm && *id != service)
            .ok_or_else(denied)?;
        if let Self::CoLocated(bound) = self
            && bound.get() != Some(peer)
        {
            return Err(denied());
        }
        Ok(peer.clone())
    }
}

struct Actor {
    relay: Shared,
    access: Access,
    routes: Routes,
}

pub(super) struct Registration {
    pub actor: ActrRef,
    pub profile: AppProfile,
    pub publisher: [u8; 32],
    pub service_key: String,
    pub model: [u8; 32],
    pub archive: [u8; 32],
    pub routes: Routes,
    pub access: Access,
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
    Ok(Arc::new(routes))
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
        let caller = service.access.caller(ctx.self_id(), ctx.caller_id())?;
        if !service.routes.contains(&env.route_key) {
            return Err(ActrError::UnknownRoute(env.route_key));
        }
        // Only a short IPC request/reply occupies this lock. The Guest
        // owns concurrent generation and the engine's batching strategy.
        let mut lock = service.relay.lock().await;
        let mut guest = lock
            .take()
            .ok_or_else(|| ActrError::Unavailable("Guest unavailable".into()))?;
        let reply = guest.dispatch(env, caller).await;
        // A cancelled dispatch never returns the stream to the transport.
        // ExternalGuest retires itself on malformed replies or I/O errors.
        *lock = Some(guest);
        reply.map(Bytes::from)
    }
}

pub(super) async fn register(input: &Path, dir: &Path, relay: Shared) -> Result<Registration> {
    let meta = actr_protocol::signed_json::parse(&load(input, "deployment.json", 65536)?)?;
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
    let (pkg, front) = selection.selected().map_err(anyhow::Error::msg)?;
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
    let access = Access::from_metadata(&meta["front_mode"])?;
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
            && meta["package"]["front"]["actor_type"] == front.r#type
            && meta["package"]["service"]["sha256"]
                == pkg.fixed_digest().context("unpinned service")?
            && meta["package"]["front"]["sha256"]
                == front.fixed_digest().context("unpinned Front")?
            && meta["package"]["front"]["public_key"] == STANDARD.encode(public)
            && meta["package"]["service"]["key_id"] == id
            && meta["package"]["front"]["key_id"] == id
            && manifest.signature.key_id == id,
        "unapproved profile or artifacts"
    );
    check_config(
        input,
        &public,
        fs::metadata(dir)?.uid(),
        matches!(access, Access::CoLocated(_)),
    )?;
    let client_key = credential(dir, "realm-client.json", &profile)?;
    let client_id = client_key.key_id();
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
                && front
                    .dependencies
                    .values()
                    .any(|package| package == &selection.primary_package)
                && same_realm_acl(config, &front.r#type),
            "invalid protected Service endpoints or Front ACL"
        );
    }
    let node = node
        .with_actr_type(ty)
        .link(Actor {
            relay,
            access: access.clone(),
            routes: routes.clone(),
        })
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
    write_id(dir, "managed-id", &id)?;
    Ok(Registration {
        actor: live,
        profile,
        publisher: public,
        service_key: client_id,
        archive,
        model,
        routes,
        access,
        capabilities,
    })
}

pub(super) fn same_realm_acl(config: &actr_config::RuntimeConfig, peer_type: &str) -> bool {
    exact_acl(config.acl.as_ref(), &config.realm, peer_type)
}

fn exact_acl(acl: Option<&actr_protocol::Acl>, realm: &str, peer_type: &str) -> bool {
    use actr_protocol::acl_rule::{Permission, SourceRealm};
    let Some([rule]) = acl.map(|acl| acl.rules.as_slice()) else {
        return false;
    };
    rule.permission == Permission::Allow as i32
        && rule.from_type.to_string_repr() == peer_type
        && matches!(&rule.source_realm, Some(SourceRealm::Realm(name)) if name == realm)
}

pub(super) fn credential(dir: &Path, name: &str, profile: &AppProfile) -> Result<RealmClientKey> {
    let key_path = std::path::PathBuf::from(
        std::env::var_os("CREDENTIALS_DIRECTORY").context("credentials missing")?,
    )
    .join(name);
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

pub(super) async fn request(
    actor: &ActrRef,
    target: &ActrId,
    value: &Value,
    routes: &Routes,
) -> Result<Value> {
    let method = value["method"].as_str().context("missing method")?;
    ensure!(
        routes.contains(method) && !actor.is_shutting_down(),
        "unavailable managed service"
    );
    let body = hex::decode(value["data"].as_str().context("missing ciphertext")?)?;
    match actor
        .app_context()
        .await
        .call_raw(
            &Dest::Peer(target.clone()),
            method.to_owned(),
            PayloadType::RpcReliable,
            body.into(),
            30000,
        )
        .await
    {
        Ok(bytes) => Ok(serde_json::json!({"data":hex::encode(bytes)})),
        Err(ActrError::PermissionDenied(_)) => Ok(serde_json::json!({"denied":5})),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn write_id(dir: &Path, name: &str, id: &str) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(name))?;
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

    #[test]
    fn signed_peer_type_and_realm_are_exact() -> Result<()> {
        use actr_protocol::{
            Acl, AclRule, ActrType,
            acl_rule::{Permission, SourceRealm},
        };
        let realm = "demo@provider.example";
        let peer_type = "provider.example/client@1.2.0";
        let mut acl = Acl {
            rules: vec![AclRule {
                permission: Permission::Allow as i32,
                from_type: ActrType::from_string_repr(peer_type)?,
                source_realm: Some(SourceRealm::Realm(realm.into())),
            }],
        };
        assert!(exact_acl(Some(&acl), realm, peer_type));
        assert!(!exact_acl(None, realm, peer_type));
        assert!(!exact_acl(Some(&acl), "other@provider.example", peer_type));
        assert!(!exact_acl(
            Some(&acl),
            realm,
            "provider.example/client@1.2.1"
        ));
        acl.rules.push(acl.rules[0].clone());
        assert!(!exact_acl(Some(&acl), realm, peer_type));
        acl.rules.pop();
        acl.rules[0].source_realm = Some(SourceRealm::AnyRealm(true));
        assert!(!exact_acl(Some(&acl), realm, peer_type));
        Ok(())
    }

    #[test]
    fn external_and_co_located_callers_cannot_cross_scopes() -> Result<()> {
        let service = ActrId::from_string_repr("1.demo@provider.example")?;
        let same = ActrId::from_string_repr("2.demo@provider.example")?;
        let wrong = ActrId::from_string_repr("3.other@provider.example")?;
        let unrelated = ActrId::from_string_repr("4.demo@provider.example")?;
        let external = Access::from_metadata(&json!("external"))?;
        let local = Access::from_metadata(&json!("co-located"))?;
        for access in [&external, &local] {
            assert!(access.caller(&service, None).is_err());
            assert!(access.caller(&service, Some(&service)).is_err());
            assert!(access.caller(&service, Some(&wrong)).is_err());
        }
        assert_eq!(external.caller(&service, Some(&same))?, same);
        assert!(local.caller(&service, Some(&same)).is_err());
        let Access::CoLocated(bound) = &local else {
            panic!("wrong mode")
        };
        bound.set(same.clone()).unwrap();
        assert_eq!(local.caller(&service, Some(&same))?, same);
        assert!(local.caller(&service, Some(&unrelated)).is_err());
        assert!(Access::from_metadata(&Value::Null).is_err());
        assert!(Access::from_metadata(&json!("internal")).is_err());
        Ok(())
    }
}
