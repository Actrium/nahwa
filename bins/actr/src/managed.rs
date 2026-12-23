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
    Acl, ActrError, ActrResult, ReplyMode, RpcEnvelope,
    app_profile::{AppPackageSelection, AppProfile, AppProfilePackage},
    verifier::{RealmVerifier, VerifierBinding, decode_digest, hash_bytes},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
};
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

fn require_measured_rpc(package: &AppProfilePackage) -> Result<()> {
    ensure!(
        package.extensions.get("measured_rpc") == Some(&Value::Bool(true)),
        "signed Service profile does not require measured RPC"
    );
    Ok(())
}

fn verifier_binding(
    config: Option<&RealmVerifier>,
    sequence: u64,
    approved: &VerifyingKey,
    domain: &str,
) -> Result<VerifierBinding> {
    let config = config.context("missing signed Realm verifier")?;
    config.validate().map_err(anyhow::Error::msg)?;
    let url = reqwest::Url::parse(&config.url)?;
    ensure!(
        sequence > 0
            && !approved.is_weak()
            && config.key().map_err(anyhow::Error::msg)? == *approved
            && config.policy_bytes().map_err(anyhow::Error::msg)? != [0; 32]
            && url.host_str() == Some(domain)
            && url.port().is_none(),
        "unapproved Realm verifier"
    );
    Ok(VerifierBinding {
        config: config.clone(),
        profile_sequence: sequence,
        allow_unbound_streams: false,
    })
}

// This selection comes from the verified Realm Profile and the target from
// the authenticated deployment. It limits the ACL but does not replace
// verification of each caller's own signed manifest and dependency lock.
fn target_and_callers<'a>(
    selection: &'a AppPackageSelection,
    target: &str,
    actor_type: &str,
    digest: &str,
) -> Result<(&'a AppProfilePackage, BTreeSet<String>)> {
    selection.check().map_err(anyhow::Error::msg)?;
    let package = selection
        .packages
        .get(target)
        .context("unknown protected package reference")?;
    ensure!(
        target != selection.front_package
            && package.r#type != selection.packages[&selection.front_package].r#type
            && package.local_path.is_none()
            && package.r#type == actor_type
            && package.fixed_digest() == Some(digest)
            && decode_digest(digest).is_some_and(|value| value != [0; 32]),
        "unapproved protected package reference"
    );

    // Hyper's ACL authenticates a caller by exact Actor Type. If one type
    // occurs under several references, each must agree on this edge or the
    // ACL would grant the unrelated reference access as well.
    let mut edges = BTreeMap::new();
    for source in selection.packages.values() {
        let ty = source.actr_type().map_err(anyhow::Error::msg)?;
        ensure!(
            ty.to_string_repr() == source.r#type && !source.r#type.contains('*'),
            "invalid caller type"
        );
        let direct = source
            .dependencies
            .values()
            .any(|reference| reference == target);
        if direct {
            ensure!(
                source
                    .fixed_digest()
                    .and_then(decode_digest)
                    .is_some_and(|value| value != [0; 32]),
                "unfixed caller package"
            );
        }
        if let Some(previous) = edges.insert(source.r#type.as_str(), direct) {
            ensure!(previous == direct, "ambiguous caller package references");
        }
    }
    let callers = edges
        .into_iter()
        .filter_map(|(ty, direct)| direct.then_some(ty.to_owned()))
        .collect();
    Ok((package, callers))
}

// The signed Front is the only caller provisioned for this closed workload.
fn permitted_callers(
    selection: &AppPackageSelection,
    direct: &BTreeSet<String>,
) -> BTreeSet<String> {
    let front = &selection.packages[&selection.front_package].r#type;
    direct.iter().filter(|ty| *ty == front).cloned().collect()
}

fn exact_callers_acl(acl: Option<&Acl>, realm: &str, callers: &BTreeSet<String>) -> bool {
    let Some(acl) = acl else {
        // A missing ACL is allow-by-default; an explicit empty ACL denies all.
        return false;
    };
    if actr_protocol::uri::parse_realm_name(realm).is_err() || acl.rules.len() != callers.len() {
        return false;
    }
    let mut remaining = callers.clone();
    for rule in &acl.rules {
        if rule.from_type.validate().is_err() {
            return false;
        }
        let caller = rule.from_type.to_string_repr();
        if !remaining.remove(&caller)
            || !exact_acl(
                Some(&Acl {
                    rules: vec![rule.clone()],
                }),
                realm,
                &caller,
            )
        {
            return false;
        }
    }
    remaining.is_empty()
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

pub(super) async fn register(
    input: &Path,
    dir: &Path,
    relay: Shared,
    approved_verifier: &VerifyingKey,
) -> Result<Registration> {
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
        "target_package",
        "profile_sha256",
        "hardware_profile",
        "guest_log",
    ];
    ensure!(
        meta["format"] == "nahwa.managed-service/4"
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
    let open_join = meta["open_join"]
        .as_bool()
        .context("missing open_join policy")?;
    ensure!(
        meta["profile_sha256"] == hex::encode(actr_protocol::verifier::hash_bytes(&bytes)),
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
    let target = meta["target_package"]
        .as_str()
        .context("missing protected package reference")?;
    let (pkg, direct_callers) = target_and_callers(
        selection,
        target,
        meta["package"]["service"]["actor_type"]
            .as_str()
            .context("missing service type")?,
        meta["package"]["service"]["sha256"]
            .as_str()
            .context("missing service digest")?,
    )?;
    require_measured_rpc(pkg)?;
    let callers = permitted_callers(selection, &direct_callers);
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
    // The publisher-signed target manifest must declare each Profile mapping.
    // An archive lock, when present, also needs verification before launch.
    actr_pack::realm::check_realm_package_dependencies(
        selection,
        target,
        &manifest,
        &BTreeMap::new(),
    )?;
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
    let guest_log = meta["guest_log"]
        .as_bool()
        .context("missing trusted Guest log policy")?;
    ensure!(!guest_log, "Guest logging is not permitted");
    let expected_verifier = verifier_binding(
        profile.verifier.as_ref(),
        profile.sequence,
        approved_verifier,
        domain,
    )?;
    let id = actr_pack::compute_key_id(&public);
    use actr_protocol::app_profile::{AppStatus, MembershipMode};
    ensure!(
        profile.issuer.url == endpoint
            && profile.app.name == realm
            && profile.app.status == AppStatus::Active
            && profile.provider.id == domain
            && open_join == (profile.policy.membership == MembershipMode::Open)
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
    let client_key = if open_join {
        None
    } else {
        Some(credential(dir, &profile)?)
    };
    // The trusted launcher supplies the same instance later committed by the
    // measured Launch. Admission and physical-channel proofs remain required.
    actr_hyper::bind_runtime_instance_id(instance)?;
    let node = Node::from_config_file(input.join("actr.toml"))
        .await
        .context(Stage("service configuration"))?;
    {
        let config = node.runtime_config();
        ensure!(
            config.realm == realm
                && config.realm_client_key.is_none()
                && config.verifier.as_ref() == Some(&expected_verifier)
                && config.signaling_url.as_str() == signaling
                && config.issuer_endpoint == endpoint
                && config.visible_in_discovery
                && profile
                    .provider
                    .signaling
                    .iter()
                    .any(|s| s.url == config.signaling_url.as_str())
                && exact_callers_acl(config.acl.as_ref(), &config.realm, &callers),
            "invalid protected Service endpoints or caller ACL"
        );
    }
    let node = node
        .with_actr_type(ty)
        .link(Actor { relay, routes })
        .await?
        .with_detached_oci_runtime(raw, sig, public, proto, archive, guest_log)
        .await
        .context(Stage("service metadata"))?;
    let node = if let Some(client_key) = client_key {
        node.with_realm_client_key(client_key)?
            .with_actr_key_namespace("managed-runtime")?
            .register_managed(endpoint, false)
            .await
    } else {
        node.with_actr_key_namespace("managed-runtime")?
            .register_managed(endpoint, true)
            .await
    }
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
    use actr_protocol::{Acl, AclRule, ActrType, acl_rule::Permission, acl_rule::SourceRealm};
    use serde_json::json;

    fn selection() -> AppPackageSelection {
        serde_json::from_value(json!({
            "primary_package": "router",
            "front_package": "front",
            "packages": {
                "front": {
                    "href": "https://publisher.example/front.actr",
                    "sha256": "11".repeat(32),
                    "type": "publisher.example/front@1.0.0",
                    "dependencies": {"service": "router", "backend": "protected"}
                },
                "router": {
                    "href": "https://publisher.example/router.actr",
                    "sha256": "22".repeat(32),
                    "type": "publisher.example/router@1.0.0",
                    "dependencies": {"backend": "protected", "unrelated": "other"}
                },
                "protected": {
                    "href": "https://publisher.example/protected.actr",
                    "sha256": "33".repeat(32),
                    "type": "publisher.example/protected@1.0.0",
                    "dependencies": {"upstream": "other"}
                },
                "other": {
                    "href": "https://publisher.example/other.actr",
                    "sha256": "44".repeat(32),
                    "type": "publisher.example/other@1.0.0"
                }
            }
        }))
        .unwrap()
    }

    fn callers(selection: &AppPackageSelection) -> Result<BTreeSet<String>> {
        let (_, callers) = target_and_callers(
            selection,
            "protected",
            "publisher.example/protected@1.0.0",
            &"33".repeat(32),
        )?;
        Ok(callers)
    }

    #[test]
    fn measured_rpc_must_be_explicitly_enabled_on_the_target_package() {
        let mut selection = selection();
        let package = selection.packages.get_mut("protected").unwrap();
        assert!(require_measured_rpc(package).is_err());
        for value in [json!(false), json!("true"), json!(null)] {
            package.extensions.insert("measured_rpc".into(), value);
            assert!(require_measured_rpc(package).is_err());
        }
        package
            .extensions
            .insert("measured_rpc".into(), json!(true));
        assert!(require_measured_rpc(package).is_ok());
        assert!(require_measured_rpc(&selection.packages["front"]).is_err());
    }

    #[test]
    fn runtime_requires_a_signed_verifier_with_the_approved_key_and_origin() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]).verifying_key();
        let config = RealmVerifier {
            url: "https://example.test/verifier".into(),
            public_key: hex::encode(key.as_bytes()),
            policy_digest: hex::encode([3; 32]),
        };
        assert!(verifier_binding(Some(&config), 2, &key, "example.test").is_ok());
        assert!(verifier_binding(None, 2, &key, "example.test").is_err());
        assert!(verifier_binding(Some(&config), 0, &key, "example.test").is_err());
        assert!(verifier_binding(Some(&config), 2, &other, "example.test").is_err());
        assert!(verifier_binding(Some(&config), 2, &key, "other.test").is_err());
        for (url, policy) in [
            ("https://example.test:8443/verifier", hex::encode([3; 32])),
            ("http://example.test/verifier", hex::encode([3; 32])),
            ("https://example.test/verifier", hex::encode([0; 32])),
        ] {
            let mut invalid = config.clone();
            invalid.url = url.into();
            invalid.policy_digest = policy;
            assert!(verifier_binding(Some(&invalid), 2, &key, "example.test").is_err());
        }
    }

    fn acl_rule(peer: &str, realm: &str) -> AclRule {
        AclRule {
            permission: Permission::Allow as i32,
            from_type: ActrType::from_string_repr(peer).unwrap(),
            source_realm: Some(SourceRealm::Realm(realm.into())),
        }
    }

    #[test]
    fn protected_target_can_be_non_primary_with_multiple_direct_callers() -> Result<()> {
        let selection = selection();
        let expected = BTreeSet::from([
            "publisher.example/front@1.0.0".to_owned(),
            "publisher.example/router@1.0.0".to_owned(),
        ]);
        assert_eq!(callers(&selection)?, expected);
        // Merely being in the same Profile, including being a target of the
        // protected Service, never makes an Actor an authorized caller.
        assert!(!expected.contains("publisher.example/other@1.0.0"));
        Ok(())
    }

    #[test]
    fn minimal_two_package_profile_remains_accepted() -> Result<()> {
        let mut selection = selection();
        selection.packages.remove("router");
        selection.packages.remove("other");
        selection.primary_package = "protected".into();
        selection
            .packages
            .get_mut("protected")
            .unwrap()
            .dependencies
            .clear();
        selection.packages.get_mut("front").unwrap().dependencies =
            BTreeMap::from([("service".into(), "protected".into())]);
        assert_eq!(
            callers(&selection)?,
            BTreeSet::from(["publisher.example/front@1.0.0".to_owned()])
        );
        Ok(())
    }

    #[test]
    fn a_transitive_dependency_does_not_authorize_the_originating_caller() -> Result<()> {
        let mut selection = selection();
        selection
            .packages
            .get_mut("front")
            .unwrap()
            .dependencies
            .remove("backend");
        assert_eq!(
            callers(&selection)?,
            BTreeSet::from(["publisher.example/router@1.0.0".to_owned()])
        );
        Ok(())
    }

    #[test]
    fn only_the_direct_front_is_permitted_until_caller_proofs_are_bound() -> Result<()> {
        let mut selection = selection();
        let direct = callers(&selection)?;
        let permitted = permitted_callers(&selection, &direct);
        assert_eq!(
            permitted,
            BTreeSet::from(["publisher.example/front@1.0.0".to_owned()])
        );
        let realm = "sample@publisher.example";
        let extra_acl = Acl {
            rules: direct.iter().map(|ty| acl_rule(ty, realm)).collect(),
        };
        assert!(!exact_callers_acl(Some(&extra_acl), realm, &permitted));

        selection
            .packages
            .get_mut("front")
            .unwrap()
            .dependencies
            .remove("backend");
        let direct = callers(&selection)?;
        assert_eq!(
            direct,
            BTreeSet::from(["publisher.example/router@1.0.0".to_owned()])
        );
        assert!(permitted_callers(&selection, &direct).is_empty());
        Ok(())
    }

    #[test]
    fn target_selection_rejects_front_unknown_or_mismatched_artifacts() {
        let selection = selection();
        for (target, ty, digest) in [
            (
                "missing",
                "publisher.example/protected@1.0.0",
                "33".repeat(32),
            ),
            ("front", "publisher.example/front@1.0.0", "11".repeat(32)),
            (
                "protected",
                "publisher.example/router@1.0.0",
                "33".repeat(32),
            ),
            (
                "protected",
                "publisher.example/protected@1.0.0",
                "22".repeat(32),
            ),
            (
                "protected",
                "publisher.example/protected@1.0.0",
                "00".repeat(32),
            ),
        ] {
            assert!(target_and_callers(&selection, target, ty, &digest).is_err());
        }
        let mut duplicate_front = selection;
        let target = duplicate_front.packages["protected"].clone();
        let front = duplicate_front.packages.get_mut("front").unwrap();
        front.r#type = target.r#type;
        front.sha256 = target.sha256;
        assert!(callers(&duplicate_front).is_err());
    }

    #[test]
    fn same_actor_type_cannot_mix_authorized_and_unrelated_references() -> Result<()> {
        let mut selection = selection();
        let duplicate = selection.packages["router"].clone();
        selection.packages.insert("other-router".into(), duplicate);
        assert_eq!(callers(&selection)?.len(), 2);
        selection
            .packages
            .get_mut("other-router")
            .unwrap()
            .dependencies
            .clear();
        assert!(callers(&selection).is_err());
        Ok(())
    }

    #[test]
    fn direct_callers_must_have_a_nonzero_fixed_package_digest() {
        let mut selection = selection();
        selection.packages.get_mut("front").unwrap().sha256 = "00".repeat(32);
        assert!(callers(&selection).is_err());
        let front = selection.packages.get_mut("front").unwrap();
        front.sha256.clear();
        front.href = "front.actr".into();
        front.local_path = Some(actr_protocol::app_profile::LocalRealmFront {
            signing_key_id: "actr-pub-0123456789abcdef".into(),
            allow_rebuild: true,
        });
        assert!(callers(&selection).is_err());
    }

    #[test]
    fn exact_same_realm_acl_is_required_for_every_direct_caller() -> Result<()> {
        let expected = callers(&selection())?;
        let realm = "sample@publisher.example";
        let mut acl = Acl {
            rules: expected.iter().map(|ty| acl_rule(ty, realm)).collect(),
        };
        assert!(exact_callers_acl(Some(&acl), realm, &expected));
        assert!(!exact_callers_acl(None, realm, &expected));
        assert!(!exact_callers_acl(
            Some(&acl),
            "other@publisher.example",
            &expected
        ));
        acl.rules[0].source_realm = Some(SourceRealm::AnyRealm(true));
        assert!(!exact_callers_acl(Some(&acl), realm, &expected));
        acl.rules[0] = acl_rule(expected.iter().next().unwrap(), realm);
        acl.rules[0].permission = Permission::Deny as i32;
        assert!(!exact_callers_acl(Some(&acl), realm, &expected));
        acl.rules[0] = acl_rule("publisher.example/other@1.0.0", realm);
        assert!(!exact_callers_acl(Some(&acl), realm, &expected));
        acl.rules[0] = acl.rules[1].clone();
        assert!(!exact_callers_acl(Some(&acl), realm, &expected));
        acl.rules[0].from_type.version.clear();
        assert!(!exact_callers_acl(Some(&acl), realm, &expected));
        Ok(())
    }

    #[test]
    fn no_callers_requires_an_explicit_deny_all_acl() -> Result<()> {
        let mut selection = selection();
        selection
            .packages
            .get_mut("front")
            .unwrap()
            .dependencies
            .remove("backend");
        selection
            .packages
            .get_mut("router")
            .unwrap()
            .dependencies
            .remove("backend");
        let expected = callers(&selection)?;
        assert!(expected.is_empty());
        assert!(exact_callers_acl(
            Some(&Acl { rules: vec![] }),
            "sample@publisher.example",
            &expected
        ));
        assert!(!exact_callers_acl(
            None,
            "sample@publisher.example",
            &expected
        ));
        Ok(())
    }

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
