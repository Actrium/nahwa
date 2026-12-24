//! Public metadata for the managed Test Hyper. The launcher authenticates the
//! complete archive and independently pins the verified App Profile bytes.
//! Hyper rechecks the current signed profile with the Test domain at registration.

use crate::spec::Workload;
use actr_pack::{ActrPackageManifest, compute_key_id};
use actr_protocol::{
    app_profile::{AppProfile, AppStatus, MAX_APP_PROFILE_BYTES, MembershipMode, jcs},
    signed_json,
    verifier::{RealmVerifier, VerifierBinding, hash_bytes},
};
use actr_service_compat::spec_builder::validate_oci_rpc_routes;
use anyhow::{Context, Result, ensure};
use asp_protocol::Deployment;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::json;
use std::{collections::BTreeMap, path::Path};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Relay;

const MAX_METADATA: usize = 1 << 20;

/// All paths, keys and pins come from the trusted launcher. The metadata
/// slices refer to the same verified archive held through OCI extraction.
pub struct Launch<'a> {
    pub spec: &'a Workload,
    pub root: &'a Path,
    pub run: &'a Path,
    pub credential: Option<&'a Path>,
    pub unit: &'a str,
    pub uid: u32,
    pub gid: u32,
    pub guest_uid: u32,
    pub guest_gid: u32,
    pub guest_log: bool,
    pub relay_sha256: [u8; 32],
    pub deployment: &'a Deployment,
    /// The exact package reference from the signed compute deployment.
    pub target_package: &'a str,
    pub profile: &'a [u8],
    pub profile_sha256: [u8; 32],
    pub hardware_profile: [u8; 32],
    pub instance: uuid::Uuid,
    pub deployment_digest: [u8; 32],
    pub publisher: &'a VerifyingKey,
    pub verifier: &'a VerifyingKey,
    pub manifest: &'a [u8],
    pub signature: &'a [u8],
    pub proto: &'a [u8],
    pub privacy: &'a [u8],
    pub lock: Option<&'a [u8]>,
    pub dep_contracts: &'a BTreeMap<String, Vec<u8>>,
}

fn test_url(url: &str, scheme: &str, audience: &str) -> bool {
    url.strip_prefix(scheme)
        .and_then(|u| u.strip_prefix("://"))
        .and_then(|u| u.strip_prefix(audience))
        .is_some_and(|u| {
            let u = u.strip_prefix(":443").unwrap_or(u);
            (u.is_empty() || u.starts_with('/'))
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
                && !u.split('/').any(|s| matches!(s, "." | ".."))
        })
}

fn verifier_binding(
    config: Option<&RealmVerifier>,
    profile_sequence: u64,
    approved_key: &VerifyingKey,
    audience: &str,
) -> Result<Option<VerifierBinding>> {
    let Some(config) = config else {
        return Ok(None);
    };
    config.validate().map_err(anyhow::Error::msg)?;
    ensure!(
        profile_sequence > 0 && config.key().map_err(anyhow::Error::msg)? == *approved_key,
        "unapproved Realm verifier"
    );
    ensure!(
        test_url(&config.url, "https", audience),
        "Realm Verifier is outside the approved host network destination"
    );
    Ok(Some(VerifierBinding {
        config: config.clone(),
        profile_sequence,
        allow_unbound_streams: false,
    }))
}

fn selection(
    spec: &Workload,
    d: &Deployment,
    target_ref: &str,
    raw: &[u8],
    pin: [u8; 32],
) -> Result<(AppProfile, Vec<String>)> {
    ensure!(
        raw.len() <= MAX_APP_PROFILE_BYTES
            && hash_bytes(raw) == pin
            && d.realm_profile
                .as_ref()
                .is_some_and(|profile| profile.as_bytes() == raw),
        "unapproved profile"
    );
    let audience = actr_protocol::uri::parse_realm_name(&d.realm)?
        .domain()
        .to_owned();
    let p: AppProfile = serde_json::from_value(signed_json::parse(raw)?)?;
    p.validate_fields(&d.realm).map_err(anyhow::Error::msg)?;
    let selection = p.selection.as_ref().context("missing package selection")?;
    selection.check().map_err(anyhow::Error::msg)?;
    let target = selection
        .packages
        .get(target_ref)
        .context("missing approved target package")?;
    ensure!(
        target.extensions.get("measured_rpc") == Some(&json!(true)) && p.verifier.is_some(),
        "measured RPC authorization is not required by the signed profile"
    );
    let front = &selection.packages[&selection.front_package];
    ensure!(
        d.realm
            .split_once('@')
            .is_some_and(|(_, domain)| domain == audience)
            && p.app.status == AppStatus::Active
            && d.open_join == (p.policy.membership == MembershipMode::Open)
            && p.provider.id == audience
            && !p.signature.key_id.is_empty()
            && STANDARD
                .decode(&p.signature.value)
                .is_ok_and(|s| s.len() == 64)
            && test_url(&d.issuer, "https", &audience)
            && test_url(&d.signaling, "wss", &audience)
            && p.issuer.url == d.issuer
            && p.provider.signaling.iter().any(|s| s.url == d.signaling)
            && d.profile_sequence > 0
            && p.sequence == d.profile_sequence
            && d.generate_peer_acl,
        "unexpected Test domain, endpoints or membership"
    );
    ensure!(
        d.package.profile == "actr.container/1"
            && d.package.publisher_id.is_none()
            && d.public_https.is_empty()
            && d.streaming_https.is_empty()
            && d.http_terminals.is_empty()
            && d.workload_config.is_empty()
            && d.package.front.is_none()
            && d.package_ref.as_deref() == Some(target_ref)
            && target_ref != selection.front_package
            && target.r#type != front.r#type
            && target.local_path.is_none()
            && target.href == d.service_href
            && target.r#type == spec.service
            && d.package.service.actor_type == spec.service
            && target.fixed_digest() == Some(d.package.service.sha256.as_str())
            && actr_protocol::verifier::decode_digest(&d.package.service.sha256)
                .is_some_and(|digest| digest != [0; 32]),
        "unexpected protected deployment or package selection"
    );
    // Only explicitly bound, signed dependencies from the Realm selection are allowed.
    ensure!(
        target.dependencies.len() == d.dependencies.len()
            && target.dependencies.iter().all(|(alias, dep_ref)| {
                selection.packages.get(dep_ref).is_some_and(|dep_pkg| {
                    d.dependencies.get(alias).is_some_and(|binding| {
                        dep_pkg.fixed_digest() == Some(binding.package_sha256.as_str())
                            && dep_pkg.r#type == binding.actr_type
                            && actr_protocol::ActrId::from_string_repr(&binding.target)
                                .is_ok_and(|id| id.realm == d.realm)
                    })
                })
            }),
        "protected dependency bindings do not match the signed Profile"
    );

    // Hyper's ACL currently matches Actor Type. If references with the same
    // type disagree, that ACL cannot express the signed selection safely.
    let mut types = BTreeMap::new();
    for package in selection.packages.values() {
        let ty = package.actr_type().map_err(anyhow::Error::msg)?;
        ensure!(
            !package.r#type.contains('*') && ty.to_string_repr() == package.r#type,
            "invalid caller type"
        );
        let direct = package
            .dependencies
            .values()
            .any(|value| value == target_ref);
        if direct {
            ensure!(
                package.fixed_digest().is_some_and(|value| {
                    actr_protocol::verifier::decode_digest(value).is_some_and(|d| d != [0; 32])
                }),
                "unfixed or invalid direct caller"
            );
        }
        if types
            .insert(package.r#type.clone(), direct)
            .is_some_and(|prior| prior != direct)
        {
            anyhow::bail!("ambiguous permissions for identical Actor Types");
        }
    }
    // The closed workload is provisioned only for its signed Front dependency.
    // Do not broaden its ACL to other callers when issuing a channel grant.
    let callers = types
        .into_iter()
        .filter_map(|(ty, direct)| (direct && ty == front.r#type).then_some(ty))
        .collect();
    Ok((p, callers))
}

fn contract(m: &ActrPackageManifest, path: &str, raw: &[u8]) -> Result<()> {
    let digest = hex::encode(hash_bytes(raw));
    ensure!(
        m.files.iter().any(|f| f.path == path
            && f.role == "contract"
            && f.size == raw.len() as u64
            && f.sha256 == digest),
        "unbound RPC contract"
    );
    Ok(())
}

impl Launch<'_> {
    /// Return exactly the files visible to Hyper. Never pass the full task,
    /// agent credentials, model tree, or the workload's private control socket.
    pub fn metadata(&self) -> Result<Vec<(String, Vec<u8>)>> {
        ensure!(
            !self.publisher.is_weak()
                && !self.verifier.is_weak()
                && self.publisher != self.verifier
                && self.hardware_profile != [0; 32]
                && !self.instance.is_nil()
                && self.deployment_digest != [0; 32],
            "invalid trust anchors"
        );
        ensure!(!self.guest_log, "Guest logging must be disabled");
        let spec = self.spec;
        spec.validate()?;
        let d = self.deployment;
        let (profile, callers) = selection(
            spec,
            d,
            self.target_package,
            self.profile,
            self.profile_sha256,
        )?;
        let selection = profile
            .selection
            .as_ref()
            .context("missing package selection")?;
        let audience = actr_protocol::uri::parse_realm_name(&d.realm)?
            .domain()
            .to_owned();
        let verifier = verifier_binding(
            profile.verifier.as_ref(),
            profile.sequence,
            self.verifier,
            &audience,
        )?
        .context("missing signed Realm verifier")?;
        let service = &d.package.service;
        let key_id = compute_key_id(self.publisher.as_bytes());
        let public_key = STANDARD.encode(self.publisher.as_bytes());
        ensure!(
            service.key_id == key_id && service.public_key == public_key,
            "unapproved publisher"
        );
        ensure!(
            (1..=MAX_METADATA).contains(&self.manifest.len())
                && (1..=MAX_METADATA).contains(&self.proto.len()),
            "invalid service metadata length"
        );
        self.publisher
            .verify_strict(self.manifest, &Signature::from_slice(self.signature)?)?;
        let m = ActrPackageManifest::from_toml(std::str::from_utf8(self.manifest)?)?;
        let locked_types = if m.dependencies.is_empty() {
            ensure!(self.lock.is_none(), "unexpected dependency lock");
            BTreeMap::new()
        } else {
            let lock_raw = std::str::from_utf8(self.lock.context("missing dependency lock")?)?;
            let lock = asp_protocol::local::checked_lock(&m, Some(lock_raw))?;
            asp_protocol::local::locked_types(&lock, selection, self.target_package)?
        };
        actr_pack::realm::check_realm_package_dependencies(
            selection,
            self.target_package,
            &m,
            &locked_types,
        )?;
        let privacy_path = actr_pack::egress::PRIVACY_CONTRACT_PATH;
        let privacy_digest = hex::encode(hash_bytes(self.privacy));
        ensure!(
            m.files.iter().any(|f| f.path == privacy_path
                && f.role == "contract"
                && f.size == self.privacy.len() as u64
                && f.sha256 == privacy_digest),
            "unbound privacy contract"
        );
        let oci = m.workload.oci.as_ref().context("missing OCI descriptor")?;
        let mut grants = m.host.required_capabilities.clone();
        let log = actr_pack::oci::OCI_GUEST_LOG_CAPABILITY;
        let requested = grants.iter().position(|cap| cap == log);
        ensure!(
            requested.is_some() == self.guest_log,
            "Guest log differs from signed authorization"
        );
        if let Some(index) = requested {
            grants.remove(index);
        }
        grants.sort();
        let grants_ok = if m.dependencies.is_empty() {
            grants == ["actr.receive", "fs.data.read-only", "gpu.cuda"]
        } else {
            grants == ["actr.call", "actr.receive", "fs.data.read-only", "gpu.cuda"]
        };
        ensure!(
            m.actr_type() == spec.service
                && m.signature.key_id == key_id
                && m.workload.profile == d.package.profile
                && m.workload.entry == spec.oci
                && m.rpc_contract()? == Some(spec.contract.as_str())
                && oci.platform == "linux/amd64"
                && oci.ipc == "actr.oci-ipc/1"
                && oci.args == [spec.entry.as_str()]
                && oci.env.is_empty()
                && m.workload.http.is_empty()
                && m.workload.config.is_empty()
                && m.files.iter().any(|e| e.path == spec.index
                    && e.role == "resource"
                    && (1..=MAX_METADATA as u64).contains(&e.size))
                && m.files
                    .iter()
                    .any(|e| e.path == spec.runtime && e.role == "resource")
                && m.files
                    .iter()
                    .any(|e| e.path.starts_with(&spec.model_prefix) && e.role == "resource")
                && m.host.optional_capabilities.is_empty()
                && grants_ok,
            "unexpected service capabilities or entry"
        );
        contract(&m, &spec.contract, self.proto)?;
        let available = validate_oci_rpc_routes(std::str::from_utf8(self.proto)?)?;
        ensure!(
            spec.routes.iter().all(|route| available.contains(route)),
            "undeclared RPC route"
        );
        let rules: Vec<_> = callers
            .iter()
            .map(|caller| json!({"permission":"allow","type":caller,"realm":"self"}))
            .collect();
        let mut config = json!({
            "edition":1, "package":{"path":"detached.actr"},
            "deployment":{"realm":d.realm}, "issuer_endpoint":{"url":d.issuer},
            "signaling":{"url":d.signaling}, "discovery":{"visible":true},
            "acl":{"rules":rules},
            "hyper":{"data_dir":self.root.join("actor-state"),
                "storage_root":self.root.join("actor-state/storage"),
                "trust":{"kind":"static","pubkey_b64":public_key}}
        });
        let stun_urls: Vec<&str> = d
            .ice_urls
            .iter()
            .map(String::as_str)
            .filter(|u| u.starts_with("stun:") || u.starts_with("stuns:"))
            .collect();
        let turn_urls: Vec<&str> = d
            .ice_urls
            .iter()
            .map(String::as_str)
            .filter(|u| u.starts_with("turn:") || u.starts_with("turns:"))
            .collect();
        if !stun_urls.is_empty() || !turn_urls.is_empty() {
            config["webrtc"] = json!({
                "stun_urls": stun_urls,
                "turn_urls": turn_urls,
            });
        }
        config["verifier"] = serde_json::to_value(verifier)?;
        let config = toml::to_string(&config)?;
        let mut meta_obj = json!({
            "instance":self.instance,"deployment_digest":hex::encode(self.deployment_digest),
            "audience":actr_protocol::uri::parse_realm_name(&d.realm)?.domain(),
            "package":{"service":d.package.service}, "realm":d.realm, "issuer":d.issuer, "signaling":d.signaling,
            "open_join":d.open_join, "profile_sequence":d.profile_sequence,
            "routes":spec.routes,"model_index":spec.index,"format":"nahwa.managed-service/4","guest_log":self.guest_log,
            "target_package":self.target_package,
            "profile_sha256":hex::encode(self.profile_sha256),"hardware_profile":hex::encode(self.hardware_profile)
        });
        if !d.dependencies.is_empty() {
            meta_obj["dependencies"] = serde_json::to_value(&d.dependencies)?;
        }
        let meta = jcs(&meta_obj);
        let mut files = vec![
            ("actr.toml".to_owned(), config.into_bytes()),
            ("deployment.json".to_owned(), meta.into_bytes()),
            ("manifest.toml".to_owned(), self.manifest.to_vec()),
            ("manifest.sig".to_owned(), self.signature.to_vec()),
            ("contract.proto".to_owned(), self.proto.to_vec()),
            ("privacy.toml".to_owned(), self.privacy.to_vec()),
            ("profile.json".to_owned(), self.profile.to_vec()),
            (
                "runtime.sha256".to_owned(),
                hex::encode(self.relay_sha256).into_bytes(),
            ),
            (
                "verifier.pub".to_owned(),
                hex::encode(self.verifier.as_bytes()).into_bytes(),
            ),
        ];
        if let Some(lock) = self.lock {
            files.push(("manifest.lock.toml".to_owned(), lock.to_vec()));
        }
        ensure!(
            self.dep_contracts.len() == m.dependencies.len(),
            "missing dependency contracts for managed relay"
        );
        for (alias, dep) in &m.dependencies {
            ensure!(
                !alias.is_empty()
                    && alias
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "invalid dependency alias"
            );
            let dep_path = dep
                .contract
                .as_deref()
                .context("missing dependency contract path")?;
            let bytes = self
                .dep_contracts
                .get(alias)
                .context("missing dependency contract bytes")?;
            contract(&m, dep_path, bytes)?;
            files.push((format!("dep-{alias}.proto"), bytes.clone()));
        }
        Ok(files)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod verifier_config_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn verifier() -> (RealmVerifier, VerifyingKey) {
        let key = SigningKey::from_bytes(&[7; 32]).verifying_key();
        (
            RealmVerifier {
                url: "https://verifier.example/v1".into(),
                public_key: hex::encode(key.as_bytes()),
                policy_digest: hex::encode([3; 32]),
            },
            key,
        )
    }

    #[test]
    fn configured_verifier_keeps_signed_profile_values_and_sequence() -> Result<()> {
        let (verifier, key) = verifier();
        let binding = verifier_binding(Some(&verifier), 13, &key, "verifier.example")?.unwrap();
        let serialized = toml::to_string(&json!({ "verifier": binding }))?;
        let doc: toml::Value = toml::from_str(&serialized)?;
        assert_eq!(doc["verifier"]["url"].as_str(), Some(verifier.url.as_str()));
        assert_eq!(
            doc["verifier"]["public_key"].as_str(),
            Some(verifier.public_key.as_str())
        );
        assert_eq!(
            doc["verifier"]["policy_digest"].as_str(),
            Some(verifier.policy_digest.as_str())
        );
        assert_eq!(doc["verifier"]["profile_sequence"].as_integer(), Some(13));
        Ok(())
    }

    #[test]
    fn verifier_binding_rejects_unapproved_keys_and_invalid_profile_values() {
        let (valid, key) = verifier();
        let wrong_key = SigningKey::from_bytes(&[8; 32]).verifying_key();
        assert!(verifier_binding(Some(&valid), 1, &key, "other.example").is_err());
        assert!(verifier_binding(Some(&valid), 1, &wrong_key, "verifier.example").is_err());
        assert!(verifier_binding(Some(&valid), 0, &key, "verifier.example").is_err());
        for bad in [
            RealmVerifier {
                url: "http://verifier.example/v1".into(),
                ..valid.clone()
            },
            RealmVerifier {
                policy_digest: "not-a-digest".into(),
                ..valid.clone()
            },
            RealmVerifier {
                public_key: hex::encode([0; 32]),
                ..valid.clone()
            },
        ] {
            assert!(verifier_binding(Some(&bad), 1, &key, "verifier.example").is_err());
        }
        assert!(
            verifier_binding(None, 1, &key, "verifier.example")
                .unwrap()
                .is_none()
        );
    }
}
