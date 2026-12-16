//! Public metadata for the managed Test Hyper. The launcher authenticates the
//! complete archive and independently pins the verified App Profile bytes.
//! Hyper rechecks the current signed profile with the Test domain at registration.

use crate::spec::Workload;
use actr_pack::{
    ActrPackageManifest, compute_key_id,
    egress::{ACTR_CALL_CAPABILITY, HTTP_CAPABILITY, HTTPS_CAPABILITY},
    realm::check_realm_dependencies_to,
    verify_actr_package,
};
use actr_protocol::{
    app_profile::{
        AppPackageSelection, AppProfile, AppStatus, MAX_APP_PROFILE_BYTES, MembershipMode, jcs,
    },
    signed_json,
    verifier::hash_bytes,
};
use actr_service_compat::{
    ProtoFile, build_self_contained_service_spec, spec_builder::validate_oci_rpc_routes,
};
use anyhow::{Context, Result, ensure};
use asp_protocol::Deployment;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::json;
use std::path::Path;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Relay;

const MAX_METADATA: usize = 1 << 20;
const MAX_FRONT: usize = 16 << 20;

/// All paths, keys and pins come from the trusted launcher. The metadata
/// slices refer to the same verified archive held through OCI extraction.
pub struct Launch<'a> {
    pub spec: &'a Workload,
    pub root: &'a Path,
    pub run: &'a Path,
    pub unit: &'a str,
    pub uid: u32,
    pub gid: u32,
    pub guest_uid: u32,
    pub guest_gid: u32,
    pub relay_sha256: [u8; 32],
    pub deployment: &'a Deployment,
    pub profile: &'a [u8],
    pub profile_sha256: [u8; 32],
    pub publisher: &'a VerifyingKey,
    pub verifier: &'a VerifyingKey,
    pub manifest: &'a [u8],
    pub signature: &'a [u8],
    pub proto: &'a [u8],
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

fn selection(
    spec: &Workload,
    d: &Deployment,
    raw: &[u8],
    pin: [u8; 32],
) -> Result<AppPackageSelection> {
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
    let selection = p.selection.context("missing package selection")?;
    selection.check().map_err(anyhow::Error::msg)?;
    let (primary, front) = selection.selected().map_err(anyhow::Error::msg)?;
    let f = d.package.front.as_ref().context("missing Front")?;
    ensure!(
        d.realm
            .split_once('@')
            .is_some_and(|(_, domain)| domain == audience)
            && p.app.status == AppStatus::Active
            && p.policy.membership == MembershipMode::InviteOnly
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
            && !d.open_join,
        "unexpected Test domain, endpoints or membership"
    );
    ensure!(
        d.package.profile == "actr.container/1"
            && d.package.publisher_id.is_none()
            && d.dependencies.is_empty()
            && d.public_https.is_empty()
            && d.http_terminals.is_empty()
            && d.workload_config.is_empty()
            && primary.r#type == spec.service
            && primary.dependencies.is_empty()
            && d.package.service.actor_type == spec.service
            && primary.fixed_digest() == Some(d.package.service.sha256.as_str())
            && front.r#type == spec.front
            && f.actor_type == spec.front
            && front.dependencies.len() == 1
            && front.dependencies.get(&spec.dependency) == Some(&selection.primary_package)
            && front.fixed_digest() == Some(f.sha256.as_str()),
        "unexpected protected deployment or package selection"
    );
    Ok(selection)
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

fn front_lock(bytes: &[u8], spec: &Workload, service_name: &str, proto: &str) -> Result<()> {
    let routes = validate_oci_rpc_routes(proto)?;
    ensure!(
        spec.routes.iter().all(|route| routes.contains(route)),
        "unauthenticated RPC route"
    );
    // Resolve from the signed source only. Imports must never cause reads
    // outside the approved contract.
    let export = build_self_contained_service_spec(
        service_name,
        ProtoFile {
            name: spec
                .contract
                .rsplit('/')
                .next()
                .context("missing contract filename")?
                .into(),
            content: proto.to_owned(),
            path: None,
        },
    )?;
    let [file] = export.protobufs.as_slice() else {
        anyhow::bail!("expected one RPC export")
    };
    let lock: toml::Value = toml::from_str(std::str::from_utf8(bytes)?)?;
    let deps = lock
        .get("dependency")
        .and_then(|d| d.as_array())
        .context("missing lock dependencies")?;
    ensure!(deps.len() == 1, "unexpected lock dependencies");
    let dep = &deps[0];
    let field = |name: &str| dep.get(name).and_then(|v| v.as_str());
    ensure!(
        lock.get("metadata")
            .and_then(|m| m.get("version"))
            .and_then(|v| v.as_integer())
            == Some(2)
            && field("name") == Some(service_name)
            && field("actr_type") == Some(spec.service.as_str())
            && field("alias") == Some(spec.dependency.as_str())
            && field("fingerprint") == Some(export.fingerprint.as_str())
            && dep
                .get("files")
                .and_then(|v| v.as_array())
                .is_some_and(|files| files.len() == 1
                    && files[0].get("path").and_then(|v| v.as_str())
                        == Some(spec.contract.as_str())
                    && files[0].get("fingerprint").and_then(|v| v.as_str())
                        == Some(file.fingerprint.as_str())),
        "unexpected Front dependency lock"
    );
    Ok(())
}

impl Launch<'_> {
    /// Return exactly the files visible to Hyper. Never pass the full task,
    /// agent credentials, model tree, or the workload's private control socket.
    pub fn metadata(&self, front: &[u8]) -> Result<Vec<(&'static str, Vec<u8>)>> {
        ensure!(
            !self.publisher.is_weak()
                && !self.verifier.is_weak()
                && self.publisher != self.verifier,
            "invalid trust anchors"
        );
        let spec = self.spec;
        spec.validate()?;
        let d = self.deployment;
        let selection = selection(spec, d, self.profile, self.profile_sha256)?;
        let service = &d.package.service;
        let selected = d.package.front.as_ref().context("missing Front")?;
        let key_id = compute_key_id(self.publisher.as_bytes());
        let public_key = STANDARD.encode(self.publisher.as_bytes());
        ensure!(
            service.key_id == key_id
                && service.public_key == public_key
                && selected.key_id == key_id
                && selected.public_key == public_key,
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
        let oci = m.workload.oci.as_ref().context("missing OCI descriptor")?;
        let mut grants = m.host.required_capabilities.clone();
        grants.sort();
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
                && m.dependencies.is_empty()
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
                && grants == ["actr.receive", "fs.data.read-only", "gpu.cuda"],
            "unexpected service capabilities or entry"
        );
        contract(&m, &spec.contract, self.proto)?;
        ensure!(
            front.len() <= MAX_FRONT && hex::encode(hash_bytes(front)) == selected.sha256,
            "unexpected Front archive"
        );
        let f = verify_actr_package(front, self.publisher)?.manifest;
        let binding = f
            .dependencies
            .get(&spec.dependency)
            .context("missing Front binding")?;
        ensure!(
            f.actr_type() == spec.front
                && f.signature.key_id == key_id
                && f.workload.profile == "keel.guest/1"
                && f.workload.entry == spec.front_entry
                && f.workload.config.is_empty()
                && f.workload.http.is_empty()
                && !f
                    .host
                    .required_capabilities
                    .iter()
                    .chain(&f.host.optional_capabilities)
                    .any(|c| matches!(
                        c.as_str(),
                        HTTP_CAPABILITY | HTTPS_CAPABILITY | ACTR_CALL_CAPABILITY
                    ))
                && f.dependencies.len() == 1
                && binding.required
                && binding.actr == format!("{}/{}", m.actr.publisher, m.actr.name)
                && binding.version == format!("={}", m.actr.version)
                && binding.contract.as_deref() == Some(spec.contract.as_str()),
            "wrong signed Front or dependency"
        );
        contract(&f, &spec.contract, self.proto)?;
        ensure!(
            f.files
                .iter()
                .any(|file| file.path == "manifest.lock.toml" && file.role == "lock"),
            "missing signed Front lock"
        );
        front_lock(
            &f.read_declared_file(front, "manifest.lock.toml", MAX_METADATA)?,
            spec,
            &m.actr.name,
            std::str::from_utf8(self.proto)?,
        )?;
        check_realm_dependencies_to(
            &selection,
            &selection.front_package,
            &f,
            &selection.primary_package,
            &m,
            &[(spec.dependency.clone(), spec.service.clone())].into(),
        )?;
        let config = toml::to_string(&json!({
            "edition":1, "package":{"path":"detached.actr"},
            "deployment":{"realm":d.realm}, "issuer_endpoint":{"url":d.issuer},
            "signaling":{"url":d.signaling}, "discovery":{"visible":true},
            "acl":{"rules":[{"permission":"allow","type":spec.front,"realm":"self"}]},
            "hyper":{"data_dir":self.root.join("actor-state"),
                "storage_root":self.root.join("actor-state/storage"),
                "trust":{"kind":"static","pubkey_b64":public_key}}
        }))?;
        let front_config = toml::to_string(&json!({
            "edition":1, "package":{"path":"front.actr"},
            "deployment":{"realm":d.realm}, "issuer_endpoint":{"url":d.issuer},
            "signaling":{"url":d.signaling}, "discovery":{"visible":false},
            "acl":{"rules":[{"permission":"allow","type":spec.service,"realm":"self"}]},
            "hyper":{"data_dir":self.root.join("actor-state/front"),
                "storage_root":self.root.join("actor-state/front/storage"),
                "trust":{"kind":"static","pubkey_b64":public_key}}
        }))?;
        let meta = jcs(&json!({
            "audience":actr_protocol::uri::parse_realm_name(&d.realm)?.domain(),
            "package":d.package, "realm":d.realm, "issuer":d.issuer, "signaling":d.signaling,
            "open_join":false, "profile_sequence":d.profile_sequence,
            "routes":spec.routes,"model_index":spec.index,"front_mode":spec.front_mode,
            "profile_sha256":hex::encode(self.profile_sha256)
        }));
        Ok(vec![
            ("actr.toml", config.into_bytes()),
            ("front.toml", front_config.into_bytes()),
            ("front.actr", front.to_vec()),
            ("deployment.json", meta.into_bytes()),
            ("manifest.toml", self.manifest.to_vec()),
            ("manifest.sig", self.signature.to_vec()),
            ("contract.proto", self.proto.to_vec()),
            ("profile.json", self.profile.to_vec()),
            (
                "runtime.sha256",
                hex::encode(self.relay_sha256).into_bytes(),
            ),
            (
                "verifier.pub",
                hex::encode(self.verifier.as_bytes()).into_bytes(),
            ),
        ])
    }
}

#[cfg(test)]
mod tests;
