//! Public metadata for the managed Test Hyper. The launcher authenticates the
//! complete archive and independently pins the verified App Profile bytes.
//! Hyper rechecks the current signed profile with the Test domain at registration.

use crate::spec::Workload;
use actr_pack::{ActrPackageManifest, compute_key_id};
use actr_protocol::{
    app_profile::{AppProfile, AppStatus, MAX_APP_PROFILE_BYTES, MembershipMode, jcs},
    signed_json,
    verifier::hash_bytes,
};
use actr_service_compat::spec_builder::validate_oci_rpc_routes;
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
    pub hardware_profile: [u8; 32],
    pub instance: uuid::Uuid,
    pub deployment_digest: [u8; 32],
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

fn selection(spec: &Workload, d: &Deployment, raw: &[u8], pin: [u8; 32]) -> Result<()> {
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
    let client = d.package.front.as_ref().context("missing approved Front")?;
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
            && !d.open_join
            && d.generate_peer_acl,
        "unexpected Test domain, endpoints or membership"
    );
    ensure!(
        d.package.profile == "actr.container/1"
            && d.package.publisher_id.is_none()
            && d.dependencies.is_empty()
            && d.public_https.is_empty()
            && d.http_terminals.is_empty()
            && d.workload_config.is_empty()
            && selection.packages.len() == 2
            && front.local_path.is_none()
            && front.dependencies.len() == 1
            && front.dependencies.get("service") == Some(&selection.primary_package)
            && front.r#type == spec.caller_type
            && front.r#type == client.actor_type
            && front.fixed_digest() == Some(client.sha256.as_str())
            && primary.href == d.service_href
            && primary.r#type == spec.service
            && primary.dependencies.is_empty()
            && d.package.service.actor_type == spec.service
            && primary.fixed_digest() == Some(d.package.service.sha256.as_str()),
        "unexpected protected deployment or package selection"
    );
    Ok(())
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
    pub fn metadata(&self) -> Result<Vec<(&'static str, Vec<u8>)>> {
        ensure!(
            !self.publisher.is_weak()
                && !self.verifier.is_weak()
                && self.publisher != self.verifier
                && self.hardware_profile != [0; 32]
                && !self.instance.is_nil()
                && self.deployment_digest != [0; 32],
            "invalid trust anchors"
        );
        let spec = self.spec;
        spec.validate()?;
        let d = self.deployment;
        selection(spec, d, self.profile, self.profile_sha256)?;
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
        let available = validate_oci_rpc_routes(std::str::from_utf8(self.proto)?)?;
        ensure!(
            spec.routes.iter().all(|route| available.contains(route)),
            "undeclared RPC route"
        );
        let config = toml::to_string(&json!({
            "edition":1, "package":{"path":"detached.actr"},
            "deployment":{"realm":d.realm}, "issuer_endpoint":{"url":d.issuer},
            "signaling":{"url":d.signaling}, "discovery":{"visible":true},
            "acl":{"rules":[{"permission":"allow","type":spec.caller_type,"realm":"self"}]},
            "hyper":{"data_dir":self.root.join("actor-state"),
                "storage_root":self.root.join("actor-state/storage"),
                "trust":{"kind":"static","pubkey_b64":public_key}}
        }))?;
        let meta = jcs(&json!({
            "instance":self.instance,"deployment_digest":hex::encode(self.deployment_digest),
            "audience":actr_protocol::uri::parse_realm_name(&d.realm)?.domain(),
            "package":{"service":d.package.service}, "realm":d.realm, "issuer":d.issuer, "signaling":d.signaling,
            "open_join":false, "profile_sequence":d.profile_sequence,
            "routes":spec.routes,"model_index":spec.index,"format":"nahwa.managed-service/3",
            "profile_sha256":hex::encode(self.profile_sha256),"hardware_profile":hex::encode(self.hardware_profile)
        }));
        Ok(vec![
            ("actr.toml", config.into_bytes()),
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
