//! Offline approval of an already signed OCI release and its paired Front.
use actr_protocol::{
    app_profile::{AppProfile, AppStatus, MembershipMode, jcs},
    signed_json,
    verifier::{decode_digest, now_ms},
};
use anyhow::{Context, Result, ensure};
use asp_protocol::local::Release;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    let md = fs::symlink_metadata(path)?;
    ensure!(
        md.is_file() && md.len() <= limit,
        "unexpected approval input"
    );
    let file = File::open(path)?;
    let open = file.metadata()?;
    ensure!(
        open.ino() == md.ino() && open.dev() == md.dev(),
        "changed input"
    );
    file.take(limit + 1).read_to_end(&mut raw)?;
    ensure!(
        raw.len() as u64 == md.len(),
        "changed approval input length"
    );
    Ok(raw)
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

pub fn approve(document: &Path, key: &Path, folder: &Path) -> Result<Value> {
    let meta = fs::symlink_metadata(key)?;
    ensure!(
        meta.mode() & 0o077 == 0 && meta.nlink() == 1,
        "operator key must be private"
    );
    let seed = read(key, 32)?;
    let key = SigningKey::from_bytes(seed.as_slice().try_into()?);
    let r: Release = serde_json::from_value(signed_json::parse(&read(document, 65536)?)?)?;
    ensure!(
        actr_protocol::uri::ActrUri::from_domain(&r.audience)?.domain() == r.audience
            && r.policy == actr_protocol::verifier::compute::POLICY_VERSION
            && r.public_only
            && STANDARD.encode(key.verifying_key().as_bytes()) != r.package.service.public_key
            && r.package
                .front
                .as_ref()
                .is_some_and(|f| f.public_key != STANDARD.encode(key.verifying_key().as_bytes()))
            && decode_digest(&r.hardware_profile_sha256).is_some(),
        "unapproved Test placement"
    );
    let pool = r.pool_id;
    let digest = hex::encode(r.digest()?);
    let approval = r.sign(&key)?;
    let checked = approval.verify(
        &key.verifying_key(),
        pool,
        &approval.release.audience,
        now_ms(),
    )?;
    let manifest = read(&folder.join("manifest.toml"), 1 << 20)?;
    let signature = read(&folder.join("manifest.sig"), 64)?;
    let front = read(&folder.join("front.actr"), 16 << 20)?;
    checked.verify_metadata(&manifest, &signature, &front)?;
    let request = json!({
        "approval":approval, "manifest":std::str::from_utf8(&manifest).context("manifest encoding")?,
        "manifest_signature":hex::encode(signature),"front":STANDARD.encode(front),
    });
    write(
        &folder.join("approval.json"),
        jcs(&request["approval"]).as_bytes(),
    )?;
    write(&folder.join("prepare.json"), jcs(&request).as_bytes())?;
    write(
        &folder.join("operator.pub"),
        hex::encode(key.verifying_key().as_bytes()).as_bytes(),
    )?;
    Ok(json!({"approved_release":digest,"signed_metadata_only":true}))
}

/// Sign the exact target assignment only after checking the release signed
/// by the same offline operator and the approved, public Test profile.
pub fn deployment(document: &Path, key: &Path, release: &Path, out: &Path) -> Result<Value> {
    use actr_protocol::verifier::{compute::execution::Deployment, hash_bytes};
    use asp_protocol::local::SignedRelease;
    use ed25519_dalek::Signer;
    let meta = key.symlink_metadata()?;
    ensure!(
        meta.mode() & 0o077 == 0 && meta.nlink() == 1,
        "operator key must be private"
    );
    let key = SigningKey::from_bytes(read(key, 32)?.as_slice().try_into()?);
    let d: Deployment = serde_json::from_value(signed_json::parse(&read(document, 65536)?)?)?;
    let signed: SignedRelease = serde_json::from_value(signed_json::parse(&read(
        &release.join("approval.json"),
        65536,
    )?)?)?;
    let checked = signed.verify(
        &key.verifying_key(),
        d.pool,
        &signed.release.audience,
        now_ms(),
    )?;
    let r = checked.release();
    let profile = read(&release.join("profile.json"), 512 << 10)?;
    // This offline step binds the reviewed Profile bytes. The Verifier
    // authenticates the current Profile against its independent Realm root.
    let p: AppProfile = serde_json::from_value(signed_json::parse(&profile)?)?;
    p.validate_fields(&d.realm).map_err(anyhow::Error::msg)?;
    let selected = p.selection.as_ref().context("missing Profile selection")?;
    selected.check().map_err(anyhow::Error::msg)?;
    let (service, front) = selected.selected().map_err(anyhow::Error::msg)?;
    let approved_front = r.package.front.as_ref().context("missing approved Front")?;
    if let Some(verifier) = &p.verifier {
        ensure!(
            verifier.key().map_err(anyhow::Error::msg)?.to_bytes() == d.verifier,
            "different Realm verifier"
        );
    }
    ensure!(
        r.policy == actr_protocol::verifier::compute::POLICY_VERSION
            && r.public_only
            && d.expires_ms <= r.expires_ms
            && d.release == r.digest()?
            && d.profile == hash_bytes(&profile)
            && p.sequence == d.profile_sequence
            && p.app.name == d.realm
            && p.app.status == AppStatus::Active
            && p.policy.membership == MembershipMode::InviteOnly
            && p.provider.id == r.audience
            && !p.signature.key_id.is_empty()
            && STANDARD
                .decode(&p.signature.value)
                .is_ok_and(|s| s.len() == 64)
            && service.r#type == r.package.service.actor_type
            && service.fixed_digest() == Some(r.package.service.sha256.as_str())
            && front.r#type == approved_front.actor_type
            && front.fixed_digest() == Some(approved_front.sha256.as_str())
            && d.realm
                .split_once('@')
                .is_some_and(|(_, domain)| domain == r.audience)
            && decode_digest(&r.manifest_sha256) == Some(d.manifest)
            && decode_digest(&r.package.service.sha256) == Some(d.archive)
            && decode_digest(&r.hardware_profile_sha256) == Some(d.hardware_profile)
            && decode_digest(&r.model_sha256) == Some(d.model),
        "placement differs from release"
    );
    checked.verify_metadata(
        &read(&release.join("manifest.toml"), 1 << 20)?,
        &read(&release.join("manifest.sig"), 64)?,
        &read(&release.join("front.actr"), 16 << 20)?,
    )?;
    let signature = key
        .sign(&d.signing_input().map_err(anyhow::Error::msg)?)
        .to_bytes();
    d.verify(&key.verifying_key(), &signature, now_ms())
        .map_err(anyhow::Error::msg)?;
    write(&out.join("deployment.json"), jcs(&json!(d)).as_bytes())?;
    write(&out.join("deployment.sig"), &signature)?;
    Ok(json!({"deployment_sha256":hex::encode(d.digest().map_err(anyhow::Error::msg)?)}))
}
