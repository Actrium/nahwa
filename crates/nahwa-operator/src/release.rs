//! Offline approval of an already signed OCI release.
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

fn dependency_lock(folder: &Path) -> Result<Option<String>> {
    let path = folder.join("manifest.lock.toml");
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(Some(String::from_utf8(read(&path, 1 << 20)?)?)),
    }
}

pub fn approve(document: &Path, key: &Path, folder: &Path) -> Result<Value> {
    let meta = fs::symlink_metadata(key)?;
    ensure!(
        meta.mode() & 0o077 == 0 && meta.nlink() == 1,
        "operator key must be private"
    );
    let seed = read(key, 32)?;
    let key = SigningKey::from_bytes(seed.as_slice().try_into()?);
    let operator = STANDARD.encode(key.verifying_key().as_bytes());
    let r: Release = serde_json::from_value(signed_json::parse(&read(document, 65536)?)?)?;
    ensure!(
        actr_protocol::uri::ActrUri::from_domain(&r.audience)?.domain() == r.audience
            && !r.service_id.is_nil()
            && r.policy == actr_protocol::verifier::compute::POLICY_VERSION
            && r.public_only
            && operator != r.package.service.public_key
            && r.package.front.is_none()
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
    let parsed = checked.verify_metadata(&manifest, &signature)?;
    let lock = dependency_lock(folder)?;
    asp_protocol::local::checked_lock(&parsed, lock.as_deref())?;
    let mut request = json!({
        "approval":approval, "manifest":std::str::from_utf8(&manifest).context("manifest encoding")?,
        "manifest_signature":hex::encode(signature),
    });
    if let Some(raw) = lock {
        request["manifest_lock"] = Value::String(raw);
    }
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
    r.verify_selection(selected)?;
    if let Some(verifier) = &p.verifier {
        ensure!(
            verifier.key().map_err(anyhow::Error::msg)?.to_bytes() == d.verifier,
            "different Realm verifier"
        );
    }
    ensure!(
        r.policy == actr_protocol::verifier::compute::POLICY_VERSION
            && r.public_only
            && !r.service_id.is_nil()
            && d.service == r.service_id
            && d.package_ref == r.package_ref
            && d.expires_ms <= r.expires_ms
            && d.release == r.digest()?
            && d.profile == hash_bytes(&profile)
            && p.sequence == d.profile_sequence
            && p.app.name == d.realm
            && p.app.status == AppStatus::Active
            && p.policy.membership == MembershipMode::InviteOnly
            && p.provider.id == actr_protocol::uri::parse_realm_name(&d.realm)?.domain()
            && !p.signature.key_id.is_empty()
            && STANDARD
                .decode(&p.signature.value)
                .is_ok_and(|s| s.len() == 64)
            && decode_digest(&r.manifest_sha256) == Some(d.manifest)
            && decode_digest(&r.package.service.sha256) == Some(d.archive)
            && decode_digest(&r.hardware_profile_sha256) == Some(d.hardware_profile)
            && decode_digest(&r.model_sha256) == Some(d.model),
        "placement differs from release"
    );
    checked.verify_manifest_lock(
        selected,
        &read(&release.join("manifest.toml"), 1 << 20)?,
        &read(&release.join("manifest.sig"), 64)?,
        dependency_lock(release)?.as_deref(),
    )?;
    let signature = key
        .sign(&d.signing_input().map_err(anyhow::Error::msg)?)
        .to_bytes();
    d.verify(&key.verifying_key(), &signature, now_ms())
        .map_err(anyhow::Error::msg)?;
    checked.verify_committed_profile(&profile, &d, &signature, now_ms())?;
    write(&out.join("deployment.json"), jcs(&json!(d)).as_bytes())?;
    write(&out.join("deployment.sig"), &signature)?;
    Ok(json!({"deployment_sha256":hex::encode(d.digest().map_err(anyhow::Error::msg)?)}))
}
