//! Offline approval of an already signed OCI release.
use actr_protocol::{
    app_profile::{AppPackageSelection, AppProfile, AppStatus, jcs},
    signed_json,
    verifier::{RealmVerifier, decode_digest, now_ms},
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

pub(super) fn check_test_policy(r: &Release) -> Result<()> {
    ensure!(
        r.policy == actr_protocol::verifier::compute::POLICY_VERSION
            && r.public_only
            && !r.service_id.is_nil()
            && r.package.front.is_none()
            && decode_digest(&r.hardware_profile_sha256).is_some_and(|digest| digest != [0; 32]),
        "unapproved Test policy"
    );
    Ok(())
}

pub(super) fn require_measured_rpc(
    selection: &AppPackageSelection,
    package_ref: &str,
    verifier: Option<&RealmVerifier>,
    verifier_key: &[u8; 32],
) -> Result<()> {
    selection.check().map_err(anyhow::Error::msg)?;
    let target = selection
        .packages
        .get(package_ref)
        .context("missing approved Service reference")?;
    ensure!(
        package_ref != selection.front_package.as_str()
            && target.extensions.get("measured_rpc") == Some(&Value::Bool(true)),
        "approved Service must require measured RPC"
    );
    let verifier = verifier.context("missing Realm verifier")?;
    verifier.validate().map_err(anyhow::Error::msg)?;
    ensure!(
        verifier.key().map_err(anyhow::Error::msg)?.to_bytes() == *verifier_key
            && verifier.policy_bytes().map_err(anyhow::Error::msg)? != [0; 32],
        "different Realm verifier"
    );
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
    let operator = STANDARD.encode(key.verifying_key().as_bytes());
    let r: Release = serde_json::from_value(signed_json::parse(&read(document, 65536)?)?)?;
    check_test_policy(&r)?;
    ensure!(
        actr_protocol::uri::ActrUri::from_domain(&r.audience)?.domain() == r.audience
            && operator != r.package.service.public_key,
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
    if let Some(raw) = lock.as_deref() {
        asp_protocol::local::checked_lock(&parsed, Some(raw))?;
    }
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
    check_test_policy(r)?;
    let profile = read(&release.join("profile.json"), 512 << 10)?;
    // This offline step binds the reviewed Profile bytes. The Verifier
    // authenticates the current Profile against its independent Realm root.
    let p: AppProfile = serde_json::from_value(signed_json::parse(&profile)?)?;
    p.validate_fields(&d.realm).map_err(anyhow::Error::msg)?;
    let selected = p.selection.as_ref().context("missing Profile selection")?;
    r.verify_selection(selected)?;
    require_measured_rpc(selected, &r.package_ref, p.verifier.as_ref(), &d.verifier)?;
    ensure!(
        d.service == r.service_id
            && d.package_ref == r.package_ref
            && d.release == r.digest()?
            && d.profile == hash_bytes(&profile)
            && p.sequence == d.profile_sequence
            && p.app.name == d.realm
            && p.app.status == AppStatus::Active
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
    let manifest = read(&release.join("manifest.toml"), 1 << 20)?;
    let sig = read(&release.join("manifest.sig"), 64)?;
    if let Some(lock) = dependency_lock(release)? {
        checked.verify_manifest_lock(selected, &manifest, &sig, Some(&lock))?;
    } else {
        checked.verify_manifest_selection(selected, &manifest, &sig)?;
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use asp_protocol::{Artifact, Package, Resources};
    use uuid::Uuid;

    fn release_fixture() -> Release {
        Release {
            audience: "example.test".into(),
            pool_id: Uuid::from_u128(1),
            service_id: Uuid::from_u128(2),
            package_ref: "service".into(),
            issued_ms: 1,
            generation: 1,
            policy: actr_protocol::verifier::compute::POLICY_VERSION.into(),
            public_only: true,
            guest_log: false,
            package: Package {
                name: "test".into(),
                profile: "actr.container/1".into(),
                service: Artifact {
                    sha256: "aa".repeat(32),
                    actor_type: "publisher.example/service@1.0.0".into(),
                    public_key: String::new(),
                    key_id: String::new(),
                },
                front: None,
                publisher_id: None,
            },
            size: 1,
            resources: Resources {
                cpu_millis: 1,
                memory_bytes: 1,
                storage_bytes: 1,
            },
            manifest_sha256: "11".repeat(32),
            oci_sha256: "22".repeat(32),
            rpc_sha256: "33".repeat(32),
            model_sha256: "44".repeat(32),
            hardware_profile_sha256: "55".repeat(32),
        }
    }

    #[test]
    fn release_policy_allows_guest_log_and_rejects_policy_downgrades() {
        let valid = release_fixture();
        check_test_policy(&valid).unwrap();
        let mut with_log = valid.clone();
        with_log.guest_log = true;
        check_test_policy(&with_log).unwrap();
        for change in [
            (|r: &mut Release| r.public_only = false) as fn(&mut Release),
            |r| r.policy = "default-v0".into(),
            |r| r.service_id = Uuid::nil(),
            |r| r.package.front = Some(r.package.service.clone()),
            |r| r.hardware_profile_sha256 = "00".repeat(32),
            |r| r.hardware_profile_sha256 = "AA".repeat(32),
        ] {
            let mut invalid = valid.clone();
            change(&mut invalid);
            assert!(check_test_policy(&invalid).is_err());
        }
    }

    #[test]
    fn deployment_requires_the_selected_service_and_verifier_to_require_measured_rpc() {
        let key = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        let verifier = RealmVerifier {
            url: "https://verifier.example".into(),
            public_key: hex::encode(key),
            policy_digest: "11".repeat(32),
        };
        let selection: AppPackageSelection = serde_json::from_value(json!({
            "primary_package":"service", "front_package":"front", "packages":{
                "service":{"href":"https://publisher.example/service.actr", "sha256":"aa".repeat(32),
                    "type":"publisher.example/service@1.0.0", "measured_rpc":true},
                "front":{"href":"https://publisher.example/front.actr", "sha256":"bb".repeat(32),
                    "type":"publisher.example/front@1.0.0", "dependencies":{"service":"service"}}
            }
        }))
        .unwrap();
        require_measured_rpc(&selection, "service", Some(&verifier), &key).unwrap();
        assert!(require_measured_rpc(&selection, "service", None, &key).is_err());
        assert!(require_measured_rpc(&selection, "service", Some(&verifier), &[9; 32]).is_err());
        assert!(require_measured_rpc(&selection, "front", Some(&verifier), &key).is_err());
        assert!(require_measured_rpc(&selection, "missing", Some(&verifier), &key).is_err());
        for value in [Value::Null, json!(false), json!("true"), json!(1)] {
            let mut invalid = selection.clone();
            invalid
                .packages
                .get_mut("service")
                .unwrap()
                .extensions
                .insert("measured_rpc".into(), value);
            invalid
                .packages
                .get_mut("front")
                .unwrap()
                .extensions
                .insert("measured_rpc".into(), json!(true));
            assert!(require_measured_rpc(&invalid, "service", Some(&verifier), &key).is_err());
        }
        let mut absent = selection.clone();
        absent
            .packages
            .get_mut("service")
            .unwrap()
            .extensions
            .remove("measured_rpc");
        assert!(require_measured_rpc(&absent, "service", Some(&verifier), &key).is_err());
        let mut invalid = verifier.clone();
        invalid.policy_digest = "00".repeat(32);
        assert!(require_measured_rpc(&selection, "service", Some(&invalid), &key).is_err());
        invalid = verifier;
        invalid.url = "http://verifier.example".into();
        assert!(require_measured_rpc(&selection, "service", Some(&invalid), &key).is_err());
    }
}
