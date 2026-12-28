//! Cold verification and rootless unpack. This route never publishes a model.
use actr_protocol::{
    app_profile::{AppPackageSelection, AppProfile},
    signed_json,
    verifier::{RealmVerifier, decode_digest, hash_bytes},
};
use anyhow::{Context, Result, ensure};
use asp_protocol::local::Release;
use nahwa_evidence::hex_bytes;
use nahwa_launcher::workload::SpoolApproval;
use nahwa_launcher::{
    package::{Expected, Package, Unpack},
    spec::Workload,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

const AUTHORITY_CACHE: Duration = Duration::from_secs(5);

#[derive(Default)]
struct CurrentAuthority(Mutex<Option<Instant>>);

impl CurrentAuthority {
    fn check(&self, verify: impl FnOnce() -> Result<()>) -> Result<()> {
        let mut last = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?;
        if last.is_some_and(|at| at.elapsed() < AUTHORITY_CACHE) {
            return Ok(());
        }
        *last = None;
        let start = Instant::now();
        verify()?;
        ensure!(
            start.elapsed() < AUTHORITY_CACHE,
            "authority check timed out"
        );
        *last = Some(start);
        Ok(())
    }
}

fn check_test_policy(r: &Release) -> Result<()> {
    ensure!(
        r.policy == actr_protocol::verifier::compute::POLICY_VERSION
            && r.public_only
            && !r.guest_log
            && !r.service_id.is_nil()
            && r.package.front.is_none()
            && decode_digest(&r.hardware_profile_sha256).is_some_and(|digest| digest != [0; 32]),
        "unapproved Test policy"
    );
    Ok(())
}

fn require_measured_rpc(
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    audience: String,
    policy: String,
    pool: Uuid,
    hardware: String,
    guest: String,
    bwrap: String,
    umoci: String,
    uid: u32,
    gid: u32,
}

fn matches_service(pin: &[u8], approved: Uuid) -> bool {
    !approved.is_nil()
        && std::str::from_utf8(pin).is_ok_and(|s| s.trim_end_matches('\n') == approved.to_string())
}

pub(super) async fn check(root: &Path, policy: &Path) -> Result<Value> {
    ensure!(
        root.canonicalize()? == root
            && root.parent() == Some(Path::new("/data"))
            && root.metadata()?.uid() == 0
            && root.metadata()?.mode() & 0o022 == 0,
        "untrusted spool root"
    );
    let read = |path: &Path, max: u64| -> Result<Vec<u8>> {
        ensure!(
            path.is_absolute() && path.canonicalize()? == path,
            "unexpected verification path"
        );
        for dir in path.ancestors().skip(1) {
            let meta = dir.symlink_metadata()?;
            ensure!(
                meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
                "untrusted verification directory"
            );
        }
        let md = path.symlink_metadata()?;
        ensure!(
            md.uid() == 0
                && md.mode() & 0o022 == 0
                && md.is_file()
                && md.len() <= max
                && md.nlink() == 1,
            "unexpected verification input"
        );
        let file = fs::File::open(path)?;
        let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec());
        ensure!(
            stamp(&file.metadata()?) == stamp(&md),
            "verification file changed"
        );
        let mut bytes = Vec::new();
        (&file).take(max + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == md.len() && stamp(&file.metadata()?) == stamp(&md),
            "verification file changed during read"
        );
        Ok(bytes)
    };
    let spec_path = root.join("control/workload.json");
    ensure!(
        spec_path.symlink_metadata()?.mode() & 0o222 == 0,
        "writable workload policy"
    );
    let spec: Workload =
        serde_json::from_value(signed_json::parse(&read(&spec_path, 128 << 10)?)?)?;
    spec.validate()?;
    let pins: Pins = serde_json::from_value(signed_json::parse(&read(policy, 4096)?)?)?;
    let scope = SpoolApproval::current(root)
        .context("check-spool requires a current ASP-approved operation")?;
    let release = &scope.direct().release;
    let deployment = &scope.direct().deployment;
    ensure!(
        release.pool_id == pins.pool && release.audience == pins.audience,
        "different pool or ASP provider"
    );
    check_test_policy(release)?;
    let profile = scope.profile();
    let profile_document: AppProfile = serde_json::from_value(signed_json::parse(profile)?)?;
    require_measured_rpc(
        profile_document
            .selection
            .as_ref()
            .context("missing Profile selection")?,
        &release.package_ref,
        profile_document.verifier.as_ref(),
        &deployment.verifier,
    )?;
    let service_id = read(&root.join("control/service.id"), 64)?;
    ensure!(
        matches_service(&service_id, release.service_id),
        "approval does not match the provisioned Service"
    );
    ensure!(
        release.policy == pins.policy
            && release.public_only
            && release.package.front.is_none()
            && release.package.service.actor_type == spec.service
            && release.hardware_profile_sha256 == pins.hardware
            && deployment.guest == hex_bytes(&pins.guest)?,
        "wrong public Test policy"
    );
    ensure!(
        root == Path::new("/data").join(format!("nahwa-{}", release.service_id.simple())),
        "approval does not match the provisioned Service root"
    );
    let authority = CurrentAuthority::default();
    let current = || {
        scope.check_local()?;
        authority.check(|| scope.check_online())
    };
    current()?;
    let run = root.join(format!("check-{}", Uuid::new_v4().simple()));
    let create = |p: &Path, mode: u32| -> Result<()> {
        fs::create_dir(p)?;
        fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
        Ok(())
    };
    create(&run, 0o711)?;
    create(&run.join("bundle"), 0o755)?;
    let package = Package::open(
        root,
        &run,
        Expected {
            spec: &spec,
            size: release.size,
            artifact: &release.package.service,
            manifest_sha256: hex_bytes(&release.manifest_sha256)?,
            model_sha256: hex_bytes(&release.model_sha256)?,
            oci_sha256: hex_bytes(&release.oci_sha256)?,
            guest_sha256: hex_bytes(&pins.guest)?,
        },
        current,
    )?;
    release.verify_manifest_lock(
        profile_document
            .selection
            .as_ref()
            .context("missing Profile selection")?,
        package.manifest(),
        package.signature(),
        package.lock().map(std::str::from_utf8).transpose()?,
    )?;
    package
        .unpack(
            Unpack {
                uid: pins.uid,
                gid: pins.gid,
                bwrap_sha256: hex_bytes(&pins.bwrap)?,
                umoci_sha256: hex_bytes(&pins.umoci)?,
            },
            current,
        )
        .await?;
    let entry = run.join("bundle/rootfs").join(&spec.entry[1..]);
    ensure!(
        hex::encode(hash_bytes(&read(&entry, 256 << 20)?)) == pins.guest,
        "unpacked entry changed"
    );
    scope.check_online()?;
    Ok(
        json!({"scope":"cold-unpack","verified":true,"model_bytes":package.model_bytes(),
        "runtime_bytes":package.runtime_bytes(),"runtime_sha256":hex::encode(package.runtime_digest()),
        "archive_bytes":release.size,"manifest_sha256":release.manifest_sha256,
        "archive_sha256":release.package.service.sha256,"model_published":false,"admission":false}),
    )
}

#[test]
fn spool_requires_the_reserved_service_identity() {
    let id = Uuid::from_u128(19);
    assert!(matches_service(id.to_string().as_bytes(), id));
    assert!(matches_service(format!("{id}\n").as_bytes(), id));
    assert!(!matches_service(id.simple().to_string().as_bytes(), id));
    assert!(!matches_service(
        id.to_string().as_bytes(),
        Uuid::from_u128(20)
    ));
    assert!(!matches_service(
        Uuid::nil().to_string().as_bytes(),
        Uuid::nil()
    ));
}

#[test]
fn spool_authority_fails_closed_after_rejection_or_disconnect() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let authority = CurrentAuthority::default();
    let calls = AtomicUsize::new(0);
    let success = || {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    authority.check(success)?;
    authority.check(success)?;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    *authority.0.lock().unwrap() = Instant::now().checked_sub(AUTHORITY_CACHE);
    assert!(authority.check(|| anyhow::bail!("revoked")).is_err());
    assert!(authority.check(|| anyhow::bail!("disconnected")).is_err());
    authority.check(success)?;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use asp_protocol::{Artifact, Package, Resources};
    use ed25519_dalek::SigningKey;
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
    fn release_policy_rejects_guest_log_and_policy_downgrades() {
        let valid = release_fixture();
        check_test_policy(&valid).unwrap();
        let mut with_log = valid.clone();
        with_log.guest_log = true;
        assert!(check_test_policy(&with_log).is_err());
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
