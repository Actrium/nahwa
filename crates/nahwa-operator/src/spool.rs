//! Cold verification and rootless unpack. This route never publishes a model.
use actr_protocol::{
    app_profile::AppProfile,
    signed_json,
    verifier::{compute::execution::Deployment, hash_bytes, now_ms},
};
use anyhow::{Context, Result, ensure};
use asp_protocol::local::SignedRelease;
use ed25519_dalek::VerifyingKey;
use nahwa_evidence::hex_bytes;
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
    process::{Command, Stdio},
    sync::Mutex,
    thread,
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

fn verify_current(service: Uuid, deployment_sha256: &[u8; 32]) -> Result<()> {
    run_current(
        Path::new("/usr/local/libexec/nahwa-provision"),
        service,
        deployment_sha256,
        AUTHORITY_CACHE,
    )
}

fn run_current(
    program: &Path,
    service: Uuid,
    deployment_sha256: &[u8; 32],
    timeout: Duration,
) -> Result<()> {
    let start = Instant::now();
    let mut child = Command::new(program)
        .args([
            "verify-current",
            &service.to_string(),
            &hex::encode(deployment_sha256),
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("current authorization unavailable")?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                ensure!(start.elapsed() < timeout, "current authorization timed out");
                ensure!(status.success(), "current authorization refused");
                return Ok(());
            }
            Ok(None) if start.elapsed() < timeout => {
                thread::sleep(Duration::from_millis(25));
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                if let Err(error) = result {
                    return Err(error.into());
                }
                anyhow::bail!("current authorization timed out");
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    operator: String,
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
    let operator = VerifyingKey::from_bytes(&hex_bytes(&pins.operator)?)?;
    let dir = root.join("control/release");
    let approved = read(&dir.join("approval.json"), 65_536)?;
    let signed: SignedRelease = serde_json::from_slice(&approved)?;
    let valid = signed.verify(&operator, pins.pool, &pins.audience, now_ms())?;
    let release = valid.release();
    super::release::check_test_policy(release)?;
    let deployment_raw = read(&dir.join("deployment.json"), 65_536)?;
    let deployment: Deployment = serde_json::from_value(signed_json::parse(&deployment_raw)?)?;
    let deployment_sig = read(&dir.join("deployment.sig"), 64)?;
    let profile = read(&dir.join("profile.json"), 512 * 1024)?;
    valid.verify_committed_profile(&profile, &deployment, &deployment_sig, now_ms())?;
    let profile_document: AppProfile = serde_json::from_value(signed_json::parse(&profile)?)?;
    super::release::require_measured_rpc(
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
    let scope = || -> Result<[[u8; 32]; 4]> {
        Ok([
            hash_bytes(&read(&dir.join("approval.json"), 65_536)?),
            hash_bytes(&read(&dir.join("deployment.json"), 65_536)?),
            hash_bytes(&read(&dir.join("deployment.sig"), 64)?),
            hash_bytes(&read(&dir.join("profile.json"), 512 * 1024)?),
        ])
    };
    let expected = [
        hash_bytes(&approved),
        hash_bytes(&deployment_raw),
        hash_bytes(&deployment_sig),
        hash_bytes(&profile),
    ];
    ensure!(scope()? == expected, "local authorization changed");
    let authority = CurrentAuthority::default();
    let current = || {
        ensure!(scope()? == expected, "local authorization changed");
        authority.check(|| {
            verify_current(release.service_id, &expected[1])?;
            ensure!(scope()? == expected, "local authorization changed");
            Ok(())
        })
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
    valid.verify_metadata(package.manifest(), package.signature())?;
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
    current()?;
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

#[test]
fn spool_authority_rejects_failed_or_stalled_helper() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let program = temp.path().join("authority");
    let service = Uuid::from_u128(7);
    let deployment_sha256 = [3; 32];
    fs::write(
        &program,
        format!(
            "#!/bin/sh\ntest \"$1\" = verify-current && test \"$2\" = {service} && test \"$3\" = {}\n",
            hex::encode(deployment_sha256)
        ),
    )?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;
    run_current(
        &program,
        service,
        &deployment_sha256,
        Duration::from_secs(1),
    )?;
    fs::write(&program, "#!/bin/sh\nexit 1\n")?;
    assert!(
        run_current(
            &program,
            service,
            &deployment_sha256,
            Duration::from_secs(1)
        )
        .is_err()
    );
    fs::write(&program, "#!/bin/sh\nexec /bin/sleep 5\n")?;
    let start = Instant::now();
    assert!(
        run_current(
            &program,
            service,
            &deployment_sha256,
            Duration::from_millis(40)
        )
        .is_err()
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(
        run_current(
            &temp.path().join("missing"),
            service,
            &deployment_sha256,
            Duration::from_secs(1)
        )
        .is_err()
    );
    Ok(())
}
