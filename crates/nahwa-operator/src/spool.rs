//! Cold verification and rootless unpack. This route never publishes a model.
use actr_protocol::{
    signed_json,
    verifier::{hash_bytes, now_ms},
};
use anyhow::{Result, ensure};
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
};
use uuid::Uuid;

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
    let signed: SignedRelease = serde_json::from_slice(&read(&dir.join("approval.json"), 65_536)?)?;
    let valid = signed.verify(&operator, pins.pool, &pins.audience, now_ms())?;
    let release = valid.release();
    let service_id = read(&root.join("control/service.id"), 64)?;
    ensure!(
        matches_service(&service_id, release.service_id),
        "approval does not match the provisioned Service"
    );
    ensure!(
        release.policy == pins.policy
            && release.public_only
            && release
                .package
                .front
                .as_ref()
                .is_some_and(|front| front.actor_type == spec.caller_type)
            && release.package.service.actor_type == spec.service
            && release.hardware_profile_sha256 == pins.hardware,
        "wrong public Test policy"
    );
    let run = root.join(format!("check-{}", Uuid::new_v4().simple()));
    let create = |p: &Path, mode: u32| -> Result<()> {
        fs::create_dir(p)?;
        fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
        Ok(())
    };
    create(&run, 0o711)?;
    create(&run.join("bundle"), 0o755)?;
    let current = || {
        ensure!(now_ms() < release.expires_ms, "approval expired");
        Ok(())
    };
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
