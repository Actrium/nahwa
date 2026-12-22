//! Independently signed storage and workload authorizations.
use crate::volume::Volume;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const STORAGE: &str = "actrium.storage-grant/2";
const WORKLOAD: &str = "actrium.workload-grant/2";
const MAX_ENVELOPE: usize = 16 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    format: String,
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Storage {
    agent_sha256: String,
    profile_sha256: String,
    format: String,
    generation: u64,
    issued_ms: u64,
    pool: String,
    rootfs: String,
    pub(super) service_scope: Option<Uuid>,
    pub(super) service: Option<Uuid>,
    pub(super) storage_bytes: u64,
    pub(super) volume: Volume,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workload {
    archive_sha256: String,
    deployment_sha256: String,
    format: String,
    generation: u64,
    issued_ms: u64,
    service: String,
    storage_grant_sha256: String,
    storage_bytes: u64,
}

fn digest(input: &[u8]) -> String {
    hex::encode(Sha256::digest(input))
}

fn pin(input: &str) -> bool {
    input.len() == 64
        && input
            .bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
        && input.bytes().any(|x| x != b'0')
}

fn uuid(input: &str) -> bool {
    Uuid::parse_str(input).is_ok_and(|x| !x.is_nil() && !x.is_max() && x.to_string() == input)
}

fn valid_version(issued: u64, generation: u64, now: u64) -> bool {
    (1..1 << 53).contains(&issued) && issued <= now && (1..1 << 53).contains(&generation)
}

fn signed<T: serde::de::DeserializeOwned>(
    raw: &[u8],
    format: &str,
    key: &VerifyingKey,
) -> Result<T> {
    ensure!(raw.len() <= MAX_ENVELOPE, "oversized authorization");
    let signed = serde_json::from_slice::<Signed>(raw)?;
    ensure!(
        signed.format == format && serde_json::to_vec(&signed)? == raw,
        "unexpected authorization envelope"
    );
    let payload = STANDARD.decode(&signed.payload)?;
    let signature = hex::decode(&signed.signature)?;
    ensure!(
        STANDARD.encode(&payload) == signed.payload && hex::encode(&signature) == signed.signature,
        "noncanonical authorization encoding"
    );
    key.verify_strict(&payload, &Signature::from_slice(&signature)?)?;
    let mut obj = serde_json::from_slice::<serde_json::Value>(&payload)?;
    obj.sort_all_objects();
    ensure!(
        obj["format"] == format && serde_json::to_vec(&obj)? == payload,
        "noncanonical authorization"
    );
    Ok(serde_json::from_value(obj)?)
}

fn verify_storage(
    storage_bytes: &[u8],
    rootfs: &str,
    pool: Uuid,
    agent: &[u8; 32],
    now: u64,
    key: &VerifyingKey,
) -> Result<Storage> {
    let storage: Storage = signed(storage_bytes, STORAGE, key)?;
    storage.volume.validate()?;
    ensure!(
        storage.format == STORAGE
            && storage.rootfs == rootfs
            && pin(rootfs)
            && !pool.is_nil()
            && storage.pool == pool.to_string()
            && *agent != [0; 32]
            && storage.agent_sha256 == hex::encode(agent)
            && pin(&storage.profile_sha256)
            && storage
                .service_scope
                .is_some_and(|id| uuid(&id.to_string()))
            && storage.service.is_some_and(|id| uuid(&id.to_string()))
            && (1..=storage.volume.minimum_bytes).contains(&storage.storage_bytes)
            && valid_version(storage.issued_ms, storage.generation, now),
        "unapproved storage authorization"
    );
    Ok(storage)
}

fn verify_workload(
    storage: &Storage,
    storage_bytes: &[u8],
    workload_bytes: &[u8],
    now: u64,
    key: &VerifyingKey,
) -> Result<Workload> {
    let workload: Workload = signed(workload_bytes, WORKLOAD, key)?;
    ensure!(
        workload.format == WORKLOAD
            && uuid(&workload.service)
            && storage
                .service
                .is_none_or(|id| id.to_string() == workload.service)
            && pin(&workload.archive_sha256)
            && pin(&workload.deployment_sha256)
            && workload.storage_grant_sha256 == digest(storage_bytes)
            && (1..=storage.storage_bytes).contains(&workload.storage_bytes)
            && valid_version(workload.issued_ms, workload.generation, now),
        "unapproved workload authorization"
    );
    Ok(workload)
}

fn verify_deployment(workload: &Workload, bytes: &[u8], pool: Uuid, _now: u64) -> Result<()> {
    // The digest covers the complete descriptor, including fields that the
    // Launcher checks against the signed release and the active deployment.
    #[derive(Deserialize)]
    struct Target {
        service: Uuid,
        pool: Uuid,
        archive: [u8; 32],
        generation: u64,
    }
    ensure!(
        !bytes.is_empty() && bytes.len() <= 65536 && digest(bytes) == workload.deployment_sha256,
        "deployment differs from approved workload"
    );
    let target: Target = serde_json::from_slice(bytes)?;
    ensure!(
        target.pool == pool
            && target.service.to_string() == workload.service
            && hex::encode(target.archive) == workload.archive_sha256
            && (1..1 << 53).contains(&target.generation),
        "invalid workload deployment binding"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    sequence: u64,
    storage: String,
    workload: Option<String>,
    deployment: Option<String>,
}

#[cfg(target_os = "linux")]
struct ApprovedWorkload {
    grant: Vec<u8>,
    deployment: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl Delivery {
    fn parse(raw: &[u8]) -> Result<Self> {
        let delivery: Self = serde_json::from_slice(raw)?;
        ensure!(
            delivery.sequence > 0
                && i64::try_from(delivery.sequence).is_ok()
                && delivery.workload.is_some() == delivery.deployment.is_some(),
            "invalid authorization delivery"
        );
        Ok(delivery)
    }

    fn workload(
        &self,
        storage: &Storage,
        signed_storage: &[u8],
        pool: Uuid,
        now: u64,
        key: &VerifyingKey,
    ) -> Result<Option<ApprovedWorkload>> {
        let (Some(workload), Some(deployment)) = (&self.workload, &self.deployment) else {
            return Ok(None);
        };
        let grant = STANDARD.decode(workload)?;
        let workload = verify_workload(storage, signed_storage, &grant, now, key)?;
        let deployment = STANDARD.decode(deployment)?;
        verify_deployment(&workload, &deployment, pool, now)?;
        Ok(Some(ApprovedWorkload { grant, deployment }))
    }
}

#[cfg(target_os = "linux")]
fn release_key() -> Result<VerifyingKey> {
    let trust = crate::release_trust::ReleaseTrust::load()?;
    Ok(VerifyingKey::from_bytes(
        &hex::decode(trust.operator())?
            .try_into()
            .ok()
            .context("invalid operator")?,
    )?)
}

#[cfg(target_os = "linux")]
pub(super) fn resume(raw: &[u8]) -> Result<()> {
    use crate::{boot, enrollment, registration};
    crate::fresh::require_legacy()?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Resume {
        format: String,
        reset_data: bool,
        profile: String,
        storage: String,
    }
    let request: Resume = serde_json::from_slice(raw)?;
    ensure!(
        request.format == "actrium.pool-resume/1" && !request.reset_data,
        "expected non-destructive recovery"
    );
    let profile = STANDARD.decode(request.profile)?;
    let bytes = STANDARD.decode(request.storage)?;
    let key = release_key()?;
    let claim: Storage = signed(&bytes, STORAGE, &key)?;
    let pool = Uuid::parse_str(&claim.pool)?;
    let mut agent = [0; 32];
    hex::decode_to_slice(&claim.agent_sha256, &mut agent)?;
    let storage = verify_storage(
        &bytes,
        &boot::root_hash()?,
        pool,
        &agent,
        boot::now()?,
        &key,
    )?;
    ensure!(
        digest(&profile) == storage.profile_sha256,
        "wrong signed registration profile"
    );
    let network = registration::resume_network(&profile)?;
    ensure!(storage.volume.whole(), "expected existing whole disk");
    boot::store(
        std::path::Path::new("/run/actrium"),
        "registration-profile.json",
        &profile,
        0o644,
    )?;
    network.connect()?;
    current(&storage, &bytes, None)?;
    enrollment::resume_storage(&storage, pool, agent, &bytes, storage.generation)
}

#[cfg(target_os = "linux")]
pub(super) fn verify_delivery(activate: bool) -> Result<()> {
    use crate::{boot, enrollment};
    use std::{fs, path::Path};
    crate::fresh::require_legacy()?;
    let lock = fs::File::open("/run/actrium")?;
    lock.try_lock().context("pool provisioning busy")?;
    let state = fs::read(Path::new("/run/actrium/provision.state"))?;
    if activate && state != b"registered-storage-offline\n" {
        return Ok(());
    }
    let delivery = match enrollment::read_pool_delivery(144 * 1024) {
        Ok(raw) => Delivery::parse(&raw)?,
        Err(error)
            if activate
                && error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let key = release_key()?;
    let (pool, agent) = enrollment::registered_pool()?;
    let now = boot::now()?;
    let storage_bytes = STANDARD.decode(&delivery.storage)?;
    let storage = verify_storage(&storage_bytes, &boot::root_hash()?, pool, &agent, now, &key)?;
    let workload = if activate {
        None
    } else {
        delivery.workload(&storage, &storage_bytes, pool, now, &key)?
    };
    current(
        &storage,
        &storage_bytes,
        workload.as_ref().map(|workload| workload.grant.as_slice()),
    )?;
    crate::volume::probe_authorized(&storage.volume)?;
    if activate {
        enrollment::promote_storage(&storage, pool, &agent, &storage_bytes)?;
    } else {
        println!("ACTRIUM_POOL_AUTHORIZATION_VERIFIED");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn verify_broker(service: Uuid, expected: Option<&str>) -> Result<()> {
    use crate::{boot, enrollment};
    use std::path::Path;
    crate::fresh::require_legacy()?;
    ensure!(uuid(&service.to_string()), "invalid Broker service");
    let root = Path::new("/data").join(format!("nahwa-{}", service.simple()));
    let (pool, agent) = enrollment::pool_identity(&root)?;
    let now = boot::now()?;
    let key = release_key()?;
    let delivery = Delivery::parse(&enrollment::read_delivery(&root, 144 * 1024)?)?;
    let active = enrollment::read_active_storage(&root)?;
    ensure!(
        STANDARD.decode(&delivery.storage)? == active,
        "active storage grant changed"
    );
    let storage = verify_storage(&active, &boot::root_hash()?, pool, &agent, now, &key)?;
    ensure!(storage.service == Some(service), "wrong Broker scope");
    let workload = delivery
        .workload(&storage, &active, pool, now, &key)?
        .context("workload grant required")?;
    ensure!(
        enrollment::read_deployment(&root)? == workload.deployment
            && expected.is_none_or(|pin| pin == digest(&workload.deployment)),
        "installed deployment differs from the authorized deployment"
    );
    current(&storage, &active, Some(&workload.grant))
}

#[cfg(target_os = "linux")]
pub(super) fn verify_local(storage_only: bool) -> Result<()> {
    use crate::{boot, enrollment, release_trust::ReleaseTrust};
    use rustix::fs::{Mode, OFlags, openat};
    use std::{fs::File, io::Read, os::unix::fs::MetadataExt, path::Path};
    crate::fresh::require_legacy()?;
    let root_path = Path::new("/run/actrium/authorization");
    let dir = File::from(openat(
        rustix::fs::CWD,
        root_path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY,
        Mode::empty(),
    )?);
    let m = dir.metadata()?;
    ensure!(
        m.uid() == 0
            && m.gid() == 0
            && m.mode() & 0o7777 == 0o700
            && m.dev() == std::fs::metadata("/run/actrium")?.dev()
            && root_path.canonicalize()? == root_path,
        "untrusted authorization directory"
    );
    let read = |name, max_bytes| -> Result<Vec<u8>> {
        let mut f = File::from(openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        let md = f.metadata()?;
        ensure!(
            md.is_file()
                && md.uid() == 0
                && md.gid() == 0
                && md.nlink() == 1
                && md.mode() & 0o7777 == 0o600
                && md.dev() == m.dev()
                && (1..=max_bytes).contains(&md.len()),
            "untrusted authorization file"
        );
        let mut bytes = Vec::new();
        (&mut f).take(max_bytes + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 == md.len(), "changed authorization file");
        Ok(bytes)
    };
    let trust = ReleaseTrust::load()?;
    let key = VerifyingKey::from_bytes(
        &hex::decode(trust.operator())?
            .try_into()
            .ok()
            .context("invalid operator")?,
    )?;
    let (pool, agent) = enrollment::registered_pool()?;
    let storage_bytes = read("storage.json", MAX_ENVELOPE as u64)?;
    let storage = verify_storage(
        &storage_bytes,
        &boot::root_hash()?,
        pool,
        &agent,
        boot::now()?,
        &key,
    )?;
    let signed_workload = if storage_only {
        None
    } else {
        let signed_workload = read("workload.json", MAX_ENVELOPE as u64)?;
        let workload = verify_workload(
            &storage,
            &storage_bytes,
            &signed_workload,
            boot::now()?,
            &key,
        )?;
        verify_deployment(
            &workload,
            &read("deployment.json", 65536)?,
            pool,
            boot::now()?,
        )?;
        Some(signed_workload)
    };
    current(&storage, &storage_bytes, signed_workload.as_deref())?;
    crate::volume::probe_authorized(&storage.volume)?;
    if storage_only {
        println!("ACTRIUM_STORAGE_GRANT_VERIFIED");
    } else {
        println!("ACTRIUM_GRANTS_VERIFIED");
    }
    Ok(())
}

// Stable diagnostic exit codes for the Launcher's verify-current subprocess.
// None of these outcomes permits offline authorization.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum CurrentFailure {
    Deadline = 20,
    NoAuthenticatedResponse = 21,
    AuthorityUnavailable = 22,
    AuthorityDenied = 23,
    InvalidReply = 24,
    InterruptedReply = 25,
}

#[cfg(target_os = "linux")]
impl std::fmt::Display for CurrentFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Deadline => "live authorization deadline exceeded",
            Self::NoAuthenticatedResponse => "no authenticated authority response",
            Self::AuthorityUnavailable => "authenticated authority unavailable",
            Self::AuthorityDenied => "authority did not confirm current authorization",
            Self::InvalidReply => "invalid live authorization reply",
            Self::InterruptedReply => "authenticated authority reply interrupted",
        })
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for CurrentFailure {}

#[cfg(target_os = "linux")]
fn require_authority_status(status: reqwest::StatusCode) -> Result<()> {
    match status {
        reqwest::StatusCode::OK => Ok(()),
        reqwest::StatusCode::BAD_GATEWAY
        | reqwest::StatusCode::SERVICE_UNAVAILABLE
        | reqwest::StatusCode::GATEWAY_TIMEOUT => Err(CurrentFailure::AuthorityUnavailable.into()),
        _ => Err(CurrentFailure::AuthorityDenied.into()),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn current_failure_exit(error: &anyhow::Error) -> std::process::ExitCode {
    std::process::ExitCode::from(
        error
            .downcast_ref::<CurrentFailure>()
            .map_or(1, |kind| *kind as u8),
    )
}

/// Neither a persisted delivery nor a restored local watermark supplies freshness.
#[cfg(target_os = "linux")]
pub(super) fn current(storage: &Storage, raw: &[u8], workload: Option<&[u8]>) -> Result<()> {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::time::Duration;
    let profile = crate::enrollment::read_active_profile()?;
    ensure!(
        digest(&profile) == storage.profile_sha256,
        "unapproved status authority"
    );
    let (url, ca) = crate::registration::status_endpoint(&profile)?;
    let mut nonce = [0; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("authority challenge unavailable"))?;
    let nonce = hex::encode(nonce);
    let body = serde_json::to_vec(
        &serde_json::json!({"pool":storage.pool,"service":storage.service,
        "storage":digest(raw),"workload":workload.map(digest),"nonce":nonce}),
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        tokio::time::timeout(Duration::from_millis(3800), async {
            let mut builder = reqwest::Client::builder()
                .use_rustls_tls()
                .tls_built_in_root_certs(false)
                .no_proxy()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none());
            let certs = reqwest::Certificate::from_pem_bundle(ca.as_bytes())?;
            ensure!(!certs.is_empty(), "missing authority anchor");
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
            let mut response = builder
                .build()?
                .post(url)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .map_err(|_| CurrentFailure::NoAuthenticatedResponse)?;
            require_authority_status(response.status())?;
            ensure!(
                response.content_length() == Some(64),
                CurrentFailure::InvalidReply
            );
            let mut result = Vec::with_capacity(64);
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|_| CurrentFailure::InterruptedReply)?
            {
                ensure!(
                    chunk.len() <= 64 - result.len(),
                    CurrentFailure::InvalidReply
                );
                result.extend_from_slice(&chunk);
            }
            ensure!(result == nonce.as_bytes(), CurrentFailure::InvalidReply);
            Ok::<(), anyhow::Error>(())
        })
        .await
    });
    runtime.shutdown_background();
    result.map_err(|_| CurrentFailure::Deadline)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[cfg(target_os = "linux")]
    #[test]
    fn classify_authenticated_authority_status_without_granting_access() {
        use reqwest::StatusCode;
        assert!(require_authority_status(StatusCode::OK).is_ok());
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::CONFLICT,
        ] {
            let error = require_authority_status(status).unwrap_err();
            assert_eq!(error.downcast_ref(), Some(&CurrentFailure::AuthorityDenied));
        }
        for status in [
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let error = require_authority_status(status).unwrap_err();
            assert_eq!(
                error.downcast_ref(),
                Some(&CurrentFailure::AuthorityUnavailable)
            );
        }
    }
    use serde_json::{Value, json};

    #[test]
    fn deployment_must_match_the_signed_bytes_assignment_and_generation() -> Result<()> {
        let pool = Uuid::from_u128(1);
        let service = Uuid::from_u128(2);
        let archive = [3u8; 32];
        let bytes = serde_json::to_vec(&json!({
            "archive": archive, "generation": 1, "pool": pool, "service": service
        }))?;
        let mut workload: Workload = serde_json::from_value(json!({
            "archive_sha256": hex::encode(archive),
            "deployment_sha256": digest(&bytes),
            "format": WORKLOAD,
            "generation": 1,
            "issued_ms": 1,
            "service": service,
            "storage_grant_sha256": "04".repeat(32),
            "storage_bytes": 1,
        }))?;
        verify_deployment(&workload, &bytes, pool, 100)?;
        assert!(verify_deployment(&workload, &bytes, Uuid::from_u128(4), 100).is_err());
        verify_deployment(&workload, &bytes, pool, 86_400_100)?;
        let mut changed = bytes.clone();
        changed.push(b' ');
        assert!(verify_deployment(&workload, &changed, pool, 100).is_err());
        workload.archive_sha256 = "05".repeat(32);
        assert!(verify_deployment(&workload, &bytes, pool, 100).is_err());
        workload.archive_sha256 = hex::encode(archive);
        let bytes = serde_json::to_vec(
            &json!({"archive":archive,"generation":0,"pool":pool,"service":service}),
        )?;
        workload.deployment_sha256 = digest(&bytes);
        assert!(verify_deployment(&workload, &bytes, pool, 100).is_err());
        Ok(())
    }

    fn sign(key: &SigningKey, value: &Value) -> Result<Vec<u8>> {
        let mut value = value.clone();
        value.sort_all_objects();
        let raw = serde_json::to_vec(&value)?;
        Ok(serde_json::to_vec(&Signed {
            format: value["format"]
                .as_str()
                .context("missing format")?
                .to_owned(),
            payload: STANDARD.encode(&raw),
            signature: hex::encode(key.sign(&raw).to_bytes()),
        })?)
    }

    #[test]
    fn workload_needs_the_exact_current_storage_grant_and_pool_key() -> Result<()> {
        let key = SigningKey::from_bytes(&[7; 32]);
        let pool = Uuid::from_u128(3);
        let agent = [8; 32];
        let rootfs = "01".repeat(32);
        let mut storage = json!({
            "agent_sha256":hex::encode(agent), "profile_sha256":"07".repeat(32), "format":STORAGE,
            "generation":1, "issued_ms":100, "pool":pool, "rootfs":rootfs, "storage_bytes":8192,
            "service_scope":Uuid::from_u128(10), "service":Uuid::from_u128(4),
            "volume":{"filesystem_uuid":Uuid::from_u128(1), "partition_uuid":Uuid::from_u128(2),
                      "minimum_bytes":8192, "free_bytes":4096},
        });
        let storage_raw = sign(&key, &storage)?;
        let mut workload = json!({
            "archive_sha256":"02".repeat(32), "deployment_sha256":"03".repeat(32),
            "format":WORKLOAD, "generation":1, "issued_ms":100,
            "service":Uuid::from_u128(4), "storage_grant_sha256":digest(&storage_raw),
            "storage_bytes":4096,
        });
        let workload_raw = sign(&key, &workload)?;
        let check = |s: &[u8], w: &[u8], root: &str, id, agent: &[u8; 32], time| {
            let key = key.verifying_key();
            let storage = verify_storage(s, root, id, agent, time, &key)?;
            verify_workload(&storage, s, w, time, &key)
        };
        check(&storage_raw, &workload_raw, &rootfs, pool, &agent, 100)?;
        let mut other_service = workload.clone();
        other_service["service"] = json!(Uuid::from_u128(10));
        assert!(
            check(
                &storage_raw,
                &sign(&key, &other_service)?,
                &rootfs,
                pool,
                &agent,
                100
            )
            .is_err()
        );
        check(
            &storage_raw,
            &workload_raw,
            &rootfs,
            pool,
            &agent,
            86_400_100,
        )?;
        assert!(check(&storage_raw, &workload_raw, &rootfs, pool, &[9; 32], 100).is_err());
        assert!(
            check(
                &storage_raw,
                &workload_raw,
                &rootfs,
                Uuid::from_u128(5),
                &agent,
                100
            )
            .is_err()
        );
        assert!(
            check(
                &storage_raw,
                &workload_raw,
                &"04".repeat(32),
                pool,
                &agent,
                100
            )
            .is_err()
        );
        assert!(check(&workload_raw, &storage_raw, &rootfs, pool, &agent, 100).is_err());
        storage["generation"] = json!(2);
        assert!(
            check(
                &sign(&key, &storage)?,
                &workload_raw,
                &rootfs,
                pool,
                &agent,
                100
            )
            .is_err()
        );
        workload["storage_bytes"] = json!(8193);
        assert!(
            check(
                &storage_raw,
                &sign(&key, &workload)?,
                &rootfs,
                pool,
                &agent,
                100
            )
            .is_err()
        );
        workload["archive_sha256"] = json!("00".repeat(32));
        assert!(
            check(
                &storage_raw,
                &sign(&key, &workload)?,
                &rootfs,
                pool,
                &agent,
                100
            )
            .is_err()
        );
        assert!(
            check(
                &storage_raw,
                &sign(&SigningKey::from_bytes(&[9; 32]), &workload)?,
                &rootfs,
                pool,
                &agent,
                100
            )
            .is_err()
        );
        Ok(())
    }
}
