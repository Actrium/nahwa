//! The Agent owns its private key and uses the SDK enrollment protocol.
//! Persist only the pool pin after validating the returned client identity.
use super::*;
use install::{directory, exact, exists, identity, read};
use std::{
    thread,
    time::{Duration, Instant},
};

const AGENT: &str = "actr-asp-agent.service";
const BROKER: &str = "actr-confidential-broker.service";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SSL: &str = "/usr/bin/openssl";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    pool_id: Uuid,
    certificate: String,
}

// OpenSSL 3.0 cannot load the PKCS#8 v2 keys emitted by the pinned Agent.
// Derive the same public key for either version, including the v2 consistency check.
pub(super) fn agent_public_key(pem: &[u8]) -> Result<Vec<u8>> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let mut lines = std::str::from_utf8(pem)?.lines();
    ensure!(
        lines.next() == Some("-----BEGIN PRIVATE KEY-----")
            && lines.next_back() == Some("-----END PRIVATE KEY-----"),
        "invalid Agent PEM"
    );
    let der = STANDARD.decode(lines.collect::<String>())?;
    let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
        .map_err(|_| anyhow::anyhow!("invalid Ed25519 Agent key"))?;
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(key.public_key().as_ref());
    Ok(spki)
}

pub(super) fn credentials(
    root: &Path,
    owner: (u32, u32),
    has_invitation: bool,
) -> Result<Option<Uuid>> {
    Ok(credential_snapshot(root, owner, has_invitation)?.map(|snapshot| snapshot.issued.pool_id))
}

struct CredentialSnapshot {
    issued: Issued,
    key: Vec<u8>,
    spki: Vec<u8>,
}

fn credential_snapshot(root: &Path, owner: (u32, u32), has_invitation: bool) -> Result<Option<CredentialSnapshot>> {
    let pinned = root.join("control/pool.id");
    let dir = root.join("agent/state");
    let record = dir.join("agent-enrollment.json");
    let key = dir.join("agent-key.pem");
    if !exists(&record)? {
        ensure!(
            has_invitation && !exists(&pinned)?,
            "missing issued pool identity"
        );
        if exists(&key)? {
            // A crash may have persisted the key before the first response.
            agent_public_key(&read(&key, owner, 0o600, 8192)?)?;
        }
        return Ok(None);
    }
    let issued: Issued = serde_json::from_slice(&read(&record, owner, 0o600, 32768)?)?;
    ensure!(!issued.pool_id.is_nil(), "invalid pool identity");
    single_certificate(&issued.certificate)?;
    if !has_invitation || exists(&pinned)? {
        exact(
            &pinned,
            issued.pool_id.to_string().as_bytes(),
            0o600,
            0,
            false,
        )?;
    }
    let ca = root.join("control/agent-ca.pem");
    let cert = issued.certificate.as_bytes();
    let mut args = vec![
        "verify",
        "-no-CApath",
        "-no-CAstore",
        "-purpose",
        "sslclient",
        "-CAfile",
        ca.to_str().context("invalid credential path")?,
    ];
    let expired = !run(SSL, &["x509", "-checkend", "0", "-noout"], cert)?
        .status
        .success();
    if expired && has_invitation {
        // Prove continuity of the old pool identity for recovery only.
        // The expired certificate never counts as a successful enrollment.
        args.push("-no_check_time");
    }
    checked(SSL, &args, cert)?;
    let subject = checked(
        SSL,
        &["x509", "-subject", "-nameopt", "RFC2253", "-noout"],
        cert,
    )?;
    let public = checked(SSL, &["x509", "-pubkey", "-noout"], cert)?;
    let public = checked(SSL, &["pkey", "-pubin", "-outform", "DER"], &public)?;
    let key = read(&key, owner, 0o600, 8192)?;
    let actual = agent_public_key(&key)?;
    ensure!(
        subject == format!("subject=CN={}\n", issued.pool_id).as_bytes() && public == actual,
        "mismatched Agent credentials"
    );
    if expired {
        ensure!(has_invitation && exists(&pinned)?, "unapproved recovery");
        Ok(None)
    } else {
        Ok(Some(CredentialSnapshot { issued, key, spki: actual }))
    }
}

#[cfg(target_os = "linux")]
pub(super) fn tls_identity(root: &Path, owner: (u32, u32)) -> Result<(Uuid, [u8; 32], reqwest::Identity)> {
    let snapshot = credential_snapshot(root, owner, false)?.context("missing current pool identity")?;
    let mut bundle = snapshot.key;
    if !bundle.ends_with(b"\n") {
        bundle.push(b'\n');
    }
    bundle.extend_from_slice(snapshot.issued.certificate.as_bytes());
    let identity = reqwest::Identity::from_pem(&bundle)?;
    bundle.fill(0);
    Ok((snapshot.issued.pool_id, Sha256::digest(&snapshot.spki).into(), identity))
}

#[cfg(target_os = "linux")]
fn identity_directories(root: &Path, owner: (u32, u32)) -> Result<()> {
    ensure!(root.canonicalize()? == root, "untrusted identity root");
    directory(root, (0, 0), 0o711, false)?;
    directory(&root.join("control"), (0, 0), 0o700, false)?;
    directory(&root.join("agent"), (0, 0), 0o711, false)?;
    directory(&root.join("agent/state"), owner, 0o700, false)?;
    Ok(())
}

// Both roots have already been selected by privileged code. The source Agent
// must be stopped while its current identity is checked and copied.
#[cfg(target_os = "linux")]
fn migrate_between(
    source: &Path,
    target: &Path,
    owner: (u32, u32),
    expected_pool: Uuid,
    expected_agent: &[u8; 32],
    expected_ca: &[u8],
) -> Result<()> {
    ensure!(
        source != target && !expected_pool.is_nil() && *expected_agent != [0; 32],
        "invalid migration identity"
    );
    identity_directories(source, owner)?;
    identity_directories(target, owner)?;
    for root in [source, target] {
        ensure!(
            read(&root.join("control/agent-ca.pem"), (0, 0), 0o600, 16384)? == expected_ca,
            "agent CA differs from the approved enrollment"
        );
    }
    ensure!(
        credentials(source, owner, false)? == Some(expected_pool),
        "unexpected source pool"
    );
    let source_key = read(
        &source.join("agent/state/agent-key.pem"),
        owner,
        0o600,
        8192,
    )?;
    let agent_digest: [u8; 32] = Sha256::digest(agent_public_key(&source_key)?).into();
    ensure!(
        &agent_digest == expected_agent,
        "source Agent key differs from the authorization"
    );
    let source_record = read(
        &source.join("agent/state/agent-enrollment.json"),
        owner,
        0o600,
        32768,
    )?;
    let source_pool = read(&source.join("control/pool.id"), (0, 0), 0o600, 64)?;
    ensure!(
        source_pool == expected_pool.to_string().as_bytes(),
        "source pool pin changed"
    );
    let files: [(&str, &[u8], (u32, u32)); 3] = [
        ("agent/state/agent-key.pem", &source_key, owner),
        ("agent/state/agent-enrollment.json", &source_record, owner),
        ("control/pool.id", &source_pool, (0, 0)),
    ];
    // Check all existing destination files before writing any missing file.
    for (name, data, file_owner) in &files {
        let path = target.join(name);
        if exists(&path)? {
            install::exact_owned(&path, data, 0o600, *file_owner, false)?;
        }
    }
    for (name, data, file_owner) in &files {
        install::exact_owned(&target.join(name), data, 0o600, *file_owner, true)?;
    }
    ensure!(
        credentials(target, owner, false)? == Some(expected_pool)
            && credentials(source, owner, false)? == Some(expected_pool),
        "Agent credentials changed during migration"
    );
    for (name, data, file_owner) in files {
        ensure!(
            read(&source.join(name), file_owner, 0o600, data.len() as u64)? == data,
            "source credentials changed during migration"
        );
    }
    Ok(())
}

// The caller holds the registration and data-volume locks and has verified
// the storage authorization signature and the actual disk before preparing target.
#[cfg(target_os = "linux")]
pub(super) fn migrate_credentials(
    e: &Enrollment,
    expected_pool: Uuid,
    expected_agent: &[u8; 32],
) -> Result<()> {
    authority(e)?;
    volatile_root()?;
    ensure!(
        e.invitation.is_none()
            && (e.registration_profile.is_none() || e.fresh_asp)
            && !e.service.is_nil()
            && e.storage_bytes > 0,
        "invalid promotion enrollment"
    );
    let state = checked(
        SYSTEMCTL,
        &["show", "--value", "--property=ActiveState", AGENT],
        &[],
    )?;
    let pid = checked(
        SYSTEMCTL,
        &["show", "--value", "--property=MainPID", AGENT],
        &[],
    )?;
    ensure!(
        matches!(state.as_slice(), b"inactive\n" | b"failed\n") && pid == b"0\n",
        "registration Agent must be stopped"
    );
    let owner = identity("asp-agent")?;
    let root = e.root();
    let seal = root.join(".prepared");
    let binding = e.binding()?;
    if exists(&seal)? {
        exact(&seal, &binding, 0o600, 0, false)?;
    }
    migrate_between(
        Path::new(LIMITED),
        &root,
        owner,
        expected_pool,
        expected_agent,
        e.agent_ca_pem.as_deref().unwrap_or(&e.ca_pem).as_bytes(),
    )?;
    // A partially copied identity remains unsealed and can only be resumed
    // after the same signed grant and destination files are rechecked.
    exact(&seal, &binding, 0o600, 0, true)
}

#[cfg(target_os = "linux")]
pub(super) fn promote(e: &Enrollment, pool: Uuid, spki: &[u8; 32]) -> Result<()> {
    let units = Path::new("/run/systemd/system");
    let agent_unit = units.join(AGENT);
    let broker_unit = units.join(BROKER);
    let template = Path::new("/usr/lib/actrium/actr-enroll.service.in");
    let limited = read(template, (0, 0), 0o644, 8192)?;
    registration_template(std::str::from_utf8(&limited)?)?;
    exact(&agent_unit, &limited, 0o644, 0, false)?;
    ensure!(!exists(&broker_unit)?, "Broker already configured");
    active(Path::new(LIMITED), AGENT, AGENT_BIN, identity("asp-agent")?)?;
    checked(SYSTEMCTL, &["stop", AGENT], &[])?;

    let promoted = (|| -> Result<()> {
        migrate_credentials(e, pool, spki)?;
        // start() installs and verifies the two immutable full-mode templates.
        exact(&agent_unit, &limited, 0o644, 0, false)?;
        fs::remove_file(&agent_unit)?;
        start(e, &e.root())?;
        crate::boot::report("registered", "on")
    })();

    if promoted.is_err() {
        checked(SYSTEMCTL, &["stop", AGENT], &[])?;
        if exists(&broker_unit)? {
            checked(SYSTEMCTL, &["stop", BROKER], &[])?;
            fs::remove_file(&broker_unit)?;
        }
        crate::boot::store(units, AGENT, &limited, 0o644)?;
        checked(SYSTEMCTL, &["daemon-reload"], &[])?;
        checked(SYSTEMCTL, &["start", AGENT], &[])?;
        active(Path::new(LIMITED), AGENT, AGENT_BIN, identity("asp-agent")?)?;
        return promoted;
    }
    Ok(())
}

pub(super) fn render(template: &str, e: &Enrollment) -> Result<String> {
    let body = template
        .replace("@ROOT@", e.root().to_str().context("invalid root")?)
        .replace("@SERVICE_UUID@", &e.service.to_string());
    ensure!(
        template.contains("@ROOT@") && !body.contains('@'),
        "invalid unit template"
    );
    Ok(body)
}

pub(super) fn registration_template(source: &str) -> Result<()> {
    let start = format!(
        "ExecStart={AGENT_BIN} asp-agent run --root {LIMITED} --config {LIMITED}/agent/config.toml"
    );
    let bind = format!("BindPaths={LIMITED}/agent/state:/var/lib/asp-agent");
    ensure!(
        !source.contains(BROKER)
            && !source.contains("/data")
            && !source.contains('@')
            && source
                .lines()
                .filter(|line| line.starts_with("ExecStart="))
                .eq([start.as_str()])
            && source.lines().any(|line| line == bind),
        "unexpected registration unit"
    );
    Ok(())
}

fn units(e: &Enrollment, limited: bool) -> Result<()> {
    let base = Path::new("/run/systemd/system");
    ensure!(
        base.canonicalize()? == base
            && base.metadata()?.uid() == 0
            && base.metadata()?.mode() & 0o022 == 0,
        "untrusted runtime unit directory"
    );
    let names: &[&str] = if limited { &[AGENT] } else { &[BROKER, AGENT] };
    if limited {
        ensure!(!exists(&base.join(BROKER))?, "broker already installed");
    }
    for name in names {
        let file = if limited {
            "actr-enroll.service.in".to_string()
        } else {
            format!("{name}.in")
        };
        let template = Path::new("/usr/lib/actrium").join(file);
        let source = read(&template, (0, 0), 0o644, 8192)?;
        let source = std::str::from_utf8(&source)?;
        let unit = if limited {
            registration_template(source)?;
            source.to_string()
        } else {
            render(source, e)?
        };
        exact(&base.join(name), unit.as_bytes(), 0o644, 0, true)?;
    }
    let paths: Vec<_> = names.iter().map(|n| base.join(n)).collect();
    let mut args = vec!["verify"];
    for path in &paths {
        args.push(path.to_str().context("invalid unit location")?);
    }
    checked("/usr/bin/systemd-analyze", &args, &[])?;
    checked(SYSTEMCTL, &["daemon-reload"], &[])?;
    for name in names {
        let expected = format!("/run/systemd/system/{name}\n");
        let path = checked(
            SYSTEMCTL,
            &["show", "--value", "--property=FragmentPath", name],
            &[],
        )?;
        ensure!(
            path == expected.as_bytes(),
            "unit hidden by other configuration"
        );
        let extra = checked(
            SYSTEMCTL,
            &["show", "--value", "--property=DropInPaths", name],
            &[],
        )?;
        ensure!(
            extra.iter().all(u8::is_ascii_whitespace),
            "unexpected service override"
        );
    }
    Ok(())
}

fn active(root: &Path, name: &str, expected: &str, owner: (u32, u32)) -> Result<()> {
    let pid = checked(
        SYSTEMCTL,
        &["show", "--value", "--property=MainPID", name],
        &[],
    )?;
    let pid = std::str::from_utf8(&pid)?.trim().parse::<u32>()?;
    ensure!(pid > 1, "inactive service");
    let dir = Path::new("/proc").join(pid.to_string());
    let md = dir.metadata()?;
    let current = dir.join("exe").metadata()?;
    let pinned = root.join(expected).symlink_metadata()?;
    ensure!(
        (md.uid(), md.gid()) == owner
            && (current.dev(), current.ino()) == (pinned.dev(), pinned.ino())
            && fs::read_to_string(dir.join("cgroup"))? == format!("0::/system.slice/{name}\n"),
        "unexpected service identity"
    );
    Ok(())
}

// The invitation must never reach the data volume, command line, environment
// or journal. ASP accepts retries only for the same CSR during its lifetime.
struct Invitation;
impl Drop for Invitation {
    fn drop(&mut self) {
        let _ = fs::remove_file(INVITE);
    }
}

fn invitation(token: &str, group: u32) -> Result<Invitation> {
    let base = volatile_root()?;
    directory(&base.join("agent"), (0, group), 0o710, true)?;
    let file = Path::new(INVITE);
    ensure!(!exists(file)?, "stale registration input");
    let guard = Invitation;
    exact(file, token.as_bytes(), 0o640, group, true)?;
    Ok(guard)
}

pub(super) fn start(e: &Enrollment, root: &Path) -> Result<()> {
    let limited = root == Path::new(LIMITED);
    ensure!(
        limited || root == e.root(),
        "unexpected registration directory"
    );
    let owner = identity("asp-agent")?;
    let prior = credentials(root, owner, e.invitation.is_some())?;
    units(e, limited)?;
    let verify = || -> Result<()> {
        if !limited {
            active(root, BROKER, "tools/launcher/actr", (0, 0))?;
        }
        active(
            root,
            AGENT,
            if limited {
                AGENT_BIN
            } else {
                "tools/agent/actr"
            },
            owner,
        )
    };
    let running = |name| -> Result<bool> {
        let state = checked(
            SYSTEMCTL,
            &["show", "--value", "--property=ActiveState", name],
            &[],
        )?;
        match state.as_slice() {
            b"active\n" => Ok(true),
            b"inactive\n" | b"failed\n" => Ok(false),
            _ => anyhow::bail!("unstable service state"),
        }
    };
    let pool = root.join("control/pool.id");
    if running(AGENT)? || (!limited && running(BROKER)?) {
        verify()?;
        let id = prior.context("incomplete registration")?;
        return exact(&pool, id.to_string().as_bytes(), 0o600, 0, false);
    }
    ensure!(!exists(Path::new(INVITE))?, "stale invitation");
    let temporary = if prior.is_none() {
        Some(invitation(
            e.invitation.as_deref().context("fresh enrollment needed")?,
            owner.1,
        )?)
    } else {
        None
    };
    let start = || -> Result<()> {
        if !limited {
            checked(SYSTEMCTL, &["start", BROKER], &[])?;
        }
        checked(SYSTEMCTL, &["start", AGENT], &[])?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            verify()?;
            if let Some(id) = credentials(root, owner, temporary.is_some())? {
                ensure!(prior.is_none_or(|old| old == id), "wrong pool");
                if temporary.is_some() {
                    fs::remove_file(INVITE)?;
                }
                exact(&pool, id.to_string().as_bytes(), 0o600, 0, true)?;
                return verify();
            }
            ensure!(Instant::now() < deadline, "registration timed out");
            thread::sleep(Duration::from_secs(1));
        }
    };
    if start().is_err() {
        let stop: &[&str] = if limited {
            &["stop", AGENT]
        } else {
            &["stop", AGENT, BROKER]
        };
        checked(SYSTEMCTL, stop, &[])?;
        anyhow::bail!("agent registration did not complete");
    }
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn migration_copies_only_the_authorized_pool_identity_without_replacement() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let base = temp.path().canonicalize()?;
    let source = base.join("source");
    let target = base.join("target");
    let alternate = base.join("alternate");
    let resumed = base.join("resumed");
    let owner = (0, 0);
    let id = Uuid::new_v4();
    let key = checked(SSL, &["genpkey", "-algorithm", "ED25519"], &[])?;
    let cert = checked(
        SSL,
        &[
            "req",
            "-new",
            "-x509",
            "-days",
            "1",
            "-key",
            "/dev/stdin",
            "-subj",
            &format!("/CN={id}"),
            "-addext",
            "extendedKeyUsage=clientAuth",
        ],
        &key,
    )?;
    for root in [&source, &target, &alternate, &resumed] {
        fs::create_dir(root)?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o711))?;
        for (name, mode) in [("control", 0o700), ("agent", 0o711), ("agent/state", 0o700)] {
            fs::create_dir(root.join(name))?;
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(mode))?;
        }
        fs::write(root.join("control/agent-ca.pem"), &cert)?;
        fs::set_permissions(
            root.join("control/agent-ca.pem"),
            fs::Permissions::from_mode(0o600),
        )?;
    }
    let record = serde_json::to_vec(&serde_json::json!({
        "pool_id": id, "certificate": std::str::from_utf8(&cert)?
    }))?;
    let pinned_pool = id.to_string();
    for (name, data) in [
        ("agent/state/agent-key.pem", key.as_slice()),
        ("agent/state/agent-enrollment.json", record.as_slice()),
        ("control/pool.id", pinned_pool.as_bytes()),
    ] {
        fs::write(source.join(name), data)?;
        fs::set_permissions(source.join(name), fs::Permissions::from_mode(0o600))?;
    }
    let digest: [u8; 32] = Sha256::digest(agent_public_key(&key)?).into();
    assert!(migrate_between(&source, &target, owner, Uuid::new_v4(), &digest, &cert).is_err());
    assert!(migrate_between(&source, &target, owner, id, &[1; 32], &cert).is_err());
    assert!(!target.join("agent/state/agent-key.pem").exists());
    let target_ca = target.join("control/agent-ca.pem");
    fs::write(&target_ca, b"wrong CA")?;
    assert!(migrate_between(&source, &target, owner, id, &digest, &cert).is_err());
    assert!(!target.join("agent/state/agent-key.pem").exists());
    fs::write(&target_ca, &cert)?;

    let conflict = target.join("agent/state/agent-enrollment.json");
    fs::write(&conflict, b"preserve")?;
    fs::set_permissions(&conflict, fs::Permissions::from_mode(0o600))?;
    assert!(migrate_between(&source, &target, owner, id, &digest, &cert).is_err());
    assert_eq!(fs::read(&conflict)?, b"preserve");
    assert!(!target.join("agent/state/agent-key.pem").exists());
    fs::remove_file(&conflict)?;

    migrate_between(&source, &target, owner, id, &digest, &cert)?;
    migrate_between(&source, &target, owner, id, &digest, &cert)?;
    assert_eq!(fs::read(target.join("agent/state/agent-key.pem"))?, key);
    assert_eq!(
        fs::read(target.join("agent/state/agent-enrollment.json"))?,
        record
    );
    assert_eq!(credentials(&target, owner, false)?, Some(id));

    let partial_key = resumed.join("agent/state/agent-key.pem");
    fs::write(&partial_key, &key)?;
    fs::set_permissions(&partial_key, fs::Permissions::from_mode(0o600))?;
    migrate_between(&source, &resumed, owner, id, &digest, &cert)?;
    assert_eq!(credentials(&resumed, owner, false)?, Some(id));

    let protected = base.join("protected");
    fs::write(&protected, b"untouched")?;
    symlink(&protected, alternate.join("agent/state/agent-key.pem"))?;
    assert!(migrate_between(&source, &alternate, owner, id, &digest, &cert).is_err());
    assert_eq!(fs::read(&protected)?, b"untouched");
    Ok(())
}

#[test]
#[cfg(target_os = "linux")]
fn certificate_must_match_the_trusted_issuer_pool_and_agent_key() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let state = root.join("agent/state");
    fs::create_dir_all(&state)?;
    fs::create_dir(root.join("control"))?;
    let owner = (state.metadata()?.uid(), state.metadata()?.gid());
    assert!(credentials(&root, owner, false).is_err());
    assert_eq!(credentials(&root, owner, true)?, None);
    let id = Uuid::new_v4();
    let key = checked(SSL, &["genpkey", "-algorithm", "ED25519"], &[])?;
    let cert = checked(
        SSL,
        &[
            "req",
            "-new",
            "-x509",
            "-days",
            "1",
            "-key",
            "/dev/stdin",
            "-subj",
            &format!("/CN={id}"),
            "-addext",
            "extendedKeyUsage=clientAuth",
        ],
        &key,
    )?;
    let raw = checked(SSL, &["x509", "-outform", "DER"], &cert)?;
    let appended = STANDARD.encode(raw.repeat(2));
    let mut joined = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in appended.as_bytes().chunks(64) {
        joined.push_str(std::str::from_utf8(chunk)?);
        joined.push('\n');
    }
    joined.push_str("-----END CERTIFICATE-----\n");
    assert!(certificate(&joined));
    assert!(single_certificate(&joined).is_err());
    let save = |name: &str, bytes: &[u8]| -> Result<()> {
        let path = state.join(name);
        fs::write(&path, bytes)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    };
    let enrollment = |id: Uuid| -> Result<()> {
        let body = serde_json::json!({"pool_id":id,"certificate":std::str::from_utf8(&cert)?});
        save("agent-enrollment.json", &serde_json::to_vec(&body)?)
    };
    save("agent-key.pem", &key)?;
    enrollment(id)?;
    assert!(credentials(&root, owner, true).is_err());
    fs::write(root.join("control/agent-ca.pem"), &cert)?;
    assert_eq!(credentials(&root, owner, true)?, Some(id));
    assert!(credentials(&root, owner, false).is_err());
    if owner == (0, 0) {
        let pin = root.join("control/pool.id");
        exact(&pin, id.to_string().as_bytes(), 0o600, 0, true)?;
        assert_eq!(credentials(&root, owner, false)?, Some(id));
        fs::write(&pin, Uuid::new_v4().to_string())?;
        assert!(credentials(&root, owner, false).is_err());
        fs::remove_file(&pin)?;
    }
    enrollment(Uuid::new_v4())?;
    assert!(credentials(&root, owner, true).is_err());
    enrollment(id)?;
    save(
        "agent-key.pem",
        &checked(SSL, &["genpkey", "-algorithm", "ED25519"], &[])?,
    )?;
    assert!(credentials(&root, owner, true).is_err());
    Ok(())
}

#[test]
fn agent_key_v2_rejects_substituted_public_half() -> Result<()> {
    use ring::{rand::SystemRandom, signature::Ed25519KeyPair};
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let encode = |der: &[u8]| {
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        )
    };
    let mut bytes = key.as_ref().to_vec();
    assert_eq!(
        agent_public_key(encode(&bytes).as_bytes())?[12..],
        bytes[bytes.len() - 32..]
    );
    *bytes.last_mut().unwrap() ^= 1;
    assert!(agent_public_key(encode(&bytes).as_bytes()).is_err());
    Ok(())
}
