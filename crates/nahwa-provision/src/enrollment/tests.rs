use super::*;
use std::os::unix::fs::symlink;
use tempfile::tempdir;

fn seed() -> Enrollment {
    let certificate = [
        "-----BEGIN CERTIFICATE-----",
        "YQ==",
        "-----END CERTIFICATE-----",
        "",
    ]
    .join("\n");
    Enrollment {
        registration_profile: None,
        fresh_asp: false,
        service: Uuid::from_u128(1),
        provider: "pool.example".into(),
        port: 8443,
        ca_pem: certificate,
        agent_ca_pem: None,
        package_origin: None,
        package_ca_pem: None,
        operator: hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&Sha256::digest(b"synthetic operator").into())
                .verifying_key()
                .to_bytes(),
        ),
        invitation: Some("cd".repeat(32)),
        cpu_millis: 1000,
        memory_bytes: 1 << 30,
        storage_bytes: 2 << 30,
        tools: TOOLS
            .iter()
            .enumerate()
            .map(|(index, (name, _))| (name.to_string(), format!("{:064x}", index + 1)))
            .collect(),
    }
}

#[test]
fn config_is_scoped_and_contains_no_invitation() -> Result<()> {
    let seed = seed();
    seed.validate()?;
    let config = seed.config(&seed.root());
    let cfg: toml::Value = toml::from_str(&config)?;
    assert_eq!(cfg["state"].as_str(), Some("/var/lib/asp-agent"));
    assert_eq!(cfg["capacity"]["backend"].as_str(), Some("vm"));
    assert_eq!(cfg["asp_url"].as_str(), Some("https://pool.example:8443/"));
    assert_eq!(cfg["invitation_file"].as_str(), Some(INVITE));
    assert!(!config.contains(seed.invitation.as_ref().unwrap()));
    let socket = seed.root().join(format!(
        "run-{}/hyper/state/control.sock",
        seed.service.simple()
    ));
    assert!(socket.as_os_str().len() < 108);
    let oci: toml::Value = toml::from_str(&seed.oci())?;
    assert_eq!(
        oci["bubblewrap"].as_str(),
        Some(seed.root().join("tools/bwrap").to_str().unwrap())
    );
    Ok(())
}

#[test]
fn refuses_redirects_duplicate_roles_and_unreviewed_tools() {
    for host in [
        "host",
        "UPPER.example",
        "foo:8443",
        "a..b",
        "a-.b",
        "../pool.example",
        "a.b\n",
        "a@pool.example",
        "123.456",
        "123.0x7f",
    ] {
        let mut s = seed();
        s.provider = host.into();
        assert!(s.validate().is_err());
    }
    let mut s = seed();
    s.invitation = Some("0".repeat(64));
    assert!(s.validate().is_err());
    let mut s = seed();
    s.tools.remove("agent/actr");
    assert!(s.validate().is_err());
    s.tools.insert("../actr".into(), "ab".repeat(32));
    assert!(s.validate().is_err());
    let mut s = seed();
    s.tools
        .insert("launcher/actr".into(), s.tools["agent/actr"].clone());
    assert!(s.validate().is_err());
    let mut s = seed();
    s.ca_pem.push_str("unexpected\n");
    assert!(s.validate().is_err());
}

#[test]
fn no_follow_no_clobber_and_no_permission_repair() -> Result<()> {
    let temp = tempdir()?;
    let root = temp.path();
    let path = root.join("owned");
    let original = root.join("foreign");
    fs::write(&original, b"keep")?;
    symlink(&original, &path)?;
    assert!(install::exact(&path, b"keep", 0o600, 0, true).is_err());
    fs::remove_file(&path)?;
    fs::hard_link(&original, &path)?;
    assert!(install::exact(&path, b"keep", 0o600, 0, true).is_err());
    assert_eq!(fs::read(&original)?, b"keep");
    let missing = root.join("missing");
    assert!(install::exact(&missing, b"keep", 0o600, 0, false).is_err());
    assert!(!missing.exists());
    Ok(())
}

#[test]
fn recovery_preserves_only_the_approved_identity() -> Result<()> {
    let mut e = seed();
    let binding = e.binding()?;
    e.invitation = None;
    e.tools.insert("actr".to_string(), "df".repeat(32));
    assert_eq!(e.binding()?, binding);
    e.validate()?;
    e.port = 18443;
    assert_ne!(e.binding()?, binding);
    e.validate()?;
    e.port = 18453;
    assert_ne!(e.binding()?, binding);
    e.validate()?;
    e.port = 8443;
    e.service = Uuid::from_u128(2);
    assert_ne!(e.binding()?, binding);
    e.service = Uuid::nil();
    assert!(e.validate().is_err());
    // The authenticated input gate must reject this before inspecting host
    // state, including when the test runner happens to have elevated access.
    let volume = serde_json::from_value(serde_json::json!({
        "filesystem_uuid": Uuid::from_u128(1),
        "partition_uuid": Uuid::from_u128(2),
        "minimum_bytes": 8192,
        "free_bytes": 4096,
    }))?;
    for result in [
        prepare(&e, &volume),
        activate(&e, &volume),
        prepare_limited(&e),
        activate_limited(&e),
    ] {
        assert_eq!(
            result.unwrap_err().to_string(),
            "invalid enrollment material"
        );
    }
    e.service = Uuid::from_u128(1);
    e.operator = format!("01{}", "00".repeat(31));
    assert!(e.validate().is_err());
    Ok(())
}

#[test]
fn no_unresolved_directives_or_duplicate_pins() -> Result<()> {
    let e = seed();
    let template = "ExecStart=@ROOT@/linux/actr --service @SERVICE_UUID@";
    assert_eq!(
        agent::render(template, &e)?,
        format!(
            "ExecStart={}/linux/actr --service {}",
            e.root().display(),
            e.service
        )
    );
    for t in ["@ROOT@ --@MISSING@", "/etc/other", "@SERVICE_UUID@"] {
        assert!(agent::render(t, &e).is_err());
    }
    let mut de = serde_json::Deserializer::from_str(r#"{"x":"A","x":"B"}"#);
    assert!(tool_pins(&mut de).is_err());
    let mut de = serde_json::Deserializer::from_str(r#""00000000000000000000000000000001""#);
    assert!(service_id(&mut de).is_err());
    Ok(())
}

#[test]
fn rejects_untrusted_or_redirected_state_before_loading_credentials() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempdir()?;
    let root = temp.path().canonicalize()?;
    let path = root.join("state");
    fs::create_dir(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let meta = path.metadata()?;
    let owner = (meta.uid(), meta.gid());
    install::directory(&path, owner, 0o700, false)?;
    let record = path.join("record");
    fs::write(&record, b"one")?;
    fs::set_permissions(&record, fs::Permissions::from_mode(0o600))?;
    assert_eq!(install::read(&record, owner, 0o600, 3)?, b"one");
    assert!(install::read(&record, owner, 0o600, 2).is_err());
    let alt = root.join("alt");
    symlink(&path, &alt)?;
    assert!(install::directory(&alt, owner, 0o700, false).is_err());
    assert!(install::read(&alt.join("record"), owner, 0o600, 3).is_err());
    fs::set_permissions(&record, fs::Permissions::from_mode(0o640))?;
    assert!(install::read(&record, owner, 0o600, 3).is_err());
    assert_eq!(record.metadata()?.mode() & 0o777, 0o640);
    Ok(())
}

#[test]
fn registration_only_never_advertises_a_workload_or_data_volume() -> Result<()> {
    let mut e = seed();
    e.package_origin = Some("https://packages.example".into());
    e.package_ca_pem = Some(e.ca_pem.clone());
    for budget in [0, 1 << 32] {
        e.storage_bytes = budget;
        e.validate()?;
        let raw = e.config(Path::new(LIMITED));
        let cfg: toml::Value = toml::from_str(&raw)?;
        assert!(!raw.contains("/data"));
        assert!(!raw.contains("tools"));
        assert!(!raw.contains("packages.example"));
        assert!(cfg.get("oci_template").is_none());
        assert_eq!(
            cfg["ca_certificate"].as_str(),
            Some("/run/actrium/registration/agent/asp-ca.pem")
        );
        assert_eq!(cfg["capacity"]["storage_bytes"].as_integer(), Some(0));
        assert!(cfg["capacity"]["profiles"].as_array().unwrap().is_empty());
    }
    let unit = format!(
        "ExecStart={AGENT_BIN} asp-agent run --root {LIMITED} --config {LIMITED}/agent/config.toml\nBindPaths={LIMITED}/agent/state:/var/lib/asp-agent\n"
    );
    agent::registration_template(&unit)?;
    for bad in [
        unit.replace(LIMITED, "/data"),
        unit.replace(AGENT_BIN, "/opt/actr/launcher/actr"),
        format!("{unit}Requires=actr-confidential-broker.service\n"),
        format!("{unit}ExecStart=/bin/false\n"),
    ] {
        assert!(agent::registration_template(&bad).is_err());
    }
    Ok(())
}

#[test]
fn source_is_an_explicit_origin_and_single_paired_ca() -> Result<()> {
    let mut e = seed();
    e.validate()?;
    e.package_ca_pem = Some(e.ca_pem.clone());
    assert!(e.validate().is_err());
    for origin in [
        "https://packages.example",
        "https://packages.example:65535",
        "https://mirror-1.pool.example:1",
    ] {
        e.package_origin = Some(origin.into());
        e.validate()?;
    }
    e.package_ca_pem = None;
    assert!(e.validate().is_err());
    e.package_ca_pem = Some(e.ca_pem.repeat(2));
    assert!(e.validate().is_err());
    e.package_ca_pem = Some(e.ca_pem.clone());
    for origin in [
        "",
        "http://pool.example",
        "https://credentials@pool.example",
        "https://pool.example/",
        "https://pool.example:443",
        "https://pool.example:+42",
        "https://pool.example:00",
        "https://pool.example:044",
        "https://pool.example:65536",
        "https://pool.example#frag",
        "https://pool.example?q",
        "https://POOL.example",
        "https://a..b",
        "https://host",
        "https://[::1]",
        "https://123.0x12",
        "https://pool.example:",
        "https://pool.example\n",
    ] {
        e.package_origin = Some(origin.into());
        assert!(e.validate().is_err());
    }
    let mut de = serde_json::Deserializer::from_str("null");
    assert!(present(&mut de).is_err());
    Ok(())
}
