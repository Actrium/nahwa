use super::*;
use std::os::unix::fs::symlink;
use tempfile::tempdir;

pub(super) fn enrollment() -> Enrollment {
    let certificate = [
        "-----BEGIN CERTIFICATE-----",
        "YQ==",
        "-----END CERTIFICATE-----",
        "",
    ]
    .join("\n");
    Enrollment {
        registration_profile: [1; 32],
        service: Uuid::nil(),
        provider: "pool.example".into(),
        port: 8443,
        ca_pem: certificate,
        invitation: Some("cd".repeat(32)),
        budget: vm_capacity::Budget {
            cpu_millis: 1000,
            memory_bytes: 1 << 30,
            storage_limit_bytes: None,
        },
        storage_bytes: 0,
        tools: TOOLS
            .iter()
            .enumerate()
            .map(|(index, (name, _))| (name.to_string(), format!("{:064x}", index + 1)))
            .collect(),
    }
}

#[test]
fn config_is_scoped_and_contains_no_invitation() -> Result<()> {
    let mut binding = enrollment();
    let invitation = binding.invitation.take().unwrap();
    binding.service = Uuid::from_u128(1);
    binding.storage_bytes = 2 << 30;
    binding.validate()?;
    let config = binding.config()?;
    let cfg: toml::Value = toml::from_str(&config)?;
    assert_eq!(cfg["state"].as_str(), Some("/var/lib/asp-agent"));
    assert_eq!(cfg["capacity"]["backend"].as_str(), Some("vm"));
    assert_eq!(cfg["asp_url"].as_str(), Some("https://pool.example:8443/"));
    assert_eq!(cfg["invitation_file"].as_str(), Some(INVITE));
    assert!(!config.contains(&invitation));
    let socket = binding.root().join(format!(
        "run-{}/hyper/state/control.sock",
        binding.service.simple()
    ));
    assert!(socket.as_os_str().len() < 108);
    let oci: toml::Value = toml::from_str(&Enrollment::oci())?;
    assert_eq!(
        oci["state-dir"].as_str(),
        Some("/run/actrium/agent/workload/agent/work/oci")
    );
    assert_eq!(
        oci["bubblewrap"].as_str(),
        Some("/run/actrium/agent/workload/tools/bwrap")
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
        let mut s = enrollment();
        s.provider = host.into();
        assert!(s.validate().is_err());
    }
    let mut s = enrollment();
    s.invitation = Some("0".repeat(64));
    assert!(s.validate().is_err());
    let mut s = enrollment();
    s.tools.remove("agent/actr");
    assert!(s.validate().is_err());
    s.tools.insert("../actr".into(), "ab".repeat(32));
    assert!(s.validate().is_err());
    let mut s = enrollment();
    s.tools
        .insert("launcher/actr".into(), s.tools["agent/actr"].clone());
    assert!(s.validate().is_err());
    let mut s = enrollment();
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
fn local_capacity_is_measured_independently_of_service_assignment() -> Result<()> {
    let mut e = enrollment();
    e.validate()?;
    let binding = e.binding()?;
    let mut changed = enrollment();
    changed.ca_pem = changed.ca_pem.replace("YQ==", "Yg==");
    assert_ne!(binding, changed.binding()?);
    e.port = 18453;
    assert_ne!(binding, e.binding()?);
    e.port = 8443;
    e.storage_bytes = 4096;
    e.validate()?;
    let measured: toml::Value = toml::from_str(&e.config()?)?;
    vm_capacity::validate(&measured)?;
    assert_eq!(
        measured["capacity"]["storage_bytes"].as_integer(),
        Some(4096)
    );
    assert_eq!(e.binding()?, binding);
    e.service = Uuid::from_u128(1);
    assert!(e.validate().is_err());
    e.invitation = None;
    e.registration_profile = [2; 32];
    e.validate()?;
    assert_ne!(binding, e.binding()?);
    assert!(prepare_pool(&e).is_err());
    e.registration_profile = [0; 32];
    assert!(e.validate().is_err());
    Ok(())
}

#[test]
fn no_unresolved_directives_or_duplicate_pins() -> Result<()> {
    let mut e = enrollment();
    e.service = Uuid::from_u128(1);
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
fn registration_declares_only_the_confidential_vm_profile() -> Result<()> {
    let e = enrollment();
    e.validate()?;
    {
        let raw = e.config()?;
        let cfg: toml::Value = toml::from_str(&raw)?;
        assert!(!raw.contains("/data"));
        assert!(!raw.contains("tools"));
        assert!(!raw.contains("packages.example"));
        assert_eq!(
            cfg["oci_template"].as_str(),
            Some("/run/actrium/agent/oci.toml")
        );
        assert_eq!(
            cfg["ca_certificate"].as_str(),
            Some("/var/lib/actrium/pool/agent/asp-ca.pem")
        );
        vm_capacity::validate(&cfg)?;
        assert_eq!(cfg["capacity"]["backend"].as_str(), Some("vm"));
        assert_eq!(
            cfg["capacity"]["architecture"].as_str(),
            Some(std::env::consts::ARCH)
        );
        assert_eq!(
            cfg["capacity"]["profiles"].as_array().unwrap(),
            &[toml::Value::from("actr.container/1")]
        );
        assert_eq!(cfg["capacity"]["storage_bytes"].as_integer(), Some(0));
        assert_eq!(e.storage_bytes, 0);
    }
    let unit = format!(
        "ExecStart={AGENT_BIN} asp-agent run --root {POOL} --config /run/actrium/agent/config.toml\nBindPaths={POOL}/agent/state:/var/lib/asp-agent\nReadWritePaths=-/data\n"
    );
    agent::agent_template(&unit)?;
    for bad in [
        unit.replace(POOL, "/data"),
        unit.replace(AGENT_BIN, "/opt/actr/launcher/actr"),
        format!("{unit}Requires=actr-confidential-broker.service\n"),
        format!("{unit}ExecStart=/bin/false\n"),
    ] {
        assert!(agent::agent_template(&bad).is_err());
    }
    Ok(())
}

#[test]
fn rejects_mismatched_vm_capacity_and_missing_oci_template() -> Result<()> {
    let mut e = enrollment();
    e.budget.storage_limit_bytes = Some(100);
    let cfg: toml::Value = toml::from_str(&e.config()?)?;
    assert_eq!(vm_capacity::validate(&cfg)?, e.budget);
    for (name, value) in [
        ("backend", toml::Value::from("kubernetes")),
        ("architecture", "unexpected_arch".into()),
        ("cpu_millis", 0_i64.into()),
        ("memory_bytes", (-1_i64).into()),
        ("storage_limit_bytes", 0_i64.into()),
        ("storage_limit_bytes", "invalid".into()),
        ("storage_bytes", (-1_i64).into()),
        ("storage_bytes", 101_i64.into()),
        ("profiles", toml::Value::Array(vec![])),
        (
            "profiles",
            toml::Value::Array(vec!["actr.component/1".into()]),
        ),
        (
            "profiles",
            toml::Value::Array(vec!["actr.container/1".into(), "actr.component/1".into()]),
        ),
        (
            "profiles",
            toml::Value::Array(vec!["actr.container/1".into(), "actr.container/1".into()]),
        ),
        ("profiles", "actr.container/1".into()),
    ] {
        let mut invalid = cfg.clone();
        invalid["capacity"][name] = value;
        assert!(vm_capacity::validate(&invalid).is_err(), "{name}");
    }
    let mut missing = cfg.clone();
    missing.as_table_mut().unwrap().remove("oci_template");
    assert!(vm_capacity::validate(&missing).is_err());
    let mut changed = cfg;
    changed["oci_template"] = "/tmp/unapproved.toml".into();
    assert!(vm_capacity::validate(&changed).is_err());
    Ok(())
}

#[test]
fn release_only_clears_matching_live_pins_and_can_retry() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempdir()?;
    let base = temp.path().canonicalize()?;
    let root = base.join("service");
    let control = root.join("control");
    let pool = base.join("pool");
    for (dir, mode) in [(&pool, 0o700), (&root, 0o711), (&control, 0o700)] {
        fs::create_dir(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
    }
    let md = root.metadata()?;
    let owner = (md.uid(), md.gid());
    let id = Uuid::new_v4();
    let marker = pool.join("assigned-service.id");
    let local = control.join("service.id");
    fs::write(&marker, id.as_bytes())?;
    fs::write(&local, id.to_string())?;
    for file in [&marker, &local] {
        fs::set_permissions(file, fs::Permissions::from_mode(0o600))?;
    }
    let pin = pool.join("placement.sha256");
    let boot = control.join("boot-binding.json");
    let disk = pool.join("local-data.json");
    for file in [&pin, &boot, &disk] {
        fs::write(file, b"saved")?;
    }
    assert!(clear_placement(&pool, &root, Uuid::new_v4(), owner).is_err());
    fs::write(&local, Uuid::new_v4().to_string())?;
    assert!(clear_placement(&pool, &root, id, owner).is_err());
    assert!(pin.exists() && boot.exists());
    fs::write(&local, id.to_string())?;
    for _ in 0..2 {
        clear_placement(&pool, &root, id, owner)?;
        assert!(!pin.exists() && !boot.exists());
        assert_eq!(fs::read(&disk)?, b"saved");
        assert_eq!(fs::read(&marker)?, id.as_bytes());
        assert!(local.exists());
    }
    Ok(())
}
