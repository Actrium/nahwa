use super::*;

fn fixture() -> (Uuid, Value, Ticket) {
    let service = Uuid::from_u128(41);
    let raw = json!({
        "workload_revision":12,
        "operation_id":Uuid::from_u128(77),
        "asp_url":"https://test.example:18443",
        "realm":"demo@test.example",
        "issuer":"https://test.example/issuer",
        "signaling":"wss://test.example/signaling/ws",
        "ice_urls":[],"service_href":"","open_join":false,"profile_sequence":2,
        "cpu_millis":12000,"memory_bytes":73014444032u64,"storage_bytes":128849018880u64,
        "package":{
            "profile":"actr.container/1","name":"test",
            "service":{"sha256":"aa".repeat(32),"actor_type":"example.org/fixture@0.1.0",
                "key_id":"test","public_key":"test"}
        }
    });
    let ticket = files::ticket(
        &serde_json::to_vec(&raw).unwrap(),
        service,
        "https://test.example:18443",
    )
    .unwrap();
    (service, raw, ticket)
}

fn recovery_fixture(ticket: &Ticket) -> (Ready, RecoveryRecord) {
    let invocation = "09".repeat(16);
    let owner = asp_protocol::accelerator::Owner {
        pool_id: Uuid::from_u128(40),
        slot: 0,
        service_id: ticket.service,
        operation_id: ticket.operation_id,
        revision: ticket.revision,
        instance_id: Uuid::from_u128(42),
        release_digest: [7; 32],
    };
    let ready = Ready {
        ticket: ticket.clone(),
        id: format!("2af01.{}", ticket.realm),
        pid: 333,
        invocation: invocation.clone(),
    };
    let record = RecoveryRecord {
        ticket: ticket.clone(),
        invocation,
        reason: ExitReason::UnexpectedGuestExit,
        lease: Lease {
            owner,
            generation: 5,
            issued_at_ms: 100,
            expires_at_ms: 200,
        },
    };
    (ready, record)
}

#[test]
fn recovery_is_bound_to_the_ready_invocation_and_exact_lease() {
    let (_, _, ticket) = fixture();
    let (ready, record) = recovery_fixture(&ticket);
    check_recovery(&ticket, &ready, &record).unwrap();
    let mut variants = Vec::new();
    let mut changed = record.clone();
    changed.lease.owner.service_id = Uuid::new_v4();
    variants.push(changed);
    let mut changed = record.clone();
    changed.lease.owner.operation_id = Uuid::new_v4();
    variants.push(changed);
    let mut changed = record.clone();
    changed.lease.owner.revision += 1;
    variants.push(changed);
    let mut changed = record.clone();
    changed.lease.owner.pool_id = Uuid::nil();
    variants.push(changed);
    let mut changed = record.clone();
    changed.lease.owner.instance_id = Uuid::nil();
    variants.push(changed);
    let mut changed = record.clone();
    changed.lease.generation = 0;
    variants.push(changed);
    let mut changed = record.clone();
    changed.invocation = "0a".repeat(16);
    variants.push(changed);
    let mut changed = record.clone();
    changed.ticket.operation_id = Uuid::new_v4();
    variants.push(changed);
    for changed in variants {
        assert!(check_recovery(&ticket, &ready, &changed).is_err());
    }
}

#[test]
fn stopped_status_reports_not_ready_without_granting_recovery() {
    let (service, _, ticket) = fixture();
    let raw = format!(
        "Id=asp-workload@{service}.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlGroup=\nStatusText=\nInvocationID=\n"
    );
    let state = unit::State::parse(&raw, service).unwrap();
    let mut cursor = Cursor {
        ticket,
        retired: false,
    };
    let plain = stopped_status(&state, &cursor).unwrap();
    assert!(plain.contains(&format!("Id=asp-workload@{service}.service\n")));
    assert!(plain.contains("ActiveState=inactive\n"));
    assert!(plain.contains("MainPID=0\n"));
    assert!(!plain.contains("RecoveryObservation="));
    cursor.retired = true;
    assert_eq!(stopped_status(&state, &cursor).unwrap(), plain);
}

#[test]
fn stopped_status_requires_an_unchanged_cursor_and_unit_snapshot() {
    let (service, _, ticket) = fixture();
    let raw = format!(
        "Id=asp-workload@{service}.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlGroup=\nStatusText=\nInvocationID=\n"
    );
    let before = unit::State::parse(&raw, service).unwrap();
    let cursor = Cursor {
        ticket,
        retired: false,
    };
    stable_snapshot(&before, &before, &cursor, Some(&cursor)).unwrap();
    let changed = unit::State::parse(
        &raw.replace("ActiveState=inactive", "ActiveState=failed"),
        service,
    )
    .unwrap();
    assert!(stable_snapshot(&before, &changed, &cursor, Some(&cursor)).is_err());
    let mut next = cursor.clone();
    next.retired = true;
    assert!(stable_snapshot(&before, &before, &cursor, Some(&next)).is_err());
    assert!(stable_snapshot(&before, &before, &cursor, None).is_err());
}

#[test]
fn recovery_candidate_allows_only_exact_cleanup_and_never_publishes_proof() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (_, deployment, ticket) = fixture();
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    fs::create_dir(root.join("control"))?;
    fs::set_permissions(root.join("control"), fs::Permissions::from_mode(0o700))?;
    files::snapshot(&root, &ticket, &serde_json::to_vec(&deployment)?)?;
    files::record(&root, &ticket, false)?;
    let (ready, record) = recovery_fixture(&ticket);
    files::save_ready(&root, &ready)?;
    files::save_gpu_attempt(&root, &ticket, &ready.invocation)?;
    let legacy = files::snapshot_path(&root, &ticket).with_file_name("recovery-pending.json");
    fs::write(&legacy, serde_json::to_vec(&record)?)?;
    fs::set_permissions(&legacy, fs::Permissions::from_mode(0o600))?;
    assert!(files::recovery(&root, &ticket)?.is_none());
    files::save_pending(&root, &ticket, &record)?;
    for changed in [
        Lease {
            generation: record.lease.generation + 1,
            ..record.lease
        },
        Lease {
            owner: asp_protocol::accelerator::Owner {
                instance_id: Uuid::new_v4(),
                ..record.lease.owner
            },
            ..record.lease
        },
        Lease {
            owner: asp_protocol::accelerator::Owner {
                pool_id: Uuid::new_v4(),
                ..record.lease.owner
            },
            ..record.lease
        },
    ] {
        let mut candidate = record.clone();
        candidate.lease = changed;
        assert!(files::save_pending(&root, &ticket, &candidate).is_err());
    }
    require_pending_recovery(&root, &record.lease)?;
    let mut wrong = record.lease;
    wrong.generation += 1;
    assert!(require_pending_recovery(&root, &wrong).is_err());
    files::save_release(&root, &ticket, &"0a".repeat(16))?;
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    files::save_release(&root, &ticket, &ready.invocation)?;
    files::confirm_gpu_release(&root, &ticket)?;
    assert_eq!(
        files::recovery(&root, &ticket)?.unwrap().lease,
        record.lease
    );
    let completed = files::snapshot_path(&root, &ticket).with_file_name("recovery.json");
    assert!(!completed.try_exists()?);
    files::record(&root, &ticket, true)?;
    require_pending_recovery(&root, &record.lease)?;
    Ok(())
}

fn pending_recovery_fixture() -> Result<(tempfile::TempDir, Ticket, Ready, RecoveryRecord)> {
    let (_, deployment, ticket) = fixture();
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    fs::create_dir(root.join("control"))?;
    fs::set_permissions(root.join("control"), fs::Permissions::from_mode(0o700))?;
    files::snapshot(&root, &ticket, &serde_json::to_vec(&deployment)?)?;
    files::record(&root, &ticket, false)?;
    let (ready, record) = recovery_fixture(&ticket);
    files::save_ready(&root, &ready)?;
    files::save_gpu_attempt(&root, &ticket, &ready.invocation)?;
    files::save_pending(&root, &ticket, &record)?;
    Ok((temp, ticket, ready, record))
}

#[test]
fn a_cleaned_up_exit_still_needs_admission_continuity_to_restart() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (temp, ticket, ready, record) = pending_recovery_fixture()?;
    let root = temp.path().canonicalize()?;

    // Simulate completion of the separate authority and drain checks. Their
    // release marker must never serve as a new admission or restart grant.
    reconciled_recovery(&root, &record.lease)?;
    files::require_release(&root, &ticket, &ready.invocation)?;
    let cursor = files::current(&root)?.context("missing cursor")?;
    assert!(!cursor.retired);
    assert!(should_start(Some(&cursor), &ticket, false).is_err());
    assert_eq!(
        files::recovery(&root, &ticket)?.unwrap().lease,
        record.lease
    );
    Ok(())
}

#[test]
fn a_cleaned_up_exit_does_not_authorize_restart_after_stop() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (temp, ticket, ready, record) = pending_recovery_fixture()?;
    let root = temp.path().canonicalize()?;

    // Re-read the persisted cursor and candidate as a new broker would.
    let cursor = files::current(&root)?.context("missing cursor")?;
    assert_eq!(
        files::recovery(&root, &ticket)?.unwrap().lease,
        record.lease
    );
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    assert!(should_start(Some(&cursor), &ticket, false).is_err());

    // Explicit stop retires the operation before cleanup. Existing evidence
    // may still be consumed for cleanup, but no new candidate may be staged.
    files::record(&root, &ticket, true)?;
    let stopped = files::current(&root)?.context("missing retired cursor")?;
    assert!(stopped.retired);
    assert!(files::save_pending(&root, &ticket, &record).is_err());
    require_pending_recovery(&root, &record.lease)?;
    let mut other = record.lease;
    other.generation += 1;
    assert!(reconciled_recovery(&root, &other).is_err());
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());

    // This call simulates the broker after its separate authority and drain
    // checks; the marker alone is not evidence of admission continuity.
    reconciled_recovery(&root, &record.lease)?;
    files::require_release(&root, &ticket, &ready.invocation)?;
    assert!(should_start(Some(&stopped), &ticket, false).is_err());
    assert!(should_start(Some(&stopped), &ticket, true).is_err());
    let after = files::current(&root)?.context("missing retired cursor")?;
    assert!(after.retired);
    assert!(should_start(Some(&after), &ticket, false).is_err());
    Ok(())
}

#[test]
fn uncertain_local_cleanup_evidence_cannot_confirm_gpu_release() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (temp, ticket, ready, record) = pending_recovery_fixture()?;
    let root = temp.path().canonicalize()?;
    let candidate =
        files::snapshot_path(&root, &ticket).with_file_name("remote-release-pending-v2.json");

    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o644))?;
    assert!(require_pending_recovery(&root, &record.lease).is_err());
    assert!(reconciled_recovery(&root, &record.lease).is_err());
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600))?;
    require_pending_recovery(&root, &record.lease)?;

    files::save_release(&root, &ticket, &"0a".repeat(16))?;
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    let attempt = files::snapshot_path(&root, &ticket).with_file_name("gpu-attempt.json");
    fs::remove_file(attempt)?;
    assert!(files::recovery(&root, &ticket).is_err());
    assert!(reconciled_recovery(&root, &record.lease).is_err());
    assert_eq!(
        files::gpu_invocation(&root, &ticket)?,
        Some(ready.invocation)
    );
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    Ok(())
}

#[test]
fn control_is_single_service_and_typed() {
    let (service, _, t) = fixture();
    let parse = |v: Value| Request::parse(&serde_json::to_vec(&v).unwrap(), service);
    for action in ["start", "read-ready"] {
        let allowed =
            json!({"action":action,"service":service,"revision":12,"operation_id":t.operation_id});
        parse(allowed.clone()).unwrap();
        for (name, value) in [
            ("service", json!(Uuid::from_u128(31))),
            ("operation_id", json!(Uuid::nil())),
            ("revision", json!(0)),
            ("revision", json!(true)),
            ("arg", json!("/tmp")),
        ] {
            let mut changed = allowed.clone();
            changed[name] = value;
            assert!(parse(changed).is_err());
        }
        assert!(parse(json!({"service":service,"action":action})).is_err());
    }
    for action in ["stop", "clean", "status"] {
        parse(json!({"service":service,"action":action})).unwrap();
        assert!(parse(json!({"action":action})).is_err());
    }
    assert!(parse(json!({"service":service,"action":"restart"})).is_err());
    parse(json!({"action":"list"})).unwrap();
    assert!(Request::parse(br#"{"action":"list","action":"list"}"#, service).is_err());
    assert!(Request::parse(&[b' '; 2049], service).is_err());
}

#[test]
fn reject_endpoint_and_operation_substitution() {
    let (service, raw, _) = fixture();
    for (k, v) in [
        ("realm", json!("demo@example.org")),
        ("asp_url", json!("https://test.example")),
        ("issuer", json!("https://test.example@unrelated.invalid/")),
        ("signaling", json!("ws://test.example/signaling")),
        ("asp_url", json!("https://test.example:8443/path")),
        ("service_id", json!(Uuid::from_u128(99))),
        ("workload_revision", json!(0)),
        ("operation_id", json!(Uuid::nil())),
    ] {
        let mut changed = raw.clone();
        changed[k] = v;
        assert!(
            files::ticket(
                &serde_json::to_vec(&changed).unwrap(),
                service,
                "https://test.example:18443"
            )
            .is_err()
        );
    }
    let duplicate = raw.to_string().replace(
        r#""profile":"actr.container/1""#,
        r#""profile":"ignored","profile":"actr.container/1""#,
    );
    assert!(files::ticket(duplicate.as_bytes(), service, "https://test.example:18443").is_err());
}

#[test]
fn scoped_cursor_never_restarts_or_rebinds_an_operation() {
    let (_, _, t) = fixture();
    let mut c = Cursor {
        ticket: t.clone(),
        retired: false,
    };
    assert!(should_start(None, &t, false).unwrap());
    assert!(!should_start(Some(&c), &t, true).unwrap());
    assert!(should_start(Some(&c), &t, false).is_err());
    let mut next = t.clone();
    next.digest = "bb".repeat(32);
    assert!(should_start(Some(&c), &next, true).is_err());
    next.operation_id = Uuid::from_u128(91);
    assert!(should_start(Some(&c), &next, false).is_err());
    next.revision += 1;
    assert!(should_start(Some(&c), &next, true).is_err());
    assert!(should_start(Some(&c), &next, false).unwrap());
    c.retired = true;
    assert!(should_start(Some(&c), &t, true).is_err());
}

#[test]
fn readiness_retry_uses_the_current_operation_after_agent_reconnect() {
    let (service, _, ticket) = fixture();
    let request = Request {
        action: Action::ReadReady,
        service: Some(service),
        operation_id: Some(ticket.operation_id),
        revision: Some(ticket.revision),
    };
    let cursor = |retired| Cursor {
        ticket: ticket.clone(),
        retired,
    };
    assert_eq!(ready_ticket(Some(cursor(false)), &request).unwrap(), ticket);
    assert!(ready_ticket(Some(cursor(true)), &request).is_err());
    assert!(ready_ticket(None, &request).is_err());
    let next_request = Request {
        revision: Some(ticket.revision + 1),
        ..request
    };
    assert!(ready_ticket(Some(cursor(false)), &next_request).is_err());
}

#[test]
fn reconnect_keeps_reading_the_original_operation_when_agent_stages_a_replacement() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (service, mut deployment, ticket) = fixture();
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    fs::create_dir(root.join("control"))?;
    fs::set_permissions(root.join("control"), fs::Permissions::from_mode(0o700))?;
    files::snapshot(&root, &ticket, &serde_json::to_vec(&deployment)?)?;
    files::record(&root, &ticket, false)?;

    let agent = root.join("agent/state/services").join(service.to_string());
    fs::create_dir_all(&agent)?;
    deployment["workload_revision"] = json!(ticket.revision + 1);
    let new_operation = Uuid::from_u128(78);
    deployment["operation_id"] = json!(new_operation);
    let path = agent.join("deployment.json");
    fs::write(&path, serde_json::to_vec(&deployment)?)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

    let ready = |operation_id, revision| Request {
        action: Action::ReadReady,
        service: Some(service),
        operation_id: Some(operation_id),
        revision: Some(revision),
    };
    let current = ready(ticket.operation_id, ticket.revision);
    let staged = ready(new_operation, ticket.revision + 1);
    assert_eq!(ready_ticket(files::current(&root)?, &current)?, ticket);
    assert!(ready_ticket(files::current(&root)?, &staged).is_err());
    Ok(())
}

#[test]
fn stopped_before_ready_requires_exact_gpu_release_on_every_retry() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (_, deployment, ticket) = fixture();
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    fs::create_dir(root.join("control"))?;
    fs::set_permissions(root.join("control"), fs::Permissions::from_mode(0o700))?;
    files::snapshot(&root, &ticket, &serde_json::to_vec(&deployment)?)?;
    files::record(&root, &ticket, false)?;
    files::confirm_gpu_release(&root, &ticket)?;

    let invocation = "09".repeat(16);
    files::save_gpu_attempt(&root, &ticket, &invocation)?;
    files::record(&root, &ticket, true)?;
    assert!(files::ready(&root, &ticket).is_err());
    for _ in 0..2 {
        assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    }
    files::save_release(&root, &ticket, &"0a".repeat(16))?;
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    files::save_release(&root, &ticket, &invocation)?;
    files::confirm_gpu_release(&root, &ticket)?;
    Ok(())
}

#[test]
fn staged_credential_must_match_the_deployment_scope() {
    use actr_protocol::realm_membership::RealmClientKeyFile;
    use ed25519_dalek::SigningKey;

    let (_, deployment, ticket) = fixture();
    let raw = serde_json::to_vec(&deployment).unwrap();
    let key = SigningKey::from_bytes(&[4; 32]);
    let valid = RealmClientKeyFile::new(
        &ticket.realm,
        "test.example",
        deployment["issuer"].as_str().unwrap(),
        &key,
    );
    assert!(
        files::check_credential_scope(&serde_json::to_vec(&valid).unwrap(), &ticket, &raw).is_ok()
    );
    for (realm, provider, issuer) in [
        (
            "other@test.example",
            "test.example",
            "https://test.example/issuer",
        ),
        (
            "demo@test.example",
            "other.example",
            "https://test.example/issuer",
        ),
        (
            "demo@test.example",
            "test.example",
            "https://test.example/other",
        ),
    ] {
        let invalid = RealmClientKeyFile::new(realm, provider, issuer, &key);
        assert!(
            files::check_credential_scope(&serde_json::to_vec(&invalid).unwrap(), &ticket, &raw)
                .is_err()
        );
    }
}

#[test]
fn credential_handoff_keeps_one_private_copy_per_operation() -> Result<()> {
    use actr_protocol::realm_membership::RealmClientKeyFile;
    use ed25519_dalek::SigningKey;

    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (service, deployment, ticket) = fixture();
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let agent = root.join("agent/state/services").join(service.to_string());
    fs::create_dir_all(&agent)?;
    fs::create_dir(root.join("control"))?;
    fs::set_permissions(root.join("control"), fs::Permissions::from_mode(0o700))?;
    let raw = serde_json::to_vec(&deployment)?;
    let source = agent.join("realm-client.json");
    let write_private = |path: &Path, bytes: &[u8]| -> Result<()> {
        fs::write(path, bytes)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    };
    write_private(&agent.join("deployment.json"), &raw)?;
    let credential = |seed| {
        serde_json::to_vec(&RealmClientKeyFile::new(
            &ticket.realm,
            "test.example",
            "https://test.example/issuer",
            &SigningKey::from_bytes(&[seed; 32]),
        ))
    };
    let original = credential(4)?;
    write_private(&source, &original)?;
    let snapshot = files::snapshot(&root, &ticket, &raw)?.with_file_name("realm-client.json");
    files::snapshot_credential(&root, &ticket, &raw, 0)?;
    files::snapshot_credential(&root, &ticket, &raw, 0)?;
    assert_eq!(snapshot.metadata()?.mode() & 0o777, 0o600);
    write_private(&source, &credential(5)?)?;
    assert!(files::snapshot_credential(&root, &ticket, &raw, 0).is_err());
    assert!(fs::read(&snapshot)? == original);
    files::remove_credential(&root, &ticket)?;
    files::remove_credential(&root, &ticket)?;
    assert!(!snapshot.try_exists()?);
    assert!(source.is_file());
    Ok(())
}

#[test]
fn status_requires_matching_invocation_mainpid_and_managed_actor() {
    let (service, _, t) = fixture();
    let mut notice = Ready {
        ticket: t.clone(),
        id: format!("2af01.{}", t.realm),
        pid: 333,
        invocation: "09".repeat(16),
    };
    let wire = format!(
        "Id=asp-workload@{service}.service\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=333\nControlGroup=/system.slice/asp-workload@{service}.service\nStatusText={}\nInvocationID={}\n",
        t.status(),
        notice.invocation
    );
    let state = unit::State::parse(&wire, service).unwrap();
    state.validate(&t, &notice).unwrap();
    assert!(state.display(service, true, true).contains(&t.status()));
    assert!(
        !state
            .display(service, false, false)
            .contains("ASP_WORKLOAD_READY")
    );
    assert!(
        state
            .display(service, false, false)
            .contains("ActiveState=active\n")
    );
    for bad in [
        wire.replace("MainPID=333", "MainPID=334"),
        wire.replace("ASP_WORKLOAD_READY 12", "ASP_WORKLOAD_READY 13"),
        wire.replace(&notice.invocation, &"10".repeat(16)),
        wire.replace("SubState=running", "SubState=start"),
    ] {
        assert!(
            unit::State::parse(&bad, service)
                .unwrap()
                .validate(&t, &notice)
                .is_err()
        );
    }
    assert!(unit::State::parse(&format!("{wire}MainPID=222\n"), service).is_err());
    notice.id = "2af01.other@test.example".to_owned();
    assert!(state.validate(&t, &notice).is_err());
}

#[test]
fn absent_transient_unit_is_inactive_and_not_listed() {
    let service = Uuid::from_u128(41);
    let wire = format!(
        "Id=asp-workload@{service}.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlGroup=\nStatusText=\nInvocationID=\n"
    );
    let state = unit::State::parse(&wire, service).unwrap();
    assert!(!state.live());
    assert!(state.display(service, true, false).is_empty());
    assert_eq!(
        state.display(service, false, false),
        "ActiveState=inactive\nSubState=dead\nMainPID=0\nStatusText=\n"
    );
    assert!(unit::State::parse(&wire.replace("MainPID=0", "MainPID=22"), service).is_err());
    assert!(unit::State::parse(&wire, Uuid::from_u128(42)).is_err());
}

#[test]
fn deployment_snapshot_reader_rejects_ambiguous_files() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let service = Uuid::from_u128(45);
    let path = root
        .path()
        .join("agent/state/services")
        .join(service.to_string());
    fs::create_dir_all(&path).unwrap();
    let file = path.join("deployment.json");
    fs::write(&file, b"single deployment").unwrap();
    let uid = file.metadata().unwrap().uid();
    let read = || files::agent_deployment(root.path(), service, uid);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read().unwrap(), b"single deployment");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(read().is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let link = root.path().join("other");
    fs::hard_link(&file, &link).unwrap();
    assert!(read().is_err());
    fs::remove_file(&file).unwrap();
    symlink(&link, &file).unwrap();
    assert!(read().is_err());
    fs::remove_file(&file).unwrap();
    fs::rename(&link, &file).unwrap();
    let dir = root.path().join("linked");
    fs::rename(&path, &dir).unwrap();
    symlink(&dir, &path).unwrap();
    assert!(read().is_err());
}

#[test]
fn confirmed_release_marker_alone_does_not_prove_exit_or_restart() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (_, deployment, ticket) = fixture();
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    fs::create_dir(root.join("control"))?;
    fs::set_permissions(root.join("control"), fs::Permissions::from_mode(0o700))?;
    files::snapshot(&root, &ticket, &serde_json::to_vec(&deployment)?)?;
    files::record(&root, &ticket, false)?;
    let (ready, _) = recovery_fixture(&ticket);
    files::save_ready(&root, &ready)?;
    files::save_gpu_attempt(&root, &ticket, &ready.invocation)?;
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    assert!(files::recovery(&root, &ticket)?.is_none());

    // Simulate the marker written after the separate remote release succeeds.
    // This local test does not simulate the signed authority or GPU cleanup.
    files::save_release(&root, &ticket, &ready.invocation)?;
    files::confirm_gpu_release(&root, &ticket)?;
    assert!(files::recovery(&root, &ticket)?.is_none());
    let cursor = files::current(&root)?.context("missing cursor")?;
    assert!(should_start(Some(&cursor), &ticket, false).is_err());
    Ok(())
}

#[test]
fn reconciliation_requires_every_field_of_the_persisted_lease() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (temp, ticket, ready, record) = pending_recovery_fixture()?;
    let root = temp.path().canonicalize()?;
    let mut variants = Vec::new();
    let mut changed = record.lease;
    changed.owner.pool_id = Uuid::new_v4();
    variants.push(changed);
    let mut changed = record.lease;
    changed.owner.slot += 1;
    variants.push(changed);
    let mut changed = record.lease;
    changed.owner.service_id = Uuid::new_v4();
    variants.push(changed);
    let mut changed = record.lease;
    changed.owner.operation_id = Uuid::new_v4();
    variants.push(changed);
    let mut changed = record.lease;
    changed.owner.revision += 1;
    variants.push(changed);
    let mut changed = record.lease;
    changed.owner.instance_id = Uuid::new_v4();
    variants.push(changed);
    let mut changed = record.lease;
    changed.owner.release_digest[0] ^= 1;
    variants.push(changed);
    let mut changed = record.lease;
    changed.generation += 1;
    variants.push(changed);
    let mut changed = record.lease;
    changed.issued_at_ms += 1;
    variants.push(changed);
    let mut changed = record.lease;
    changed.expires_at_ms += 1;
    variants.push(changed);
    for changed in variants {
        assert!(require_pending_recovery(&root, &changed).is_err());
        assert!(reconciled_recovery(&root, &changed).is_err());
        assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    }

    // Simulate the broker only after its independent authority and drain checks.
    reconciled_recovery(&root, &record.lease)?;
    files::require_release(&root, &ticket, &ready.invocation)?;
    let cursor = files::current(&root)?.context("missing cursor")?;
    assert!(should_start(Some(&cursor), &ticket, false).is_err());
    Ok(())
}

#[test]
fn old_release_and_checkpoint_cannot_complete_a_replacement_operation() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (temp, old, _, record) = pending_recovery_fixture()?;
    let root = temp.path().canonicalize()?;
    // Simulate the separately verified cleanup before the new operation.
    reconciled_recovery(&root, &record.lease)?;
    files::confirm_gpu_release(&root, &old)?;
    let cursor = files::current(&root)?.context("missing cursor")?;
    let (service, mut deployment, _) = fixture();
    deployment["operation_id"] = json!(Uuid::from_u128(78));
    deployment["workload_revision"] = json!(old.revision + 1);
    let raw = serde_json::to_vec(&deployment)?;
    let next = files::ticket(&raw, service, "https://test.example:18443")?;
    assert!(should_start(Some(&cursor), &next, false)?);
    files::snapshot(&root, &next, &raw)?;
    files::record(&root, &next, false)?;
    let (mut ready, _) = recovery_fixture(&next);
    ready.invocation = "0a".repeat(16);
    files::save_ready(&root, &ready)?;
    files::save_gpu_attempt(&root, &next, &ready.invocation)?;

    assert!(files::save_release(&root, &old, &record.invocation).is_err());
    assert!(files::save_pending(&root, &old, &record).is_err());
    assert!(require_pending_recovery(&root, &record.lease).is_err());
    assert!(reconciled_recovery(&root, &record.lease).is_err());
    assert!(files::confirm_gpu_release(&root, &next).is_err());
    let current = files::current(&root)?.context("missing replacement cursor")?;
    assert!(should_start(Some(&current), &old, false).is_err());
    Ok(())
}

#[test]
fn invalid_or_regressed_checkpoint_does_not_confirm_release() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (temp, ticket, _, record) = pending_recovery_fixture()?;
    let root = temp.path().canonicalize()?;
    let mut older = record.clone();
    older.lease.issued_at_ms -= 1;
    assert!(files::save_pending(&root, &ticket, &older).is_err());
    assert_eq!(
        files::recovery(&root, &ticket)?.unwrap().lease,
        record.lease
    );

    let path =
        files::snapshot_path(&root, &ticket).with_file_name("remote-release-pending-v2.json");
    let original = fs::read(&path)?;
    for corrupted in [&b""[..], &b"{"[..], &b"{}"[..]] {
        fs::write(&path, corrupted)?;
        assert!(files::recovery(&root, &ticket).is_err());
        assert!(require_pending_recovery(&root, &record.lease).is_err());
        assert!(reconciled_recovery(&root, &record.lease).is_err());
        assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    }
    fs::write(&path, original)?;
    require_pending_recovery(&root, &record.lease)?;
    assert!(files::confirm_gpu_release(&root, &ticket).is_err());
    Ok(())
}
