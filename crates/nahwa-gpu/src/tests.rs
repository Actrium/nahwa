use super::*;
use asp_protocol::accelerator::Lease;
use ed25519_dalek::{Signer, SigningKey};

fn fixture(device: [u8; 32]) -> (Assignment, SigningKey) {
    let key = SigningKey::from_bytes(&[12; 32]);
    let id = |n: u32| format!("{n:032x}").parse().unwrap();
    (
        Assignment {
            owner: Owner {
                pool_id: id(1),
                slot: 0,
                service_id: id(2),
                operation_id: id(3),
                instance_id: id(4),
                revision: 12,
                release_digest: [23; 32],
            },
            deployment_digest: [3; 32],
            device_digest: device,
            authority: key.verifying_key(),
        },
        key,
    )
}
fn sample(a: &Assignment, challenge: [u8; 32]) -> Observation {
    let now = now_ms();
    Observation {
        lease: Lease {
            owner: a.owner,
            generation: 3,
            issued_at_ms: now - 1000,
            expires_at_ms: now + 90_000,
        },
        device_digest: a.device_digest,
        deployment_digest: a.deployment_digest,
        observed_at_ms: now,
        challenge,
        revoked: false,
    }
}

#[test]
fn an_old_or_foreign_slot_cannot_authorize_a_device() {
    let (a, key) = fixture([17; 32]);
    let request = a.lookup().unwrap();
    let original = sample(&a, request.challenge());
    let sig = key.sign(&original.signing_input().unwrap()).to_bytes();
    let pending = request.verify(&original, &sig).unwrap();
    assert!(pending.1.current());
    assert!(a.lookup().unwrap().verify(&original, &sig).is_err());
    for field in 0..6 {
        let request = a.lookup().unwrap();
        let mut o = sample(&a, request.challenge());
        match field {
            0 => o.device_digest = [1; 32],
            1 => o.deployment_digest = [2; 32],
            2 => o.lease.owner.revision += 1,
            3 => o.lease.owner.release_digest = [5; 32],
            4 => o.observed_at_ms += 3600,
            _ => o.lease.owner.operation_id = a.owner.instance_id,
        }
        let sig = key.sign(&o.signing_input().unwrap()).to_bytes();
        assert!(request.verify(&o, &sig).is_err());
    }
    let stale = Freshness {
        started: Instant::now(),
        deadline_ms: now_ms(),
    };
    assert!(!stale.current());
}

#[test]
fn startup_once_no_expiry_lease_keeps_startup_freshness_but_skips_steady_state_expiry() {
    let (a, key) = fixture([17; 32]);
    let request = a.lookup().unwrap();
    let mut o = sample(&a, request.challenge());
    o.lease.expires_at_ms = asp_protocol::accelerator::NO_EXPIRY_MS;
    let sig = key.sign(&o.signing_input().unwrap()).to_bytes();
    let pending = request.verify(&o, &sig).unwrap();
    assert_eq!(
        pending.0.expires_ms,
        asp_protocol::accelerator::NO_EXPIRY_MS
    );
    assert!(pending.1.current());

    let stale = Freshness {
        started: Instant::now(),
        deadline_ms: now_ms(),
    };
    assert!(!stale.current());
    assert!(observation_fresh(
        asp_protocol::accelerator::NO_EXPIRY_MS,
        &stale
    ));
    assert!(!observation_fresh(now_ms() + 90_000, &stale));
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a dedicated idle H20, isolated lease mount and an operator-pinned CDI record"]
fn isolated_h20_mapping() -> Result<()> {
    use std::{env, fs, os::unix::fs::MetadataExt, path::PathBuf, process::Command};
    let work = PathBuf::from(env::var("NAHWA_DEVICE_TEST")?);
    let uid = env::var("NAHWA_SANDBOX_UID")?.parse::<u32>()?;
    let local = fs::metadata(work.join("lease"))?;
    let live = fs::metadata("/data/nahwa-device-leases")?;
    ensure!(
        (live.dev(), live.ino()) == (local.dev(), local.ino())
            && work.starts_with("/data")
            && uid != 0,
        "test needs its own lease mount"
    );
    let pins: serde_json::Value = serde_json::from_slice(&fs::read(work.join("inventory.json"))?)?;
    let cdi = fs::read(work.join("cdi.json"))?;
    ensure!(
        hex::encode(actr_protocol::verifier::hash_bytes(&fs::read(
            "/usr/bin/nvidia-smi"
        )?)) == pins["smi"],
        "SMI executable changed"
    );
    let run = |args: &[&str]| -> Result<String> {
        let out = Command::new("/usr/bin/timeout")
            .args(["12", "/usr/bin/nvidia-smi"])
            .args(args)
            .output()?;
        ensure!(
            out.status.success() && out.stdout.len() < 65536,
            "SMI check failed"
        );
        Ok(String::from_utf8(out.stdout)?)
    };
    let idle = || run(&["--query-compute-apps=pid", "--format=csv,noheader,nounits"]);
    let plan = DevicePlan::inspect(
        &cdi,
        hex::decode(pins["tools"]["cdi.json"].as_str().unwrap())?
            .try_into()
            .unwrap(),
        hex::decode(pins["device"].as_str().unwrap())?
            .try_into()
            .unwrap(),
        "580.178.04",
        &run(&[
            "--query-gpu=name,uuid,driver_version",
            "--format=csv,noheader",
        ])?,
        &run(&["conf-compute", "-q"])?,
        &run(&["conf-compute", "-d"])?,
    )?;
    let (approval, key) = fixture(plan.uuid_sha256());
    let request = approval.lookup()?;
    let mut observation = sample(&approval, request.challenge());
    let signed = key.sign(&observation.signing_input()?).to_bytes();
    let mut slot = request.verify(&observation, &signed)?.acquire(plan, idle)?;
    let nodes = slot.private_devices(uid)?;
    let props = nodes.properties()?;
    ensure!(props.len() == 8, "unexpected runtime grant");
    let unit = |allow: bool| -> Result<()> {
        let mut cmd = Command::new("/usr/bin/systemd-run");
        cmd.args([
            "--quiet",
            "--collect",
            "--wait",
            "--pipe",
            "--uid",
            &uid.to_string(),
            "-p",
            "RuntimeMaxSec=12",
            "-p",
            "PrivateNetwork=yes",
            "-p",
            "LimitMEMLOCK=1G",
            "-p",
            "TemporaryFileSystem=/tmp:mode=1777,nosuid,nodev,size=128M",
            "--setenv=HOME=/tmp",
            "--setenv=TMPDIR=/tmp",
            "-p",
            "ProtectSystem=strict",
            "-p",
            "NoNewPrivileges=yes",
        ]);
        for prop in props.iter().take(if allow { props.len() } else { 2 }) {
            cmd.args(["-p", prop]);
        }
        cmd.args([
            "-p",
            &format!(
                "BindReadOnlyPaths={}/cuda-probe:/run/nahwa-cuda-probe",
                work.display()
            ),
            "--setenv=CUDA_CACHE_DISABLE=1",
            "--",
            "/usr/bin/env",
            "/run/nahwa-cuda-probe",
        ]);
        if !allow {
            cmd.arg("--no-grant");
        }
        let output = cmd.output()?;
        let stdout = String::from_utf8(output.stdout)?;
        let expected = if allow {
            stdout.starts_with("CUDA_OK name=NVIDIA H20 sm=90 ")
                && stdout.ends_with(" elements=128\n")
        } else {
            stdout == "GPU_ACCESS_DENIED nodes=0 opened=0\n"
        };
        ensure!(
            output.status.success() && expected,
            "unexpected GPU probe result for allow={allow}, status={}, result={:?}, error={:?}",
            output.status,
            stdout.chars().take(128).collect::<String>(),
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(256)
                .collect::<String>()
        );
        Ok(())
    };
    unit(false)?;
    unit(true)?;
    nodes.revalidate()?;
    slot.fence()?;
    assert!(slot.check().is_err());
    nodes.release()?;
    unit(false)?;
    let lookup = approval.lookup()?;
    observation.revoked = true;
    observation.observed_at_ms = now_ms();
    observation.challenge = lookup.challenge();
    let sig = key.sign(&observation.signing_input()?).to_bytes();
    slot.release(lookup.verify(&observation, &sig)?, || {
        DevicePlan::require_idle(&idle()?)
    })?;
    device::check_no_private_devices()?;
    Ok(())
}
