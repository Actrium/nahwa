//! Operator reconciliation of a fenced launch. Failure never creates an
//! accelerator authorization. ASP still owns the latest-generation decision.
use crate::{
    authority::{AcceleratorAction, Cleanup, Client},
    control, slot,
};
use actr_protocol::{
    signed_json,
    verifier::{compute::execution::Deployment, now_ms},
};
use anyhow::{Context, Result, ensure};
use asp_protocol::accelerator::Lease;
use ed25519_dalek::{SigningKey, VerifyingKey};
use nahwa_evidence::hex_bytes;
use nahwa_gpu::Assignment;
use std::{fs, io::ErrorKind, os::unix::fs::MetadataExt, path::Path};

fn private(path: &Path, max: u64) -> Result<Vec<u8>> {
    let md = path.symlink_metadata()?;
    ensure!(
        path.canonicalize()? == path
            && md.is_file()
            && md.nlink() == 1
            && md.uid() == 0
            && md.mode() & 0o077 == 0
            && (1..=max).contains(&md.len()),
        "unsafe recovery input"
    );
    let data = fs::read(path)?;
    ensure!(data.len() == md.len() as usize, "recovery input changed");
    Ok(data)
}

fn drained(root: &Path, lease: &Lease) -> Result<()> {
    let id = lease.owner.instance_id.simple();
    let run = root.join(format!("run-{id}"));
    let md = run.symlink_metadata()?;
    ensure!(
        run.canonicalize()? == run && md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
        "unexpected launch root"
    );
    for unit in [
        format!("nahwa-{id}"),
        format!("nahwa-{id}-relay"),
        format!("asp-workload@{}", lease.owner.service_id),
    ] {
        let group = Path::new("/sys/fs/cgroup/system.slice").join(format!("{unit}.service"));
        match fs::read_to_string(group.join("cgroup.events")) {
            Ok(raw) => ensure!(
                raw.lines().any(|line| line == "populated 0"),
                "launch is not drained"
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                ensure!(!group.try_exists()?, "ambiguous cgroup")
            }
            Err(e) => return Err(e.into()),
        }
    }
    nahwa_gpu::device::check_no_private_devices()?;
    for dir in ["grant", "runtime", "volume"] {
        let path = run.join(dir);
        let md = match path.symlink_metadata() {
            Ok(md) => md,
            // Prior launches kept their private nodes in the data volume.
            Err(e) if dir == "grant" && e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        ensure!(
            md.is_dir()
                && md.uid() == 0
                && md.mode() & 0o022 == 0
                && fs::read_dir(&path)?.next().is_none(),
            "private devices or mounts still present"
        );
    }
    ensure!(
        !fs::read_to_string("/proc/self/mountinfo")?
            .contains(run.to_str().context("invalid path")?),
        "unexpected surviving mount"
    );
    slot::idle().map(drop)
}

fn approved(root: &Path, service: uuid::Uuid, lease: &Lease) -> Result<Deployment> {
    lease.validate()?;
    let ctrl = root.join("control");
    let folder = ctrl.join("release");
    let account = signed_json::parse(&private(&ctrl.join("accounts.json"), 4096)?)?;
    let key = VerifyingKey::from_bytes(&hex_bytes(
        account["operator"].as_str().context("operator pin")?,
    )?)?;
    let approved: Deployment = serde_json::from_value(signed_json::parse(&private(
        &folder.join("deployment.json"),
        65536,
    )?)?)?;
    approved
        .verify(
            &key,
            &private(&folder.join("deployment.sig"), 64)?,
            now_ms(),
        )
        .map_err(anyhow::Error::msg)?;
    ensure!(
        approved.service == service
            && lease.owner.service_id == service
            && lease.owner.pool_id == approved.pool
            && lease.owner.release_digest == approved.archive,
        "unrelated assignment"
    );
    Ok(approved)
}

fn assignment(approved: &Deployment, lease: &Lease) -> Result<Assignment> {
    Ok(Assignment {
        authority: VerifyingKey::from_bytes(&approved.verifier)?,
        deployment_digest: approved.digest().map_err(anyhow::Error::msg)?,
        device_digest: approved.device,
        owner: lease.owner,
    })
}

/// Lock the stopped broker and the matching, already drained device. This
/// never performs reconciliation or converts a quarantine into a release.
pub async fn maintenance(root: &Path, lease: &Lease) -> Result<impl Send + use<>> {
    lease.validate()?;
    let broker = control::maintenance_lock(root, &lease.owner).await?;
    let old = approved(root, lease.owner.service_id, lease)?;
    let slot = assignment(&old, lease)?;
    let worker = root.to_owned();
    let retired = *lease;
    let device = tokio::task::spawn_blocking(move || -> Result<_> {
        let guard = slot.maintenance(retired.generation)?;
        drained(&worker, &retired)?;
        Ok(guard)
    })
    .await??;
    ensure!(
        control::offline_service(root).await? == old.service,
        "service changed during maintenance"
    );
    Ok((device, broker))
}

pub async fn reconcile(root: &Path, lease_file: &Path) -> Result<()> {
    let service = control::offline_service(root).await?;
    let lease: Lease = serde_json::from_value(signed_json::parse(&private(lease_file, 16384)?)?)?;
    let _broker = control::maintenance_lock(root, &lease.owner).await?;
    let approved = approved(root, service, &lease)?;
    let ctrl = root.join("control");
    let secret = SigningKey::from_bytes(
        private(&ctrl.join("launcher.key"), 32)?
            .as_slice()
            .try_into()?,
    );
    ensure!(
        secret.verifying_key().as_bytes() == &approved.launcher,
        "wrong principal"
    );
    let assignment = assignment(&approved, &lease)?;
    let profile = private(&ctrl.join("release/profile.json"), 512 * 1024)?;
    let client = Client::from_profile(&approved, &profile, secret)?;
    let (revoked, lease) = client
        .accelerator(&assignment, AcceleratorAction::FenceGeneration(lease))
        .await?;
    let worker = root.to_owned();
    let _device =
        tokio::task::spawn_blocking(move || revoked.recover(move || drained(&worker, &lease)))
            .await??;
    ensure!(
        control::offline_service(root).await? == service,
        "changed recovery scope"
    );
    client
        .accelerator(
            &assignment,
            AcceleratorAction::Release(
                lease,
                Cleanup {
                    cgroup_drained: true,
                    nodes_removed: true,
                    engine_idle: true,
                },
            ),
        )
        .await?;
    control::recovered_release(root, &lease.owner)
}

/// Broker-owned equivalent of operator reconciliation for an already observed
/// Guest exit. The broker holds its mutation lock and singleton for this call.
pub(crate) async fn reconcile_automatic(root: &Path, lease: Lease) -> Result<()> {
    control::require_pending_recovery(root, &lease)?;
    let service = control::offline_service(root).await?;
    let approved = approved(root, service, &lease)?;
    let ctrl = root.join("control");
    let secret = SigningKey::from_bytes(
        private(&ctrl.join("launcher.key"), 32)?
            .as_slice()
            .try_into()?,
    );
    ensure!(
        secret.verifying_key().as_bytes() == &approved.launcher,
        "wrong principal"
    );
    let assignment = assignment(&approved, &lease)?;
    let profile = private(&ctrl.join("release/profile.json"), 512 * 1024)?;
    let client = Client::from_profile(&approved, &profile, secret)?;
    client
        .accelerator(&assignment, AcceleratorAction::Revoke(lease))
        .await?;
    let worker = root.to_owned();
    let local_assignment = self::assignment(&approved, &lease)?;
    let guard = tokio::task::spawn_blocking(move || -> Result<_> {
        // A candidate is created only after local release. Never clear a
        // fenced or quarantined slot on this automatic path.
        let guard = local_assignment.maintenance(lease.generation)?;
        drained(&worker, &lease)?;
        Ok(guard)
    })
    .await??;
    control::require_pending_recovery(root, &lease)?;
    ensure!(
        control::offline_service(root).await? == service,
        "changed recovery scope"
    );
    client
        .accelerator(
            &assignment,
            AcceleratorAction::Release(
                lease,
                Cleanup {
                    cgroup_drained: true,
                    nodes_removed: true,
                    engine_idle: true,
                },
            ),
        )
        .await?;
    let worker = root.to_owned();
    let _guard = tokio::task::spawn_blocking(move || -> Result<_> {
        drained(&worker, &lease)?;
        Ok(guard)
    })
    .await??;
    ensure!(
        control::offline_service(root).await? == service,
        "workload returned during recovery"
    );
    control::reconciled_recovery(root, &lease)
}
