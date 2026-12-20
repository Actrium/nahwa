//! Only the broker snapshot and root-owned trust directory select a workload.
use super::*;
use actr_protocol::{app_profile::jcs, signed_json, verifier::compute::POLICY_VERSION};
use asp_protocol::local::SignedRelease;
use nahwa_integrity::tree::trusted_file_digest;
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt, chown},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Accounts {
    operator: String,
    pub guest_uid: u32,
    pub guest_gid: u32,
    pub hyper_uid: u32,
    pub hyper_gid: u32,
    unpack_uid: u32,
    unpack_gid: u32,
}
impl Accounts {
    fn validate(&self) -> Result<()> {
        for ids in [
            [self.guest_uid, self.hyper_uid, self.unpack_uid],
            [self.guest_gid, self.hyper_gid, self.unpack_gid],
        ] {
            ensure!(
                ids.iter().all(|id| (1..u32::MAX).contains(id))
                    && ids[0] != ids[1]
                    && ids[0] != ids[2]
                    && ids[1] != ids[2],
                "separate, unprivileged identities required"
            );
        }
        Ok(())
    }
}
pub(super) struct Boot {
    pub root: PathBuf,
    pub snapshot: PathBuf,
    pub run: PathBuf,
    pub unit: String,
    pub deployment: Deployment,
    pub instance: Uuid,
    pub revision: u64,
    pub operation: Uuid,
    pub accounts: Accounts,
    pub inventory: inventory::Inventory,
    pub spec: crate::spec::Workload,
    pub client: Client,
    pub verifier: VerifyingKey,
    pub deployment_signature: [u8; 64],
    pub asp: asp_protocol::Deployment,
    profile: Vec<u8>,
    approval: SignedRelease,
}
fn read(path: &Path, limit: u64, secret: bool) -> Result<Vec<u8>> {
    let md = path.symlink_metadata()?;
    ensure!(
        path.canonicalize()? == path
            && md.uid() == 0
            && md.nlink() == 1
            && md.is_file()
            && md.mode() & (if secret { 0o077 } else { 0o022 }) == 0
            && (1..=limit).contains(&md.len()),
        "unsafe host input"
    );
    let bytes = fs::read(path)?;
    ensure!(
        bytes.len() as u64 == md.len() && trusted_file_digest(path, 0)? == hash_bytes(&bytes),
        "changed host input"
    );
    Ok(bytes)
}
fn decode<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_value(signed_json::parse(&read(
        path, 65536, false,
    )?)?)?)
}
fn directory(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    fs::create_dir(path)?;
    chown(path, Some(uid), Some(gid))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}
struct Approved {
    accounts: Accounts,
    deployment: Deployment,
    deployment_signature: [u8; 64],
    approval: SignedRelease,
    profile: Vec<u8>,
}

fn authorize(root: &Path, service: Uuid, asp: &asp_protocol::Deployment) -> Result<Approved> {
    let control = root.join("control");
    let release = control.join("release");
    let c = release.symlink_metadata()?;
    ensure!(
        c.is_dir() && c.uid() == 0 && c.mode() & 0o022 == 0,
        "untrusted release root"
    );
    let accounts: Accounts = decode(&control.join("accounts.json"))?;
    accounts.validate()?;
    let deployment: Deployment = decode(&release.join("deployment.json"))?;
    let operator = VerifyingKey::from_bytes(&hex_bytes(&accounts.operator)?)?;
    let now = now_ms();
    let deployment_signature: [u8; 64] = read(&release.join("deployment.sig"), 64, false)?
        .as_slice()
        .try_into()?;
    deployment
        .verify(&operator, &deployment_signature, now)
        .map_err(anyhow::Error::msg)?;
    let domain = actr_protocol::uri::parse_realm_name(&deployment.realm)?
        .domain()
        .to_owned();
    let approval: SignedRelease = decode(&release.join("approval.json"))?;
    let authorized = approval.verify(
        &operator,
        deployment.pool,
        &crate::control::provider(root)?,
        now,
    )?;
    let r = authorized.release();
    let profile = read(&release.join("profile.json"), 512 * 1024, false)?;
    ensure!(
        deployment.profile == hash_bytes(&profile)
            && r.service_id == service
            && deployment.service == r.service_id
            && deployment.package_ref == r.package_ref
            && deployment.realm == asp.realm
            && deployment.profile_sequence == asp.profile_sequence
            && !asp.open_join
            && asp.generate_peer_acl
            && asp.realm_profile.as_deref().map(str::as_bytes) == Some(&profile)
            && deployment.release == r.digest()?
            && deployment.archive == hex_bytes(&r.package.service.sha256)?
            && deployment.manifest == hex_bytes(&r.manifest_sha256)?
            && deployment.model == hex_bytes(&r.model_sha256)?
            && deployment.hardware_profile == hex_bytes(&r.hardware_profile_sha256)?
            && r.public_only
            && deployment.expires_ms <= r.expires_ms
            && r.policy == POLICY_VERSION,
        "unapproved assignment"
    );
    let document: actr_protocol::app_profile::AppProfile =
        serde_json::from_value(signed_json::parse(&profile)?)?;
    document
        .validate_fields(&asp.realm)
        .map_err(anyhow::Error::msg)?;
    let selection = document
        .selection
        .as_ref()
        .context("missing package selection")?;
    r.verify_selection(selection)?;
    ensure!(
        document.app.name == asp.realm
            && document.provider.id == domain
            && document.app.status == actr_protocol::app_profile::AppStatus::Active
            && document.policy.membership == actr_protocol::app_profile::MembershipMode::InviteOnly
            && document.sequence == asp.profile_sequence,
        "unrelated App Profile"
    );
    // This authenticates the operator's commitment, not the Realm signature.
    // Hyper and Loran must independently authenticate the Realm before use.
    authorized
        .verify_committed_profile(&profile, &deployment, &deployment_signature, now)?
        .verify_deployment(asp, service, deployment.pool)?;

    Ok(Approved {
        accounts,
        deployment,
        deployment_signature,
        approval,
        profile,
    })
}

/// Presence is only a transfer hint. Every launch authenticates the full archive.
pub(crate) fn cache_status(root: &Path, service: Uuid, raw: &[u8]) -> Result<bool> {
    let asp = serde_json::from_value(signed_json::parse(raw)?)?;
    let a = authorize(root, service, &asp)?;
    package::incoming::present(root, a.deployment.archive, a.approval.release.size)
}

impl Boot {
    pub(super) fn prepare(root: &Path, snapshot: &Path) -> Result<Self> {
        let (service, operation, revision, asp) = control::assignment(root, snapshot)?;
        let Approved {
            accounts,
            deployment,
            deployment_signature,
            approval,
            profile,
        } = authorize(root, service, &asp)?;
        let control = root.join("control");
        let key = SigningKey::from_bytes(
            read(&control.join("launcher.key"), 32, true)?
                .as_slice()
                .try_into()?,
        );
        ensure!(
            key.verifying_key().as_bytes() == &deployment.launcher,
            "different local authority"
        );
        let verifier = VerifyingKey::from_bytes(&deployment.verifier)?;
        let client = Client::new(service, deployment.realm.clone(), key, verifier)?;
        let raw = read(&control.join("workload.json"), 65536, false)?;
        let spec: crate::spec::Workload = serde_json::from_value(signed_json::parse(&raw)?)?;
        spec.validate()?;
        let inventory = inventory::measure(root)?;
        ensure!(
            hex::encode(hash_bytes(&raw)) == inventory.workload
                && spec.service == asp.package.service.actor_type,
            "different workload allowance"
        );
        ensure!(
            inventory.digest() == deployment.inventory
                && hex_bytes::<32>(&inventory.device)? == deployment.device
                && std::env::current_exe()? == root.join("tools/launcher/actr")
                && inventory.tool("launcher/actr")?
                    == trusted_file_digest(&std::env::current_exe()?, 0)?,
            "host or launcher changed"
        );
        let instance = Uuid::new_v4();
        let run = root.join(format!("run-{}", instance.simple()));
        let unit = format!("nahwa-{}", instance.simple());
        directory(&run, 0, 0, 0o711)?;
        for folder in ["bundle", "hyper", "policy", "policy/syd", "policy/syd/oci"] {
            directory(&run.join(folder), 0, 0, 0o755)?;
        }
        for folder in ["volume", "trusted"] {
            directory(&run.join(folder), 0, accounts.guest_gid, 0o750)?;
        }
        directory(
            &run.join("rootless"),
            accounts.guest_uid,
            accounts.guest_gid,
            0o700,
        )?;
        Ok(Self {
            root: root.into(),
            snapshot: snapshot.into(),
            run,
            unit,
            deployment,
            instance,
            operation,
            revision,
            accounts,
            inventory,
            spec,
            profile,
            client,
            deployment_signature,
            verifier,
            asp,
            approval,
        })
    }
    pub(super) fn check(&self) -> Result<()> {
        let (service, operation, revision, _) = control::assignment(&self.root, &self.snapshot)?;
        ensure!(
            service == self.deployment.service
                && operation == self.operation
                && revision == self.revision
                && now_ms() < self.deployment.expires_ms,
            "operation superseded"
        );
        Ok(())
    }
    pub(super) fn assignment(&self) -> Result<Assignment> {
        let d = &self.deployment;
        Ok(Assignment {
            authority: self.verifier,
            device_digest: d.device,
            deployment_digest: d.digest().map_err(anyhow::Error::msg)?,
            owner: Owner {
                pool_id: d.pool,
                slot: 0,
                service_id: d.service,
                operation_id: self.operation,
                revision: self.revision,
                instance_id: self.instance,
                release_digest: d.archive,
            },
        })
    }
    pub(super) async fn package(&self, cancelled: &AtomicBool) -> Result<Package> {
        let d = &self.deployment;
        let r = &self.approval.release;
        let current = || {
            ensure!(
                !cancelled.load(Ordering::Acquire) && now_ms() < d.expires_ms,
                "verification cancelled or expired"
            );
            Ok(())
        };
        eprintln!("Checking signed archive, model and runtime");
        if !package::incoming::present(&self.root, d.archive, r.size)? {
            let uid = control::agent_uid(&self.root).await?;
            package::incoming::import(&self.root, self.operation, uid, d.archive, r.size, || {
                current()?;
                self.check()
            })?;
        }
        let mut package = Package::open(
            &self.root,
            &self.run,
            package::Expected {
                spec: &self.spec,
                size: r.size,
                artifact: &r.package.service,
                manifest_sha256: d.manifest,
                model_sha256: d.model,
                oci_sha256: hex_bytes(&r.oci_sha256)?,
                guest_sha256: d.guest,
            },
            current,
        )?;
        let operator = VerifyingKey::from_bytes(&hex_bytes(&self.accounts.operator)?)?;
        let release = self
            .approval
            .verify(&operator, d.pool, &r.audience, now_ms())?;
        release.verify_metadata(package.manifest(), package.signature())?;
        let committed = release.verify_committed_profile(
            &self.profile,
            d,
            &self.deployment_signature,
            now_ms(),
        )?;
        committed.verify_deployment(&self.asp, d.service, d.pool)?;
        package.verify_dependencies(&release, committed.selection())?;
        ensure!(
            package.model_digest() == d.model
                && package.model_bytes() > 0
                && package
                    .runtime_bytes()
                    .checked_add(r.size)
                    .and_then(|n| n.checked_add(512 << 20))
                    .is_some_and(|n| n <= r.resources.storage_bytes),
            "insufficient local disk budget"
        );
        self.check()?;
        eprintln!("Archive authenticated. Extracting the verified code layer");
        package
            .unpack(
                package::Unpack {
                    uid: self.accounts.unpack_uid,
                    gid: self.accounts.unpack_gid,
                    bwrap_sha256: self.inventory.tool("bwrap")?,
                    umoci_sha256: hex_bytes(&self.inventory.umoci)?,
                },
                current,
            )
            .await?;
        let digest = package.stage_runtime(current)?;
        ensure!(digest == package.runtime_digest(), "runtime changed");
        self.check()?;
        Ok(package)
    }
    pub(super) fn guest_log(&self, package: &Package) -> Result<bool> {
        package.guest_log(self.approval.release.guest_log)
    }

    pub(super) async fn start_relay(&self, pkg: &Package, guest_log: bool) -> Result<Arc<Relay>> {
        let a = &self.accounts;
        Ok(Arc::new(
            Relay::start(relay::Launch {
                spec: &self.spec,
                root: &self.root,
                run: &self.run,
                unit: &self.unit,
                uid: a.hyper_uid,
                gid: a.hyper_gid,
                guest_uid: a.guest_uid,
                guest_gid: a.guest_gid,
                guest_log,
                relay_sha256: self.inventory.tool("actr")?,
                deployment: &self.asp,
                target_package: &self.deployment.package_ref,
                profile: &self.profile,
                profile_sha256: self.deployment.profile,
                hardware_profile: self.deployment.hardware_profile,
                instance: self.instance,
                deployment_digest: self.deployment.digest().map_err(anyhow::Error::msg)?,
                publisher: pkg.publisher(),
                verifier: &self.verifier,
                manifest: pkg.manifest(),
                signature: pkg.signature(),
                proto: pkg.proto(),
            })
            .await?,
        ))
    }
    pub(super) fn sandbox(
        &self,
        slot: &Slot,
        rt: &Runtime,
        guest_log: bool,
    ) -> Result<(sandbox::Launch, [u8; 32])> {
        let a = &self.accounts;
        let policy = self.root.join("control/guest.syd-3");
        let layout = bundle::Layout {
            entry: &self.spec.entry,
            runtime_dir: &self.spec.runtime_dir,
            run: &self.run,
            runtime: rt.root(),
            unit: &self.unit,
            uid: a.guest_uid,
            gid: a.guest_gid,
            memory_bytes: self.asp.memory_bytes,
        };
        let approved = layout.prepare(slot.plan())?;
        let mut cfg = File::create_new(self.run.join("bundle/config.json"))?;
        cfg.write_all(jcs(&approved).as_bytes())?;
        cfg.sync_all()?;
        let mut measured = approved.clone();
        measured["annotations"] = json!({"org.exherbo.syd.config":bundle::policy(&self.spec.entry,&self.spec.runtime_dir)?});
        let digest = hash_bytes(jcs(&measured).as_bytes());
        let pins = sandbox::Pins {
            entry: self.deployment.guest,
            syd: self.inventory.tool("syd-oci")?,
            supervisor: self.inventory.tool("actr-oci-supervisor")?,
            jit_guard: self.inventory.tool("jit-guard")?,
            policy: hex_bytes(&self.inventory.policy)?,
        };
        Ok((
            sandbox::Launch {
                entry: self.spec.entry.clone(),
                runtime_dir: self.spec.runtime_dir.clone(),
                run: self.run.clone(),
                tools: self.root.join("tools"),
                policy,
                unit: self.unit.clone(),
                uid: a.guest_uid,
                gid: a.guest_gid,
                approved,
                guest_log,
                pins,
            },
            digest,
        ))
    }
}
