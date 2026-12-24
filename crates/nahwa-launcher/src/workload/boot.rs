//! Only the broker snapshot and root-owned trust directory select a workload.
use super::*;
use actr_protocol::{app_profile::jcs, signed_json, verifier::compute::POLICY_VERSION};
use asp_protocol::{authorization::DirectDeploymentApproval, local::{Release, SignedRelease}};
use nahwa_integrity::tree::trusted_file_digest;
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt, chown},
    process::{Command, Stdio},
    sync::Mutex,
    thread,
};

const AUTHORITY_CACHE: Duration = Duration::from_secs(5);
const AUTHORITY_TIMEOUT: Duration = Duration::from_secs(5);

/// Cache only a recent successful observation from the authority. Any failed
/// local or remote check permanently fences this launch instance.
#[derive(Default)]
struct CurrentAuthority(Mutex<AuthorityState>);

#[derive(Default)]
enum AuthorityState {
    #[default]
    Unchecked,
    Fresh(Instant),
    Degraded {
        since: Instant,
    },
    Fenced,
}

impl CurrentAuthority {
    fn check(
        &self,
        force: bool,
        mut check_local: impl FnMut() -> Result<()>,
        verify: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?;
        ensure!(
            !matches!(*state, AuthorityState::Fenced),
            "current authorization permanently lost"
        );
        // Set the terminal state before either check. A failure must not be
        // hidden by a later cached hit or an independently successful retry.
        let previous = std::mem::replace(&mut *state, AuthorityState::Fenced);
        check_local()?;
        if let AuthorityState::Fresh(at) = previous
            && !force
            && at.elapsed() < AUTHORITY_CACHE
        {
            *state = AuthorityState::Fresh(at);
            return Ok(());
        }
        let start = Instant::now();
        if let Err(err) = verify() {
            if !force
                && matches!(
                    previous,
                    AuthorityState::Fresh(_) | AuthorityState::Degraded { .. }
                )
                && crate::authority::is_transient_verifier_error(&err)
            {
                let since = match previous {
                    AuthorityState::Degraded { since } => since,
                    _ => start,
                };
                if since.elapsed() < super::monitor::CONTROL_PLANE_GRACE {
                    check_local()?;
                    *state = AuthorityState::Degraded { since };
                    return Ok(());
                }
            }
            return Err(err);
        }
        // The assignment can change while the online check is in flight.
        check_local()?;
        ensure!(
            start.elapsed() < AUTHORITY_CACHE,
            "authority check timed out"
        );
        *state = AuthorityState::Fresh(start);
        Ok(())
    }
}

fn verify_current(service: Uuid, deployment_sha256: &[u8; 32]) -> Result<()> {
    run_current(
        Path::new("/usr/local/libexec/nahwa-provision"),
        service,
        deployment_sha256,
        AUTHORITY_TIMEOUT,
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
                ensure!(
                    status.success(),
                    match status.code() {
                        Some(20) => "live authorization deadline exceeded",
                        Some(21) => "no authenticated authority response",
                        Some(22) => "authenticated authority unavailable",
                        Some(23) => "authority did not confirm current authorization",
                        Some(24) => "invalid live authorization reply",
                        Some(25) => "authenticated authority reply interrupted",
                        _ => "current authorization refused",
                    }
                );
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
    pub asp: asp_protocol::Deployment,
    profile: Vec<u8>,
    approval: Approval,
    authority: CurrentAuthority,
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

fn signed_files(root: &Path) -> Result<[[u8; 32]; 4]> {
    let release = root.join("control/release");
    Ok([
        hash_bytes(&read(&release.join("approval.json"), 65536, false)?),
        hash_bytes(&read(&release.join("deployment.json"), 65536, false)?),
        hash_bytes(&read(&release.join("deployment.sig"), 64, false)?),
        hash_bytes(&read(&release.join("profile.json"), 512 * 1024, false)?),
    ])
}

fn check_local_authorization(root: &Path, service: Uuid, expected: &[[u8; 32]; 4]) -> Result<()> {
    ensure!(
        root == Path::new("/data").join(format!("nahwa-{}", service.simple()))
            && signed_files(root)? == *expected,
        "local authorization changed"
    );
    Ok(())
}

fn check_current(root: &Path, service: Uuid, expected: &[[u8; 32]; 4]) -> Result<()> {
    check_local_authorization(root, service, expected)?;
    verify_current(service, &expected[1])?;
    check_local_authorization(root, service, expected)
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
    approval: Approval,
    profile: Vec<u8>,
}

enum Approval {
    Operator { release: Box<SignedRelease>, deployment_signature: [u8; 64], signed_files: [[u8; 32]; 4] },
    Direct { approval: Box<DirectDeploymentApproval>, marker: [u8; 32] },
}

impl Approval {
    fn release(&self) -> &Release {
        match self {
            Self::Operator { release, .. } => &release.release,
            Self::Direct { approval, .. } => &approval.release,
        }
    }

    fn check_local(&self, root: &Path, service: Uuid) -> Result<()> {
        match self {
            Self::Operator { signed_files, .. } => check_local_authorization(root, service, signed_files),
            Self::Direct { marker, .. } => {
                ensure!(hash_bytes(&read(&root.join("control/fresh-volume.json"), 8192, true)?) == *marker,
                    "fresh volume binding changed");
                Ok(())
            }
        }
    }

    fn check_online(&self, service: Uuid, operation: Uuid, revision: u64) -> Result<()> {
        match self {
            Self::Operator { signed_files, .. } => verify_current(service, &signed_files[1]),
            Self::Direct { approval, .. } => {
                ensure!(&direct_approval(service, operation, revision)? == approval.as_ref(),
                    "direct deployment approval changed");
                Ok(())
            }
        }
    }
}

fn direct_approval(service: Uuid, operation: Uuid, revision: u64) -> Result<DirectDeploymentApproval> {
    let output = Command::new("/usr/bin/timeout")
        .args(["-k", "1", "4", "/usr/local/libexec/nahwa-provision", "verify-direct-deployment",
               &service.to_string(), &operation.to_string(), &revision.to_string()])
        .env_clear().stdin(Stdio::null()).stderr(Stdio::null()).output()?;
    if matches!(output.status.code(), Some(75) | Some(124)) {
        return Err(anyhow::Error::new(
            crate::authority::TransientVerifierError(
                "direct deployment approval temporarily unavailable",
            ),
        ));
    }
    ensure!(output.status.success() && (1..=144 * 1024).contains(&output.stdout.len()),
        "direct deployment approval unavailable");
    Ok(serde_json::from_value(signed_json::parse(&output.stdout)?)?)
}

fn authorize_direct(root: &Path, service: Uuid, operation: Uuid, revision: u64, asp: &asp_protocol::Deployment) -> Result<Approved> {
    let control = root.join("control");
    let accounts: Accounts = decode(&control.join("accounts.json"))?;
    accounts.validate()?;
    ensure!(accounts.operator.is_empty(), "unexpected Operator configuration for fresh volume");
    let marker = hash_bytes(&read(&control.join("fresh-volume.json"), 8192, true)?);
    let approval = direct_approval(service, operation, revision)?;
    let deployment = approval.deployment.clone();
    ensure!(approval.matches_assignment(asp) && deployment.service == service
        && deployment.generation != 0 && asp.generate_peer_acl,
        "task differs from the current direct deployment approval");
    let profile = asp.realm_profile.as_deref().context("missing signed Test App Profile")?.as_bytes().to_vec();
    let document = parse_profile(&profile, asp)?;
    approval.release.verify_selection(document.selection.as_ref().context("missing package selection")?)?;
    let provider = String::from_utf8(read(&root.join("agent/provider"), 255, false)?)?;
    let provider = provider.trim();
    ensure!(
        approval.release.audience == provider,
        "direct deployment does not match the measured ASP provider"
    );
    Ok(Approved { accounts, deployment, profile, approval: Approval::Direct { approval: Box::new(approval), marker } })
}

fn parse_profile(raw: &[u8], asp: &asp_protocol::Deployment) -> Result<actr_protocol::app_profile::AppProfile> {
    let document: actr_protocol::app_profile::AppProfile = serde_json::from_value(signed_json::parse(raw)?)?;
    document.validate_fields(&asp.realm).map_err(anyhow::Error::msg)?;
    let domain = actr_protocol::uri::parse_realm_name(&asp.realm)?;
    ensure!(document.app.name == asp.realm && document.provider.id == domain.domain()
        && document.app.status == actr_protocol::app_profile::AppStatus::Active
        && asp.open_join == (document.policy.membership == actr_protocol::app_profile::MembershipMode::Open)
        && document.sequence == asp.profile_sequence, "unrelated App Profile");
    Ok(document)
}

fn authorize(root: &Path, service: Uuid, operation: Uuid, revision: u64, asp: &asp_protocol::Deployment) -> Result<Approved> {
    match Path::new("/etc/actrium/fresh-asp-profile.json").symlink_metadata() {
        Ok(_) => return authorize_direct(root, service, operation, revision, asp),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let signed_files = signed_files(root)?;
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
            && asp.generate_peer_acl
            && asp.realm_profile.as_deref().map(str::as_bytes) == Some(&profile)
            && deployment.release == r.digest()?
            && deployment.archive == hex_bytes(&r.package.service.sha256)?
            && deployment.manifest == hex_bytes(&r.manifest_sha256)?
            && deployment.model == hex_bytes(&r.model_sha256)?
            && deployment.hardware_profile == hex_bytes(&r.hardware_profile_sha256)?
            && r.public_only
            && r.policy == POLICY_VERSION,
        "unapproved assignment"
    );
    let document = parse_profile(&profile, asp)?;
    let selection = document
        .selection
        .as_ref()
        .context("missing package selection")?;
    r.verify_selection(selection)?;
    // This authenticates the operator's commitment, not the Realm signature.
    // Hyper and Loran must independently authenticate the Realm before use.
    authorized
        .verify_committed_profile(&profile, &deployment, &deployment_signature, now)?
        .verify_deployment(asp, service, deployment.pool)?;

    Ok(Approved {
        accounts,
        deployment,
        approval: Approval::Operator { release: Box::new(approval), deployment_signature, signed_files },
        profile,
    })
}

/// Presence is only a transfer hint. Every launch authenticates the full archive.
pub(crate) fn cache_status(root: &Path, service: Uuid, operation: Uuid, revision: u64, raw: &[u8]) -> Result<bool> {
    let asp = serde_json::from_value(signed_json::parse(raw)?)?;
    let a = authorize(root, service, operation, revision, &asp)?;
    a.approval.check_local(root, service)?;
    if matches!(a.approval, Approval::Operator { .. }) {
        a.approval.check_online(service, operation, revision)?;
        a.approval.check_local(root, service)?;
    }
    package::incoming::present(root, a.deployment.archive, a.approval.release().size)
}

impl Boot {
    pub(super) fn prepare(root: &Path, snapshot: &Path) -> Result<Self> {
        let (service, operation, revision, asp) = control::assignment(root, snapshot)?;
        let Approved {
            accounts,
            deployment,
            approval,
            profile,
        } = authorize(root, service, operation, revision, &asp)?;
        let authority = CurrentAuthority::default();
        authority.check(true, || approval.check_local(root, service), || approval.check_online(service, operation, revision))?;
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
        let client = Client::from_profile(&deployment, &profile, key)?;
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
            verifier,
            asp,
            approval,
            authority,
        })
    }
    pub(super) fn check(&self) -> Result<()> {
        self.check_with_freshness(false)
    }

    pub(super) fn check_fresh(&self) -> Result<()> {
        self.check_with_freshness(true)
    }

    fn check_with_freshness(&self, force: bool) -> Result<()> {
        self.authority.check(
            force,
            || {
                let (service, operation, revision, _) =
                    control::assignment(&self.root, &self.snapshot)?;
                ensure!(
                    service == self.deployment.service
                        && operation == self.operation
                        && revision == self.revision,
                    "operation superseded"
                );
                self.approval.check_local(&self.root, service)
            },
            || self.approval.check_online(self.deployment.service, self.operation, self.revision),
        )
    }

    /// Keep checking while long-running operations are awaiting their peers.
    pub(super) async fn authorization_failure(&self) -> anyhow::Error {
        loop {
            if let Err(error) = self.check() {
                return error.context("current authorization lost");
            }
            sleep(Duration::from_secs(1)).await;
        }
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
        let r = self.approval.release();
        let current = || {
            ensure!(!cancelled.load(Ordering::Acquire), "verification cancelled");
            self.check()
        };
        eprintln!(
            "Checking archive manifest signature, layout and Guest binary (skipping full archive/model/runtime readback hashes)"
        );
        if !package::incoming::present(&self.root, d.archive, r.size)? {
            let uid = control::agent_uid(&self.root).await?;
            package::incoming::import(&self.root, self.operation, uid, d.archive, r.size, || {
                current()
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
        match &self.approval {
            Approval::Operator {
                release: signed,
                deployment_signature,
                ..
            } => {
                let operator = VerifyingKey::from_bytes(&hex_bytes(&self.accounts.operator)?)?;
                let release = signed.verify(&operator, d.pool, &r.audience, now_ms())?;
                release.verify_metadata(package.manifest(), package.signature())?;
                let committed = release.verify_committed_profile(
                    &self.profile,
                    d,
                    deployment_signature,
                    now_ms(),
                )?;
                committed.verify_deployment(&self.asp, d.service, d.pool)?;
                package.verify_dependencies(&release, committed.selection())?;
            }
            Approval::Direct { approval, .. } => {
                let manifest = r.verify_metadata(package.manifest(), package.signature())?;
                let document = parse_profile(&self.profile, &self.asp)?;
                let selection = document
                    .selection
                    .as_ref()
                    .context("missing package selection")?;
                if !manifest.dependencies.is_empty() {
                    let lock_raw = package
                        .lock()
                        .context("missing signed dependency lock")?;
                    let lock = asp_protocol::local::checked_lock(
                        &manifest,
                        Some(std::str::from_utf8(lock_raw)?),
                    )?;
                    let locked =
                        asp_protocol::local::locked_types(&lock, selection, &d.package_ref)?;
                    actr_pack::realm::check_realm_package_dependencies(
                        selection,
                        &d.package_ref,
                        &manifest,
                        &locked,
                    )?;
                }
                r.verify_manifest_selection(selection, package.manifest(), package.signature())?;
                ensure!(
                    approval.matches_assignment(&self.asp) && approval.deployment == *d,
                    "direct deployment changed"
                );
            }
        }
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
        eprintln!("Archive metadata authenticated. Extracting the verified Guest code layer");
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
        package.guest_log(self.approval.release().guest_log)
    }

    pub(super) async fn start_relay(&self, pkg: &Package, guest_log: bool) -> Result<Arc<Relay>> {
        let a = &self.accounts;
        let credential = if self.asp.open_join {
            None
        } else {
            let staged = self.snapshot.with_file_name("realm-client.json");
            Some(match staged.symlink_metadata() {
                Ok(_) => staged,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.root.join("control/service-client/identity.json")
                }
                Err(e) => return Err(e.into()),
            })
        };
        Ok(Arc::new(
            Relay::start(relay::Launch {
                spec: &self.spec,
                root: &self.root,
                run: &self.run,
                credential: credential.as_deref(),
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
                privacy: pkg.privacy(),
                lock: pkg.lock(),
                dep_contracts: pkg.dep_contracts(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn current_authority_caches_only_fresh_successes_and_forced_checks() -> Result<()> {
        let authority = CurrentAuthority::default();
        let calls = AtomicUsize::new(0);
        let success = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        authority.check(false, || Ok(()), success)?;
        authority.check(false, || Ok(()), success)?;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        authority.check(true, || Ok(()), success)?;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        *authority.0.lock().unwrap() =
            AuthorityState::Fresh(Instant::now().checked_sub(AUTHORITY_CACHE).unwrap());
        authority.check(false, || Ok(()), success)?;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[test]
    fn current_authority_grace_covers_only_transient_steady_state_failures() -> Result<()> {
        let transient = || {
            Err(anyhow::Error::new(
                crate::authority::TransientVerifierError("ASP temporarily unavailable"),
            ))
        };

        // Initial unchecked failure still fences immediately.
        let unchecked = CurrentAuthority::default();
        assert!(unchecked.check(false, || Ok(()), transient).is_err());
        assert!(unchecked.check(false, || Ok(()), || Ok(())).is_err());

        // Forced check still fences immediately on transient error.
        let forced = CurrentAuthority::default();
        forced.check(false, || Ok(()), || Ok(()))?;
        assert!(forced.check(true, || Ok(()), transient).is_err());
        assert!(forced.check(false, || Ok(()), || Ok(())).is_err());

        // Steady-state transient error enters Degraded and preserves first `since`.
        let degraded = CurrentAuthority::default();
        degraded.check(false, || Ok(()), || Ok(()))?;
        *degraded.0.lock().unwrap() =
            AuthorityState::Fresh(Instant::now().checked_sub(AUTHORITY_CACHE).unwrap());
        degraded.check(false, || Ok(()), transient)?;
        let first_since = match *degraded.0.lock().unwrap() {
            AuthorityState::Degraded { since } => since,
            _ => panic!("expected Degraded state"),
        };
        degraded.check(false, || Ok(()), transient)?;
        assert!(matches!(
            *degraded.0.lock().unwrap(),
            AuthorityState::Degraded { since } if since == first_since
        ));

        // Local check failure still fences even while Degraded.
        let local_fail = CurrentAuthority::default();
        local_fail.check(false, || Ok(()), || Ok(()))?;
        *local_fail.0.lock().unwrap() =
            AuthorityState::Fresh(Instant::now().checked_sub(AUTHORITY_CACHE).unwrap());
        local_fail.check(false, || Ok(()), transient)?;
        assert!(
            local_fail
                .check(false, || anyhow::bail!("operation superseded"), || Ok(()))
                .is_err()
        );
        assert!(local_fail.check(false, || Ok(()), || Ok(())).is_err());

        // Non-transient error still fences immediately even while Degraded.
        let perm_fail = CurrentAuthority::default();
        perm_fail.check(false, || Ok(()), || Ok(()))?;
        *perm_fail.0.lock().unwrap() =
            AuthorityState::Fresh(Instant::now().checked_sub(AUTHORITY_CACHE).unwrap());
        perm_fail.check(false, || Ok(()), transient)?;
        assert!(
            perm_fail
                .check(false, || Ok(()), || anyhow::bail!("approval changed"))
                .is_err()
        );
        assert!(perm_fail.check(false, || Ok(()), || Ok(())).is_err());

        // Recovery resets state back to Fresh.
        degraded.check(false, || Ok(()), || Ok(()))?;
        assert!(matches!(
            *degraded.0.lock().unwrap(),
            AuthorityState::Fresh(_)
        ));

        // Grace expiry permanently fences.
        *degraded.0.lock().unwrap() = AuthorityState::Degraded {
            since: Instant::now()
                .checked_sub(super::monitor::CONTROL_PLANE_GRACE)
                .unwrap(),
        };
        assert!(degraded.check(false, || Ok(()), transient).is_err());
        assert!(degraded.check(false, || Ok(()), || Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn failed_checks_permanently_fence_the_launch() -> Result<()> {
        for local_failure in [false, true] {
            let authority = CurrentAuthority::default();
            authority.check(false, || Ok(()), || Ok(()))?;
            let error = authority
                .check(
                    !local_failure,
                    || {
                        if local_failure {
                            anyhow::bail!("operation superseded");
                        }
                        Ok(())
                    },
                    || anyhow::bail!("revoked"),
                )
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                if local_failure {
                    "operation superseded"
                } else {
                    "revoked"
                }
            );
            for force in [false, true] {
                let error = authority.check(force, || Ok(()), || Ok(())).unwrap_err();
                assert_eq!(error.to_string(), "current authorization permanently lost");
            }
        }
        Ok(())
    }

    #[test]
    fn assignment_change_during_online_check_fences_without_caching_success() {
        let authority = CurrentAuthority::default();
        let checks = AtomicUsize::new(0);
        let error = authority
            .check(
                true,
                || {
                    if checks.fetch_add(1, Ordering::SeqCst) != 0 {
                        anyhow::bail!("operation superseded");
                    }
                    Ok(())
                },
                || Ok(()),
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "operation superseded");
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        assert!(authority.check(false, || Ok(()), || Ok(())).is_err());
    }

    #[test]
    fn late_success_is_never_cached_or_reused() {
        let authority = CurrentAuthority::default();
        let error = authority
            .check(
                true,
                || Ok(()),
                || {
                    thread::sleep(AUTHORITY_CACHE);
                    Ok(())
                },
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "authority check timed out");
        assert!(authority.check(false, || Ok(()), || Ok(())).is_err());
    }

    #[test]
    fn concurrent_authority_checks_share_one_observation() {
        let authority = Arc::new(CurrentAuthority::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let (authority, calls, barrier) =
                    (authority.clone(), calls.clone(), barrier.clone());
                thread::spawn(move || {
                    barrier.wait();
                    authority
                        .check(
                            false,
                            || Ok(()),
                            || {
                                calls.fetch_add(1, Ordering::SeqCst);
                                thread::sleep(Duration::from_millis(10));
                                Ok(())
                            },
                        )
                        .unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn queued_checks_cannot_revive_a_failed_authority() {
        let authority = Arc::new(CurrentAuthority::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let (started, waiting) = std::sync::mpsc::channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let first = {
            let authority = authority.clone();
            thread::spawn(move || {
                authority.check(
                    true,
                    || Ok(()),
                    || {
                        started.send(()).unwrap();
                        paused.recv().unwrap();
                        anyhow::bail!("revoked")
                    },
                )
            })
        };
        waiting.recv().unwrap();
        let second = {
            let (authority, calls) = (authority.clone(), calls.clone());
            thread::spawn(move || {
                authority.check(
                    false,
                    || Ok(()),
                    || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    },
                )
            })
        };
        resume.send(()).unwrap();
        assert_eq!(first.join().unwrap().unwrap_err().to_string(), "revoked");
        assert_eq!(
            second.join().unwrap().unwrap_err().to_string(),
            "current authorization permanently lost"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn authority_process_refusal_and_timeout_fail_closed() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let program = temp.path().join("authority");
        let service = Uuid::from_u128(7);
        let deployment_sha256 = [3; 32];
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\ntest \"$1\" = verify-current && test \"$2\" = {service} && test \"$3\" = {}\n",
                hex::encode(deployment_sha256)
            ),
        )?;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))?;
        run_current(
            &program,
            service,
            &deployment_sha256,
            Duration::from_secs(1),
        )?;
        for (code, reason) in [
            (1, "current authorization refused"),
            (20, "live authorization deadline exceeded"),
            (21, "no authenticated authority response"),
            (22, "authenticated authority unavailable"),
            (23, "authority did not confirm current authorization"),
            (24, "invalid live authorization reply"),
            (25, "authenticated authority reply interrupted"),
            (255, "current authorization refused"),
        ] {
            std::fs::write(&program, format!("#!/bin/sh\necho ok\nexit {code}\n"))?;
            let error = run_current(
                &program,
                service,
                &deployment_sha256,
                Duration::from_secs(1),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), reason);
        }
        std::fs::write(&program, "#!/bin/sh\nexec /bin/sleep 5\n")?;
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
}
