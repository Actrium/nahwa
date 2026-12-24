//! Materialize a signed enrollment on an authenticated volume or in tmpfs.
//! ASP issues the identity. Neither disk state nor these checks grant admission.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use uuid::Uuid;

mod agent;
mod install;
#[cfg(test)]
mod tests;

const DATA: &str = "/data";
const LIMITED: &str = "/run/actrium/registration";
const AGENT_BIN: &str = "/opt/actr/agent/actr";
const INVITE: &str = "/run/actrium/agent/invite";
const NVAT: &str = "nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2";
// The protected release manifest pins these fixed roles. The signed seed must
// agree with those pins. CDI is supplied separately by the approved deployment.
pub(super) const TOOLS: [(&str, &str); 11] = [
    ("actr", "/opt/actr/runtime/bin/actr"),
    ("agent/actr", AGENT_BIN),
    ("launcher/actr", "/opt/actr/launcher/actr"),
    ("actr-oci-supervisor", "/opt/actr/bin/actr-oci-supervisor"),
    ("bwrap", "/usr/bin/bwrap"),
    ("syd-oci", "/opt/actr/bin/syd-oci"),
    ("jit-guard", "/usr/local/libexec/jit-guard"),
    ("nahwa-collector", "/usr/local/libexec/nahwa-collector"),
    (
        "seccomp/lib/libseccomp.so.2",
        "/opt/actr/lib/libseccomp.so.2",
    ),
    ("nvat/usr/bin/nvattest", "/usr/bin/nvattest"),
    (NVAT, "/usr/lib/x86_64-linux-gnu/libnvat.so.2"),
];

// Do not derive Debug on a type that contains a registration invitation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Enrollment {
    #[serde(deserialize_with = "service_id")]
    pub service: Uuid,
    #[serde(skip)]
    pub(super) registration_profile: Option<[u8; 32]>,
    #[serde(skip)]
    pub(super) fresh_asp: bool,
    pub operator: String,
    pub invitation: Option<String>,
    pub(super) provider: String,
    pub(super) port: u16,
    pub(super) ca_pem: String,
    pub(super) agent_ca_pem: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub(super) package_origin: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub(super) package_ca_pem: Option<String>,
    pub(super) cpu_millis: u64,
    pub(super) memory_bytes: u64,
    pub(super) storage_bytes: u64,
    #[serde(deserialize_with = "tool_pins")]
    pub(super) tools: BTreeMap<String, String>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn dns(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain
            .rsplit('.')
            .next()
            .is_some_and(|v| v.as_bytes().first().is_some_and(u8::is_ascii_lowercase))
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn source_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    match authority.split_once(':') {
        None => dns(authority),
        Some((domain, port)) => {
            dns(domain)
                && port
                    .parse::<u16>()
                    .is_ok_and(|p| p != 0 && p != 443 && p.to_string() == port)
        }
    }
}

pub(super) fn tool_pins<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    struct Pins;
    impl<'de> serde::de::Visitor<'de> for Pins {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("one digest per host component")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut pins = BTreeMap::new();
            while let Some((key, digest)) = map.next_entry()? {
                if pins.len() >= TOOLS.len() || pins.insert(key, digest).is_some() {
                    return Err(serde::de::Error::custom(
                        "invalid or duplicate host component",
                    ));
                }
            }
            Ok(pins)
        }
    }
    d.deserialize_map(Pins)
}

fn service_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Uuid, D::Error> {
    let text = String::deserialize(d)?;
    Uuid::parse_str(&text)
        .ok()
        .filter(|id| id.to_string() == text)
        .ok_or_else(|| serde::de::Error::custom("noncanonical service"))
}

fn pin(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && s.bytes().any(|b| b != b'0')
}

fn certificate(pem: &str) -> bool {
    let mut lines = pem.lines();
    if pem.len() > 16384
        || lines.next() != Some("-----BEGIN CERTIFICATE-----")
        || lines.next_back() != Some("-----END CERTIFICATE-----")
    {
        return false;
    }
    lines.clone().next().is_some()
        && lines.all(|l| {
            (1..=128).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        })
}

fn single_certificate(pem: &str) -> Result<()> {
    ensure!(certificate(pem), "malformed certificate");
    let mut lines = pem.lines();
    lines.next();
    lines.next_back();
    let encoded = lines.collect::<String>();
    let der = checked(
        "/usr/bin/openssl",
        &["x509", "-outform", "DER"],
        pem.as_bytes(),
    )?;
    ensure!(STANDARD.encode(&der) == encoded, "extra certificate data");
    Ok(())
}

impl Enrollment {
    #[cfg(target_os = "linux")]
    pub(super) fn authorize_release(
        &self,
        _trust: &crate::release_trust::ReleaseTrust,
    ) -> Result<()> {
        anyhow::bail!("legacy operator provisioning is no longer supported")
    }

    pub(super) fn binding(&self) -> Result<[u8; 32]> {
        if let Some(profile) = self.registration_profile {
            let bytes = serde_json::to_vec(&(
                "nahwa.pool-enrollment/1",
                hex::encode(profile),
                &self.provider,
                self.port,
            ))?;
            return Ok(Sha256::digest(bytes).into());
        }
        let binding = serde_json::to_vec(&(
            "nahwa.enrollment/1",
            self.service,
            &self.provider,
            self.port,
            &self.operator,
        ))?;
        Ok(Sha256::digest(binding).into())
    }

    pub(super) fn validate(&self) -> Result<()> {
        let domain = &self.provider;
        let fresh_storage = self.fresh_asp && !self.service.is_nil() && self.registration_profile.is_some()
            && self.storage_bytes > 0 && self.invitation.is_none() && self.package_origin.is_none();
        ensure!(
            ((!self.service.is_nil() && self.registration_profile.is_none())
                || (self.service.is_nil()
                    && self.registration_profile.is_some()
                    && self.storage_bytes == 0
                    && self.package_origin.is_none()
                    && self.invitation.is_some())
                || fresh_storage)
                && (if self.fresh_asp {
                    self.operator.is_empty() && (fresh_storage || (self.service.is_nil()
                        && self.registration_profile.is_some() && self.storage_bytes == 0))
                } else {
                    pin(&self.operator)
                })
                && self.invitation.as_deref().is_none_or(pin)
                && certificate(&self.ca_pem)
                && self.agent_ca_pem.as_deref().is_none_or(certificate),
            "invalid enrollment material"
        );
        if !self.fresh_asp {
            let mut operator = [0; 32];
            hex::decode_to_slice(&self.operator, &mut operator)?;
            let public = ed25519_dalek::VerifyingKey::from_bytes(&operator)?;
            ensure!(!public.is_weak(), "weak operator key");
        }
        ensure!(
            crate::asp_endpoint::is_valid_port(self.port)
                && crate::asp_endpoint::is_valid_domain(domain),
            "invalid provider"
        );
        ensure!(
            match (&self.package_origin, &self.package_ca_pem) {
                (None, None) => true,
                (Some(origin), Some(ca)) => source_origin(origin) && certificate(ca),
                _ => false,
            },
            "invalid package origin or trust anchor"
        );
        ensure!(
            self.storage_bytes <= i64::MAX as u64
                && [self.cpu_millis, self.memory_bytes]
                    .into_iter()
                    .all(|n| (1..=i64::MAX as u64).contains(&n)),
            "invalid VM budget"
        );
        ensure!(
            self.tools.len() == TOOLS.len()
                && TOOLS
                    .iter()
                    .all(|(k, _)| self.tools.get(*k).is_some_and(|d| pin(d)))
                && self.tools.values().collect::<BTreeSet<_>>().len() == TOOLS.len(),
            "missing, duplicate or unauthorized host component"
        );
        Ok(())
    }

    fn root(&self) -> PathBuf {
        // The longest AF_UNIX path is under run-<id>/hyper/state.
        Path::new(DATA).join(format!("nahwa-{}", self.service.simple()))
    }

    fn config(&self, root: &Path) -> String {
        let base = root.join("agent");
        let (template, profiles, storage) = if root == Path::new(LIMITED) {
            (String::new(), "[]", 0)
        } else {
            (
                format!("oci_template = \"{}/oci.toml\"\n", base.display()),
                r#"["actr.container/1"]"#,
                self.storage_bytes,
            )
        };
        format!(
            r#"asp_url = "https://{}:{}/"
ca_certificate = "{}/asp-ca.pem"
state = "/var/lib/asp-agent"
invitation_file = "{INVITE}"
{template}

[capacity]
backend = "vm"
architecture = "x86_64"
profiles = {profiles}
cpu_millis = {}
memory_bytes = {}
storage_bytes = {}
"#,
            self.provider,
            self.port,
            base.display(),
            self.cpu_millis,
            self.memory_bytes,
            storage
        )
    }

    fn oci(&self) -> String {
        let root = self.root();
        let root = root.display();
        format!(
            r#"syd-oci = "{root}/tools/syd-oci"
umoci = "/usr/bin/umoci"
bubblewrap = "{root}/tools/bwrap"
supervisor = "{root}/tools/actr-oci-supervisor"
state-dir = "/var/lib/asp-agent/oci"
image-dir = "{root}/spool"
policy = "{root}/control/guest.syd-3"
cgroup-parent = "/sys/fs/cgroup/system.slice"
"#
        )
    }
}

// All programs and argument names come from the immutable system. Send PEM
// material over stdin only. Never include tools' diagnostics in boot errors.
fn run(program: &str, args: &[&str], input: &[u8]) -> Result<Output> {
    let mut child = Command::new("/usr/bin/timeout")
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin:/bin")
        .env("LC_ALL", "C")
        .args(["--kill-after=2", "15", program])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let write = child
        .stdin
        .take()
        .context("missing subprocess input")?
        .write_all(input);
    let out = child.wait_with_output()?;
    write?;
    ensure!(out.stdout.len() <= 65536, "unexpected helper response");
    Ok(out)
}

fn checked(program: &str, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let out = run(program, args, input)?;
    ensure!(out.status.success(), "guest prerequisite failed");
    Ok(out.stdout)
}

fn authority(e: &Enrollment) -> Result<()> {
    e.validate()?;
    ensure!(
        rustix::process::geteuid().is_root() && rustix::process::getegid().is_root(),
        "provisioning requires root"
    );
    for ca in std::iter::once(&e.ca_pem)
        .chain(e.agent_ca_pem.iter())
        .chain(e.package_ca_pem.iter())
    {
        single_certificate(ca)?;
        checked(
            "/usr/bin/openssl",
            &["x509", "-noout", "-checkend", "0"],
            ca.as_bytes(),
        )?;
    }
    Ok(())
}

fn lock(e: &Enrollment) -> Result<File> {
    authority(e)?;
    ensure!(
        (e.registration_profile.is_none() || (e.fresh_asp && !e.service.is_nil())) && e.storage_bytes > 0,
        "workload storage not authorized"
    );
    let volume = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(DATA)?;
    volume.try_lock().context("volume provisioning busy")?;
    let md = volume.metadata()?;
    ensure!(
        md.dev() != fs::metadata("/")?.dev()
            && md.uid() == 0
            && md.gid() == 0
            && md.mode() & 0o7777 == 0o711,
        "unexpected data volume"
    );
    Ok(volume)
}

fn volatile_root() -> Result<&'static Path> {
    let base = Path::new("/run/actrium");
    let md = base.symlink_metadata()?;
    ensure!(
        md.is_dir()
            && md.uid() == 0
            && md.gid() == 0
            && md.mode() & 0o022 == 0
            && md.mode() & 0o001 != 0
            && md.dev() == fs::metadata("/run")?.dev()
            && base.canonicalize()? == base,
        "unexpected runtime directory"
    );
    #[cfg(target_os = "linux")]
    ensure!(
        rustix::fs::fstatfs(File::open(base)?)?.f_type == libc::TMPFS_MAGIC,
        "volatile registration requires tmpfs"
    );
    Ok(base)
}

pub(super) fn prepare_limited(e: &Enrollment) -> Result<()> {
    authority(e)?;
    volatile_root()?;
    let _lock = install::limited(e, true)?;
    Ok(())
}

pub(super) fn activate_limited(e: &Enrollment) -> Result<()> {
    authority(e)?;
    volatile_root()?;
    checked(
        "/usr/bin/systemctl",
        &["is-active", "--quiet", "actrium-check.service"],
        &[],
    )?;
    let _lock = install::limited(e, false)?;
    agent::start(e, Path::new(LIMITED))
}

#[cfg(target_os = "linux")]
pub(super) fn read_pool_delivery(max_bytes: u64) -> Result<Vec<u8>> {
    read_delivery(Path::new(LIMITED), max_bytes)
}

#[cfg(target_os = "linux")]
pub(super) fn read_delivery(root: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let root = root.join("agent/state");
    let owner = install::identity("asp-agent")?;
    install::directory(&root, owner, 0o700, false)?;
    install::read(
        &root.join("pool-authorization.json"),
        owner,
        0o600,
        max_bytes,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn registered_pool() -> Result<(Uuid, [u8; 32])> {
    let root = Path::new(LIMITED);
    ensure!(
        fs::read("/run/actrium/provision.state")? == b"registered-storage-offline\n",
        "pool registration required"
    );
    checked(
        "/usr/bin/systemctl",
        &["is-active", "--quiet", "actr-asp-agent.service"],
        &[],
    )?;
    pool_identity(root)
}

#[cfg(target_os = "linux")]
pub(super) fn pool_identity(root: &Path) -> Result<(Uuid, [u8; 32])> {
    let owner = install::identity("asp-agent")?;
    let pool = agent::credentials(root, owner, false)?.context("missing current pool identity")?;
    let key = install::read(&root.join("agent/state/agent-key.pem"), owner, 0o600, 8192)?;
    let public = agent::agent_public_key(&key)?;
    Ok((pool, Sha256::digest(public).into()))
}

#[cfg(target_os = "linux")]
pub(super) fn fresh_tls_identity(root: &Path) -> Result<(Uuid, [u8; 32], reqwest::Identity)> {
    agent::tls_identity(root, install::identity("asp-agent")?)
}

#[cfg(target_os = "linux")]
pub(super) fn read_fresh_volume_binding(root: &Path) -> Result<Vec<u8>> {
    install::read(&root.join("control/fresh-volume.json"), (0, 0), 0o600, 8192)
}

#[cfg(target_os = "linux")]
pub(super) fn read_fresh_endpoint(root: &Path) -> Result<(String, u16)> {
    let agent = install::identity("asp-agent")?;
    let raw = install::read(&root.join("agent/provider"), (0, agent.1), 0o640, 255)?;
    let provider = String::from_utf8(raw)?.trim().to_owned();
    ensure!(!provider.is_empty(), "missing enrolled ASP provider");
    let config_raw = install::read(&root.join("agent/config.toml"), (0, agent.1), 0o640, 65536)?;
    let config: toml::Value = toml::from_str(std::str::from_utf8(&config_raw)?)?;
    let asp_url = config
        .get("asp_url")
        .and_then(|v| v.as_str())
        .context("missing enrolled ASP URL")?;
    let port = crate::asp_endpoint::validate_asp_url_for_domain(asp_url, &provider)
        .map_err(anyhow::Error::msg)?;
    Ok((provider, port))
}

#[cfg(target_os = "linux")]
pub(super) fn promote_fresh_storage(
    e: &Enrollment, volume: &crate::volume::Volume, pool: Uuid, spki: &[u8; 32], binding: &[u8],
) -> Result<()> {
    let enrollment_lock = File::open(LIMITED)?;
    enrollment_lock.try_lock().context("pool enrollment busy")?;
    ensure!(e.fresh_asp && registered_pool()? == (pool, *spki), "fresh registration changed");
    for unit in ["actrium-check.service", "actrium-h20.service"] {
        checked("/usr/bin/systemctl", &["is-active", "--quiet", unit], &[])?;
    }
    let scope = format!("nahwa-{}", e.service.simple());
    crate::volume::mount_fresh(volume, &scope, &e.binding()?)?;
    let _volume = lock(e)?;
    install::prepare_promotion(e, false)?;
    install::exact(&e.root().join("control/fresh-volume.json"), binding, 0o600, 0, true)?;
    agent::promote(e, pool, spki)
}

pub(super) fn prepare(e: &Enrollment, volume: &crate::volume::Volume) -> Result<()> {
    let _volume = lock(e)?;
    install::materialize(e, true, volume.whole())
}

pub(super) fn activate(e: &Enrollment, volume: &crate::volume::Volume) -> Result<()> {
    let _volume = lock(e)?;
    ensure!(
        Path::new("/dev/tdx_guest")
            .symlink_metadata()?
            .file_type()
            .is_char_device(),
        "hardware qualification required"
    );
    for unit in ["actrium-check.service", "actrium-h20.service"] {
        checked("/usr/bin/systemctl", &["is-active", "--quiet", unit], &[])?;
    }
    install::materialize(e, false, volume.whole())?;
    agent::start(e, &e.root())
}

#[cfg(target_os = "linux")]
pub(super) fn resume_storage(
    storage: &crate::grants::Storage,
    pool: Uuid,
    agent: [u8; 32],
    grant: &[u8],
    generation: u64,
) -> Result<()> {
    use crate::{boot, registration::storage_enrollment};
    crate::fresh::require_legacy()?;
    let scope = storage.service_scope.context("missing original scope")?;
    let service = storage.service.context("missing Service")?;
    let e = storage_enrollment(service, storage.storage_bytes)?;
    let original = storage_enrollment(scope, storage.storage_bytes)?;
    authority(&e)?;
    crate::volume::resume_pair(
        &storage.volume,
        (&format!("nahwa-{}", scope.simple()), &original.binding()?),
        (&format!("nahwa-{}", service.simple()), &e.binding()?),
    )?;
    {
        let _lock = lock(&e)?;
        let root = e.root();
        install::directory(&root, (0, 0), 0o711, false)?;
        for (dir, mode) in [("control", 0o700), ("agent", 0o711)] {
            install::directory(&root.join(dir), (0, 0), mode, false)?;
        }
        install::directory(
            &root.join("agent/state"),
            install::identity("asp-agent")?,
            0o700,
            false,
        )?;
        install::exact(&root.join(".prepared"), &e.binding()?, 0o600, 0, false)?;
        install::exact(
            &root.join("control/agent-ca.pem"),
            e.agent_ca_pem.as_ref().context("missing CA")?.as_bytes(),
            0o600,
            0,
            false,
        )?;
        ensure!(
            pool_identity(&root)? == (pool, agent),
            "Agent identity changed"
        );
        boot::freshness(
            &root.join("control"),
            generation,
            &Sha256::digest(grant).into(),
        )?;
        install::refresh_tools(&e)?;
        install::materialize(&e, false, true)?;
        boot::store(&root.join("control"), "storage-grant.json", grant, 0o600)?;
    }
    crate::grants::current(storage, grant, None)?;
    activate(&e, &storage.volume)
}

#[cfg(target_os = "linux")]
pub(super) fn promote_storage(
    storage: &crate::grants::Storage,
    pool: Uuid,
    spki: &[u8; 32],
    signed_grant: &[u8],
) -> Result<()> {
    crate::fresh::require_legacy()?;
    let scope = storage
        .service_scope
        .context("missing signed volume scope")?;
    let service = storage.service.context("missing signed Service slot")?;
    let quota = storage.storage_bytes;
    let volume = &storage.volume;
    let e = crate::registration::storage_enrollment(service, quota)?;
    authority(&e)?;
    for unit in ["actrium-check.service", "actrium-h20.service"] {
        checked("/usr/bin/systemctl", &["is-active", "--quiet", unit], &[])?;
    }
    let enrollment_lock = File::open(LIMITED)?;
    enrollment_lock.try_lock().context("pool enrollment busy")?;
    let volume_enrollment = crate::registration::storage_enrollment(scope, quota)?;
    let volume_scope = format!("nahwa-{}", scope.simple());
    // Preserve the disk binding while giving the new Service its own root.
    let target_scope = format!("nahwa-{}", service.simple());
    crate::volume::adopt(
        volume,
        (&volume_scope, &volume_enrollment.binding()?),
        (&target_scope, &e.binding()?),
    )?;
    let _volume = lock(&e)?;
    install::prepare_promotion(&e, volume.whole())?;

    // The marker is written before the full Agent can advertise resources.
    // It also prohibits the Broker from using the legacy deployment entry.
    let root = e.root();
    install::exact(
        &root.join("control/storage-grant.json"),
        signed_grant,
        0o600,
        0,
        true,
    )?;
    crate::grants::current(storage, signed_grant, None)?;
    agent::promote(&e, pool, spki)?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn read_active_profile() -> Result<Vec<u8>> {
    let run = volatile_root()?;
    install::read(
        &run.join("registration-profile.json"),
        (0, 0),
        0o644,
        16 * 1024,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn read_active_storage(root: &Path) -> Result<Vec<u8>> {
    install::read(
        &root.join("control/storage-grant.json"),
        (0, 0),
        0o600,
        16 * 1024,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn read_deployment(root: &Path) -> Result<Vec<u8>> {
    install::read(
        &root.join("control/release/deployment.json"),
        (0, 0),
        0o600,
        64 * 1024,
    )
}
