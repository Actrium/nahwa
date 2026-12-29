//! Retain one Agent on the OS state partition across workload activations.
//! ASP issues the identity. Neither disk state nor these checks grant admission.
use crate::{state::POOL, vm_capacity};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use uuid::Uuid;

mod agent;
mod cache;
mod install;
#[cfg(test)]
mod tests;

const DATA: &str = "/data";
const AGENT_BIN: &str = "/opt/actr/agent/actr";
const INVITE: &str = "/run/actrium/agent/invite";
const NVAT: &str = "nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2";
// Match the installed host roles to the image-bound Fresh ASP profile.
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
pub(super) struct Enrollment {
    pub service: Uuid,
    pub registration_profile: [u8; 32],
    pub invitation: Option<String>,
    pub provider: String,
    pub port: u16,
    pub ca_pem: String,
    pub budget: vm_capacity::Budget,
    pub storage_bytes: u64,
    pub tools: BTreeMap<String, String>,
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
    pub(super) fn binding(&self) -> Result<[u8; 32]> {
        let bytes = serde_json::to_vec(&(
            "nahwa.pool-enrollment/2",
            hex::encode(Sha256::digest(self.ca_pem.as_bytes())),
            hex::encode(self.registration_profile),
            &self.provider,
            self.port,
        ))?;
        Ok(Sha256::digest(bytes).into())
    }

    pub(super) fn validate(&self) -> Result<()> {
        let valid_phase = if self.service.is_nil() {
            self.invitation.as_deref().is_none_or(pin)
        } else {
            !self.service.is_max() && self.storage_bytes > 0 && self.invitation.is_none()
        };
        ensure!(
            valid_phase && self.registration_profile != [0; 32] && certificate(&self.ca_pem),
            "invalid enrollment material"
        );
        ensure!(
            crate::asp_endpoint::is_valid_port(self.port)
                && crate::asp_endpoint::is_valid_domain(&self.provider),
            "invalid provider"
        );
        self.budget.validate(self.storage_bytes)?;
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

    pub(super) fn config(&self) -> Result<String> {
        use vm_capacity::{BACKEND, OCI_TEMPLATE, PROFILE};
        let architecture = vm_capacity::architecture()?;
        let limit = self
            .budget
            .storage_limit_bytes
            .map(|bytes| format!("storage_limit_bytes = {bytes}\n"))
            .unwrap_or_default();
        Ok(format!(
            r#"asp_url = "https://{}:{}/"
ca_certificate = "{POOL}/agent/asp-ca.pem"
state = "/var/lib/asp-agent"
invitation_file = "{INVITE}"
oci_template = "{OCI_TEMPLATE}"

[capacity]
backend = "{BACKEND}"
architecture = "{architecture}"
profiles = ["{PROFILE}"]
cpu_millis = {}
memory_bytes = {}
storage_bytes = {}
{limit}"#,
            self.provider,
            self.port,
            self.budget.cpu_millis,
            self.budget.memory_bytes,
            self.storage_bytes
        ))
    }

    // The SDK parses the OCI template on startup. The root-owned link is
    // installed only after ASP confirms the deployment boot and the Broker is ready.
    fn oci() -> String {
        let root = vm_capacity::WORKLOAD;
        format!(
            r#"syd-oci = "{root}/tools/syd-oci"
umoci = "/usr/bin/umoci"
bubblewrap = "{root}/tools/bwrap"
supervisor = "{root}/tools/actr-oci-supervisor"
state-dir = "{root}/agent/work/oci"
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

fn check_ca(ca: &str) -> Result<()> {
    single_certificate(ca)?;
    checked(
        "/usr/bin/openssl",
        &["x509", "-noout", "-checkend", "0"],
        ca.as_bytes(),
    )?;
    let extensions = checked(
        "/usr/bin/openssl",
        &["x509", "-noout", "-ext", "basicConstraints"],
        ca.as_bytes(),
    )?;
    ensure!(
        std::str::from_utf8(&extensions)?.contains("CA:TRUE"),
        "expected a public CA certificate"
    );
    Ok(())
}

fn authority(e: &Enrollment) -> Result<()> {
    e.validate()?;
    ensure!(
        rustix::process::geteuid().is_root() && rustix::process::getegid().is_root(),
        "provisioning requires root"
    );
    check_ca(&e.ca_pem)?;
    Ok(())
}

fn lock(e: &Enrollment) -> Result<File> {
    authority(e)?;
    ensure!(
        !e.service.is_nil() && e.storage_bytes > 0,
        "workload storage unavailable"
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

pub(super) fn prepare_pool(e: &Enrollment) -> Result<()> {
    authority(e)?;
    ensure!(e.service.is_nil(), "registration-only identity required");
    volatile_root()?;
    let _lock = install::pool(e, true)?;
    Ok(())
}

pub(super) fn start_pool(e: &Enrollment) -> Result<()> {
    authority(e)?;
    ensure!(e.service.is_nil(), "registration-only identity required");
    volatile_root()?;
    checked(
        "/usr/bin/systemctl",
        &["is-active", "--quiet", "actrium-check.service"],
        &[],
    )?;
    let _lock = install::pool(e, false)?;
    let agent = install::identity("asp-agent")?;
    install::directory(&volatile_root()?.join("agent"), (0, agent.1), 0o710, true)?;
    install::exact(
        Path::new(vm_capacity::CONFIG),
        e.config()?.as_bytes(),
        0o640,
        agent.1,
        true,
    )?;
    #[cfg(target_os = "linux")]
    refresh_cache();
    agent::start(e)
}

#[cfg(target_os = "linux")]
pub(super) fn registered_pool() -> Result<(Uuid, [u8; 32])> {
    let root = Path::new(POOL);
    ensure!(
        fs::read("/run/actrium/provision.state")? == b"registered-awaiting-boot\n",
        "pool registration required"
    );
    checked(
        "/usr/bin/systemctl",
        &["is-active", "--quiet", "actr-asp-agent.service"],
        &[],
    )?;
    agent::pool_identity(root, install::identity("asp-agent")?)
}

#[cfg(target_os = "linux")]
pub(super) fn fresh_tls_identity(root: &Path) -> Result<(Uuid, [u8; 32], reqwest::Identity)> {
    agent::tls_identity(root, install::identity("asp-agent")?)
}

#[cfg(target_os = "linux")]
pub(super) fn read_disk_pin(path: &Path) -> Result<Vec<u8>> {
    install::read(path, (0, 0), 0o600, 1024)
}

#[cfg(target_os = "linux")]
pub(super) fn save_disk_pin(path: &Path, raw: &[u8]) -> Result<()> {
    install::exact(path, raw, 0o600, 0, true)
}

#[cfg(target_os = "linux")]
pub(super) fn read_boot_binding(root: &Path) -> Result<Vec<u8>> {
    install::read(&root.join("control/boot-binding.json"), (0, 0), 0o600, 8192)
}

#[cfg(target_os = "linux")]
pub(super) fn read_fresh_endpoint(
    root: &Path,
) -> Result<(String, u16, String, vm_capacity::Budget)> {
    let agent = install::identity("asp-agent")?;
    let raw = install::read(&root.join("agent/provider"), (0, agent.1), 0o640, 255)?;
    let provider = String::from_utf8(raw)?.trim().to_owned();
    ensure!(!provider.is_empty(), "missing enrolled ASP provider");
    let config_raw = install::read(Path::new(vm_capacity::CONFIG), (0, agent.1), 0o640, 65536)?;
    let config: toml::Value = toml::from_str(std::str::from_utf8(&config_raw)?)?;
    let budget = vm_capacity::validate(&config)?;
    let asp_url = config
        .get("asp_url")
        .and_then(|v| v.as_str())
        .context("missing enrolled ASP URL")?;
    let port = crate::asp_endpoint::validate_asp_url_for_domain(asp_url, &provider)
        .map_err(anyhow::Error::msg)?;
    let ca_pem = String::from_utf8(install::read(
        &root.join("agent/asp-ca.pem"),
        (0, agent.1),
        0o640,
        16384,
    )?)?;
    check_ca(&ca_pem)?;
    ensure!(
        root == Path::new(POOL),
        "unexpected Agent configuration root"
    );
    Ok((provider, port, ca_pem, budget))
}

#[cfg(target_os = "linux")]
pub(super) fn assigned_service() -> Result<Option<Uuid>> {
    let file = Path::new(POOL).join("control/assigned-service.id");
    if !install::exists(&file)? {
        return Ok(None);
    }
    let id = Uuid::from_slice(&install::read(&file, (0, 0), 0o600, 16)?)?;
    ensure!(!id.is_nil() && !id.is_max(), "invalid local Service");
    Ok(Some(id))
}

#[cfg(target_os = "linux")]
pub(super) fn refresh_cache() {
    // A missing or ambiguous hint costs a cache hit, never enrollment.
    let hint = assigned_service().ok().flatten().and_then(|id| {
        let (device, _) = vm_capacity::mounted_data().ok()?;
        let root = Path::new(DATA).join(format!("nahwa-{}", id.simple()));
        cache::observe(&root, id, device, (0, 0)).ok()
    });
    let path = Path::new(vm_capacity::CACHE);
    if let Some(data) = hint
        && (fs::read(path).is_ok_and(|old| old == data)
            || path
                .parent()
                .is_some_and(|dir| crate::boot::store(dir, "cache.json", &data, 0o644).is_ok()))
    {
        return;
    }
    let _ = fs::remove_file(path);
}

#[cfg(target_os = "linux")]
pub(super) fn release_service(service: Uuid) -> Result<()> {
    let guard = File::open(POOL)?;
    guard.try_lock().context("pool enrollment busy")?;
    ensure!(
        assigned_service()? == Some(service),
        "Service changed during release"
    );
    agent::remove_broker(service)?;
    let root = Path::new(DATA).join(format!("nahwa-{}", service.simple()));
    let pool_control = Path::new(POOL).join("control");
    clear_placement(&pool_control, &root, service, (0, 0))?;
    crate::boot::report("registered-awaiting-boot", "on")?;
    // Remove the retry marker last, including after a partial cleanup.
    fs::remove_file(pool_control.join("assigned-service.id"))?;
    refresh_cache();
    File::open(pool_control)?.sync_all()?;
    Ok(())
}

fn clear_placement(pool: &Path, root: &Path, service: Uuid, owner: (u32, u32)) -> Result<()> {
    ensure!(
        install::read(&pool.join("assigned-service.id"), owner, 0o600, 16)? == service.as_bytes(),
        "Service changed during release"
    );
    // Enrollment may have stopped before the workload directory was created.
    let control = root.join("control");
    if install::exists(root)? {
        install::directory(root, owner, 0o711, false)?;
        if install::exists(&control)? {
            install::directory(&control, owner, 0o700, false)?;
            let id = control.join("service.id");
            if install::exists(&id)? {
                ensure!(
                    install::read(&id, owner, 0o600, 36)? == service.to_string().as_bytes(),
                    "different Service directory"
                );
            }
        }
    }
    // Retain the pool identity, disk pin, archive, logs and device fences.
    for (dir, name) in [
        (control.as_path(), "boot-binding.json"),
        (pool, "placement.sha256"),
    ] {
        let file = dir.join(name);
        if install::exists(&file)? {
            fs::remove_file(file)?;
            File::open(dir)?.sync_all()?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn prepare_service(
    e: &Enrollment,
    pool: Uuid,
    spki: &[u8; 32],
    binding: &[u8],
) -> Result<()> {
    authority(e)?;
    ensure!(
        !e.service.is_nil() && e.registration_profile == crate::fresh::placement_digest(binding)?,
        "missing boot approval"
    );
    let enrollment_lock = File::open(POOL)?;
    enrollment_lock.try_lock().context("pool enrollment busy")?;
    ensure!(
        registered_pool()? == (pool, *spki),
        "fresh registration changed"
    );
    for unit in ["actrium-check.service", "actrium-h20.service"] {
        checked("/usr/bin/systemctl", &["is-active", "--quiet", unit], &[])?;
    }
    let (device, free) = vm_capacity::mounted_data()?;
    ensure!(
        free > 0 && fs::metadata(DATA)?.dev() == device,
        "local storage unavailable"
    );
    let placement = e.binding()?;
    let pin = Path::new(POOL).join("control/placement.sha256");
    let resume = install::exists(&pin)?;
    if resume {
        install::exact(&pin, &placement, 0o600, 0, false)?;
    }
    let _volume = lock(e)?;
    install::exact(
        &Path::new(POOL).join("control/assigned-service.id"),
        e.service.as_bytes(),
        0o600,
        0,
        true,
    )?;
    install::prepare_workload(e, resume)?;
    let current = e.root().join("control/boot-binding.json");
    if resume {
        let previous = read_boot_binding(&e.root())?;
        ensure!(
            crate::fresh::placement_digest(&previous)? == e.registration_profile,
            "different stored service placement"
        );
        crate::boot::store(
            &e.root().join("control"),
            "boot-binding.json",
            binding,
            0o600,
        )?;
    } else {
        install::exact(&current, binding, 0o600, 0, true)?;
        install::exact(&pin, &placement, 0o600, 0, true)?;
    }
    ensure!(
        registered_pool()? == (pool, *spki),
        "Agent changed during activation"
    );
    agent::activate_broker(
        e,
        crate::fresh::confirmed_boot(binding, pool, e.service, spki)?,
    )
}
