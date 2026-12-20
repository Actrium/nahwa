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
    pub operator: String,
    pub invitation: Option<String>,
    provider: String,
    port: u16,
    ca_pem: String,
    agent_ca_pem: Option<String>,
    #[serde(default, deserialize_with = "present")]
    package_origin: Option<String>,
    #[serde(default, deserialize_with = "present")]
    package_ca_pem: Option<String>,
    cpu_millis: u64,
    memory_bytes: u64,
    pub(super) storage_bytes: u64,
    #[serde(deserialize_with = "tool_pins")]
    tools: BTreeMap<String, String>,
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

fn tool_pins<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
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
        trust: &crate::release_trust::ReleaseTrust,
    ) -> Result<()> {
        trust.authorize(&self.operator, &self.tools)
    }

    pub(super) fn binding(&self) -> Result<[u8; 32]> {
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
        ensure!(
            !self.service.is_nil()
                && pin(&self.operator)
                && self.invitation.as_deref().is_none_or(pin)
                && certificate(&self.ca_pem)
                && self.agent_ca_pem.as_deref().is_none_or(certificate),
            "invalid enrollment material"
        );
        let mut operator = [0; 32];
        hex::decode_to_slice(&self.operator, &mut operator)?;
        let public = ed25519_dalek::VerifyingKey::from_bytes(&operator)?;
        ensure!(!public.is_weak(), "weak operator key");
        ensure!(
            matches!(self.port, 8443 | 18443) && dns(domain),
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
    ensure!(e.storage_bytes > 0, "workload storage not authorized");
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

pub(super) fn prepare(e: &Enrollment) -> Result<()> {
    let _volume = lock(e)?;
    install::materialize(e, true)
}

pub(super) fn activate(e: &Enrollment) -> Result<()> {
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
    install::materialize(e, false)?;
    agent::start(e, &e.root())
}
