//! Verify one content-addressed public model release. The on-disk code
//! snapshot excludes model resources, which stay private until admission.
use crate::spec::Workload;
use actr_pack::{
    ActrPackageManifest, MAX_ARCHIVE_BYTES, compute_key_id,
    egress::{ACTR_CALL_CAPABILITY, PRIVACY_CONTRACT_PATH},
    oci::{
        ACTR_RECEIVE, CONTAINER_PROFILE, DATA_READ_ONLY, GPU_CUDA, OCI_AMD64_PLATFORM,
        OCI_GUEST_LOG_CAPABILITY, OCI_IPC_PROFILE, OciLimits,
        resources::{LocalPackage, ResourceLimits},
    },
};
use actr_protocol::verifier::{decode_digest, hash_bytes};
use anyhow::{Context, Result, ensure};
use asp_protocol::Artifact;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;
use nahwa_integrity::model::{ModelIndex, ModelStage, PublishedModel};
use rustix::fs::{self as unix, Mode, OFlags};
use std::{
    fs::{File, Metadata},
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

const MAX_MODEL_FILES: usize = 1024;
const MODEL_LIMIT: u64 = 100 << 30;
const CODE_LIMIT: u64 = 256 << 20;
const RUNTIME_LIMIT: u64 = 32 << 30;
const INDEX_LIMIT: u64 = 1 << 20;

fn resource_limits(approved_size: u64) -> ResourceLimits {
    let defaults = OciLimits::default();
    let archive_bytes = approved_size.min(defaults.archive_bytes);
    ResourceLimits {
        oci: OciLimits {
            archive_bytes,
            unpacked_layer_bytes: CODE_LIMIT.min(defaults.unpacked_layer_bytes),
        },
        staging_bytes: CODE_LIMIT,
        // ZIP STORE resources share the signed archive's byte budget.
        resource_bytes: archive_bytes.min(MODEL_LIMIT + RUNTIME_LIMIT + INDEX_LIMIT),
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod incoming;
mod runtime;
use runtime::Runtime;

#[cfg(any(target_os = "linux", test))]
mod unpack;
#[cfg(target_os = "linux")]
pub use unpack::Unpack;
#[cfg(test)]
mod tests;

/// These pins come from the independently authenticated deployment.
pub struct Expected<'a> {
    pub spec: &'a Workload,
    pub size: u64,
    pub artifact: &'a Artifact,
    pub manifest_sha256: [u8; 32],
    pub model_sha256: [u8; 32],
    pub oci_sha256: [u8; 32],
    pub guest_sha256: [u8; 32],
}

impl Expected<'_> {
    fn validate(&self) -> Result<(VerifyingKey, [u8; 32])> {
        self.spec.validate()?;
        let a = self.artifact;
        ensure!(
            a.actor_type == self.spec.service
                && a.public_key.len() == 44
                && (1..=MAX_ARCHIVE_BYTES).contains(&self.size),
            "invalid approved artifact"
        );
        let bytes = STANDARD.decode(&a.public_key)?;
        let key = VerifyingKey::from_bytes(
            &bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("wrong publisher key length"))?,
        )?;
        ensure!(
            !key.is_weak()
                && STANDARD.encode(key.as_bytes()) == a.public_key
                && compute_key_id(key.as_bytes()) == a.key_id,
            "wrong publisher identity"
        );
        let digest = decode_digest(&a.sha256).context("noncanonical archive digest")?;
        ensure!(
            ![
                digest,
                self.manifest_sha256,
                self.model_sha256,
                self.oci_sha256,
                self.guest_sha256
            ]
            .contains(&[0; 32]),
            "missing release digest"
        );
        Ok((key, digest))
    }
}

fn validate_manifest(
    m: &ActrPackageManifest,
    expected: &Expected<'_>,
    index: &ModelIndex,
) -> Result<(u64, Runtime)> {
    let spec = expected.spec;
    let w = &m.workload;
    let o = w.oci.as_ref().context("missing OCI descriptor")?;
    let mut caps = m.host.required_capabilities.clone();
    caps.sort();
    let standard = [ACTR_RECEIVE, DATA_READ_ONLY, GPU_CUDA];
    let with_logs = [
        ACTR_RECEIVE,
        DATA_READ_ONLY,
        GPU_CUDA,
        OCI_GUEST_LOG_CAPABILITY,
    ];
    let with_calls = [ACTR_CALL_CAPABILITY, ACTR_RECEIVE, DATA_READ_ONLY, GPU_CUDA];
    let with_calls_and_logs = [
        ACTR_CALL_CAPABILITY,
        ACTR_RECEIVE,
        DATA_READ_ONLY,
        GPU_CUDA,
        OCI_GUEST_LOG_CAPABILITY,
    ];
    let caps_ok = if m.dependencies.is_empty() {
        caps == standard || caps == with_logs
    } else {
        caps == with_calls || caps == with_calls_and_logs
    };
    ensure!(
        m.actr_type() == spec.service
            && expected.artifact.actor_type == spec.service
            && m.signature.key_id == expected.artifact.key_id
            && w.profile == CONTAINER_PROFILE
            && w.entry == spec.oci
            && w.rpc_contract.as_deref() == Some(spec.contract.as_str())
            && w.config.is_empty()
            && w.http.is_empty()
            && m.extensions.actrium.is_none()
            && m.host.optional_capabilities.is_empty()
            && caps_ok
            && o.platform == OCI_AMD64_PLATFORM
            && o.ipc == OCI_IPC_PROFILE
            && o.args == [spec.entry.as_str()]
            && o.env.is_empty()
            && o.digest == format!("sha256:{}", hex::encode(expected.oci_sha256)),
        "unexpected OCI service or grants"
    );
    let extra_meta = if m.dependencies.is_empty() {
        0
    } else {
        m.dependencies.len() + 1
    };
    ensure!(
        (1..=MAX_MODEL_FILES).contains(&index.entries().len())
            && m.files.len() == index.entries().len() + 5 + extra_meta,
        "unexpected model or package file count"
    );
    let fixed = [
        (spec.oci.as_str(), "workload", "application/x-tar"),
        (spec.contract.as_str(), "contract", "text/plain"),
        (PRIVACY_CONTRACT_PATH, "contract", "application/toml"),
    ];
    for (entry, expected) in m.files.iter().zip(fixed) {
        ensure!(
            (
                entry.path.as_str(),
                entry.role.as_str(),
                entry.media_type.as_str()
            ) == expected
                && entry.size > 0,
            "unexpected signed package layout"
        );
    }
    let rest = &m.files[fixed.len()..];
    let resources = if m.dependencies.is_empty() {
        rest
    } else {
        let mut dep_contracts = std::collections::BTreeSet::new();
        for dep in m.dependencies.values() {
            let path = dep
                .contract
                .as_deref()
                .context("missing dependency contract path")?;
            ensure!(
                dep_contracts.insert(path),
                "duplicate dependency contract path"
            );
        }
        let (dep_entries, after_deps) = rest
            .split_at_checked(dep_contracts.len())
            .context("missing dependency contract metadata")?;
        for entry in dep_entries {
            ensure!(
                entry.role == "contract"
                    && entry.media_type == "text/plain"
                    && entry.size > 0
                    && dep_contracts.remove(entry.path.as_str()),
                "unexpected dependency contract metadata"
            );
        }
        ensure!(dep_contracts.is_empty(), "missing dependency contract");
        let (lock_entry, resources) = after_deps
            .split_first()
            .context("missing dependency lock metadata")?;
        ensure!(
            lock_entry.path == "manifest.lock.toml"
                && lock_entry.role == "lock"
                && lock_entry.media_type == "application/toml"
                && lock_entry.size > 0,
            "unexpected dependency lock metadata"
        );
        resources
    };
    // Resource paths are sorted by the file-backed writer. The approved
    // inventory and runtime may appear anywhere in that canonical order.
    ensure!(
        resources.windows(2).all(|p| p[0].path < p[1].path)
            && resources
                .iter()
                .all(|r| r.role == "resource" && r.media_type == "application/octet-stream"),
        "unexpected or unordered resource metadata"
    );
    let inventory = resources
        .iter()
        .find(|r| r.path == spec.index)
        .context("missing signed model index")?;
    ensure!(
        (1..=INDEX_LIMIT).contains(&inventory.size)
            && inventory.sha256 == hex::encode(expected.model_sha256)
            && index.digest() == expected.model_sha256,
        "unexpected signed model index"
    );
    let image = resources
        .iter()
        .find(|r| r.path == spec.runtime)
        .context("missing signed runtime")?;
    ensure!(
        (4096..=RUNTIME_LIMIT).contains(&image.size) && image.size.is_multiple_of(4096),
        "unexpected runtime image size"
    );
    let runtime = Runtime {
        size: image.size,
        digest: decode_digest(&image.sha256)
            .filter(|d| *d != [0; 32])
            .context("invalid signed runtime digest")?,
    };
    let mut bytes = 0u64;
    let models = resources
        .iter()
        .filter(|r| r.path != spec.runtime && r.path != spec.index);
    for (resource, (name, digest)) in models.zip(index.entries()) {
        ensure!(
            resource.path.strip_prefix(&spec.model_prefix) == Some(name)
                && resource.sha256 == hex::encode(digest),
            "model inventory differs from signed resources"
        );
        bytes = bytes
            .checked_add(resource.size)
            .context("model byte overflow")?;
    }
    ensure!(
        (1..=MODEL_LIMIT).contains(&bytes),
        "model exceeds deployment budget"
    );
    Ok((bytes, runtime))
}

#[cfg(any(target_os = "linux", test))]
fn guest_log(manifest: &ActrPackageManifest, allowed: bool) -> Result<bool> {
    let requested = manifest
        .host
        .required_capabilities
        .iter()
        .any(|capability| capability == OCI_GUEST_LOG_CAPABILITY);
    ensure!(!requested || allowed, "Guest logging is not approved");
    Ok(requested)
}

fn trusted_dir(path: &Path) -> Result<Metadata> {
    let text = path.to_str().context("invalid local deployment path")?;
    ensure!(
        text.starts_with("/data/")
            && text[6..].split('/').all(|p| !matches!(p, "" | "." | "..")
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))),
        "invalid local deployment path"
    );
    trusted_ancestors(path)
}

/// Paths outside the data volume are selected at compile time (system tools).
fn trusted_ancestors(path: &Path) -> Result<Metadata> {
    for ancestor in path.ancestors() {
        let m = ancestor.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "untrusted deployment ancestor"
        );
    }
    Ok(path.symlink_metadata()?)
}

#[derive(Eq, PartialEq, Clone, Copy)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    ctime: i64,
    nanos: i64,
}
impl Stamp {
    fn file(m: Metadata, owner: u32, size: u64) -> Result<Self> {
        ensure!(
            m.is_file()
                && m.uid() == owner
                && m.nlink() == 1
                && m.mode() & 0o7222 == 0
                && m.len() == size,
            "invalid local archive inode"
        );
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            size,
            ctime: m.ctime(),
            nanos: m.ctime_nsec(),
        })
    }
}

struct Source {
    path: PathBuf,
    stamp: Stamp,
    spool: (u64, u64),
}

impl Source {
    fn open(root: &Path, digest: [u8; 32], size: u64) -> Result<(Self, File)> {
        let spool = root.join("spool");
        let md = trusted_dir(&spool)?;
        ensure!(md.mode() & 0o7777 == 0o700, "spool must be private");
        let path = spool.join(format!("{}.actr", hex::encode(digest)));
        let stamp = Stamp::file(path.symlink_metadata()?, 0, size)?;
        let file = File::from(unix::open(
            &path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        ensure!(
            Stamp::file(file.metadata()?, 0, size)? == stamp,
            "archive changed before open"
        );
        Ok((
            Self {
                path,
                stamp,
                spool: (md.dev(), md.ino()),
            },
            file,
        ))
    }
    fn check(&self) -> Result<()> {
        let md = trusted_dir(self.path.parent().context("missing spool")?)?;
        ensure!(
            self.spool == (md.dev(), md.ino())
                && md.mode() & 0o7777 == 0o700
                && Stamp::file(self.path.symlink_metadata()?, 0, self.stamp.size)? == self.stamp,
            "spool entry replaced"
        );
        Ok(())
    }
}

fn verified_payloads(
    local: &mut LocalPackage,
    expected: &Expected<'_>,
) -> Result<(
    ModelIndex,
    u64,
    Runtime,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    std::collections::BTreeMap<String, Vec<u8>>,
)> {
    ensure!(
        hash_bytes(&local.package().verification().manifest_raw) == expected.manifest_sha256,
        "wrong signed manifest"
    );
    let index = ModelIndex::parse(
        &local.resource_metadata(&expected.spec.index)?,
        expected.model_sha256,
    )?;
    let (bytes, runtime) = validate_manifest(local.package().manifest(), expected, &index)?;
    let privacy = local
        .package()
        .privacy_contract()?
        .context("missing privacy contract")?;
    ensure!(privacy.egress.https.is_empty(), "unapproved HTTPS egress");
    let has_deps = !local.package().manifest().dependencies.is_empty();
    let (lock_raw, dep_contracts) = if !has_deps {
        ensure!(
            privacy.egress.actr.is_empty() && privacy.dependency_digests.is_empty(),
            "unapproved egress"
        );
        (None, std::collections::BTreeMap::new())
    } else {
        for (alias, perm) in &privacy.egress.actr {
            ensure!(
                local.package().manifest().dependencies.contains_key(alias)
                    && !perm.rpc_routes.is_empty(),
                "unapproved dependency egress"
            );
        }
        ensure!(
            privacy.dependency_digests.len() == privacy.egress.actr.len(),
            "incomplete dependency digests"
        );
        let mut dep_contracts = std::collections::BTreeMap::new();
        for (alias, dep) in &local.package().manifest().dependencies {
            ensure!(
                !alias.is_empty()
                    && alias
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "invalid dependency alias"
            );
            let path = dep
                .contract
                .as_deref()
                .context("missing dependency contract path")?;
            let bytes = local.package().read_metadata(path)?;
            dep_contracts.insert(alias.clone(), bytes);
        }
        (
            Some(local.package().read_metadata("manifest.lock.toml")?),
            dep_contracts,
        )
    };
    let privacy_raw = local.package().read_metadata(PRIVACY_CONTRACT_PATH)?;
    let proto = local.package().read_metadata(&expected.spec.contract)?;
    let routes =
        actr_service_compat::spec_builder::validate_oci_rpc_routes(std::str::from_utf8(&proto)?)?;
    ensure!(
        expected.spec.routes.iter().all(|r| routes.contains(r)),
        "unapproved or non-unary RPC route"
    );

    Ok((
        index,
        bytes,
        runtime,
        proto,
        privacy_raw,
        lock_raw,
        dep_contracts,
    ))
}

pub struct Package {
    spec: Workload,
    archive: LocalPackage,
    source: Source,
    run: PathBuf,
    run_id: (u64, u64),
    index: ModelIndex,
    bytes: u64,
    runtime: Runtime,
    publisher: VerifyingKey,
    proto: Vec<u8>,
    privacy_raw: Vec<u8>,
    lock_raw: Option<Vec<u8>>,
    dep_contracts: std::collections::BTreeMap<String, Vec<u8>>,
    #[cfg(target_os = "linux")]
    guest: [u8; 32],
}

impl Package {
    /// Verify the complete archive with small private staging for code only.
    /// The callback must check current placement, cancellation and expiry.
    pub fn open(
        root: &Path,
        run: &Path,
        expected: Expected<'_>,
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<Self> {
        check()?;
        let (publisher, digest) = expected.validate()?;
        let run_md = trusted_dir(run)?;
        ensure!(run.parent() == Some(root), "run outside deployment root");
        let (source, fd) = Source::open(root, digest, expected.size)?;
        let limits = resource_limits(expected.size);
        let mut local = LocalPackage::verify(fd, &publisher, digest, limits, run, || {
            check().map_err(io::Error::other)
        })?;
        let (index, bytes, runtime, proto, privacy_raw, lock_raw, dep_contracts) =
            verified_payloads(&mut local, &expected)?;
        let p = Self {
            spec: expected.spec.clone(),
            archive: local,
            source,
            run: run.into(),
            run_id: (run_md.dev(), run_md.ino()),
            index,
            bytes,
            runtime,
            publisher,
            proto,
            privacy_raw,
            lock_raw,
            dep_contracts,
            #[cfg(target_os = "linux")]
            guest: expected.guest_sha256,
        };
        check()?;
        p.revalidate()?;
        Ok(p)
    }

    fn revalidate(&self) -> Result<()> {
        let md = trusted_dir(&self.run)?;
        ensure!(
            self.run_id == (md.dev(), md.ino()),
            "run directory replaced"
        );
        self.source.check()
    }
    pub fn manifest(&self) -> &[u8] {
        &self.archive.package().verification().manifest_raw
    }

    /// The request comes from the verified archive; approval comes from the
    /// independently operator-signed release.
    #[cfg(target_os = "linux")]
    pub(crate) fn guest_log(&self, allowed: bool) -> Result<bool> {
        guest_log(self.archive.package().manifest(), allowed)
    }
    pub fn signature(&self) -> &[u8] {
        &self.archive.package().verification().sig_raw
    }

    /// Authenticate dependency metadata from the same verified archive used
    /// for launch. Neither an Agent-selected path nor a detached lock is used.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_dependencies(
        &self,
        release: &asp_protocol::local::VerifiedRelease<'_>,
        selection: &actr_protocol::app_profile::AppPackageSelection,
    ) -> Result<()> {
        self.revalidate()?;
        release.verify_dependencies(
            selection,
            self.manifest(),
            self.signature(),
            |path, limit| {
                let package = self.archive.package();
                let entry = package
                    .manifest()
                    .files
                    .iter()
                    .find(|entry| entry.path == path)
                    .ok_or_else(|| {
                        actr_pack::PackError::InvalidPackage("undeclared metadata".into())
                    })?;
                if entry.size > limit as u64 {
                    return Err(actr_pack::PackError::InvalidPackage(
                        "metadata exceeds requested limit".into(),
                    ));
                }
                package.read_metadata_bounded(path, limit)
            },
        )?;
        self.revalidate()
    }

    pub fn proto(&self) -> &[u8] {
        &self.proto
    }
    pub fn privacy(&self) -> &[u8] {
        &self.privacy_raw
    }
    pub fn lock(&self) -> Option<&[u8]> {
        self.lock_raw.as_deref()
    }
    pub fn dep_contracts(&self) -> &std::collections::BTreeMap<String, Vec<u8>> {
        &self.dep_contracts
    }
    pub fn publisher(&self) -> &VerifyingKey {
        &self.publisher
    }
    pub fn model_digest(&self) -> [u8; 32] {
        self.index.digest()
    }
    /// The signed code and complete model index were checked against every
    /// original ZIP entry before this capability can be obtained.
    #[cfg(target_os = "linux")]
    pub(crate) fn model_views(
        &mut self,
    ) -> Result<std::collections::BTreeMap<String, actr_pack::oci::resources::ResourceView>> {
        self.revalidate()?;
        let mut files = std::collections::BTreeMap::new();
        for (path, _) in self.index.entries() {
            let view = self
                .archive
                .resource_view(&format!("{}{path}", self.spec.model_prefix))?;
            ensure!(
                files.insert(path.to_string(), view).is_none(),
                "duplicate resource name"
            );
        }
        self.revalidate()?;
        Ok(files)
    }
    pub fn model_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn runtime_bytes(&self) -> u64 {
        self.runtime.size
    }

    pub fn runtime_digest(&self) -> [u8; 32] {
        self.runtime.digest
    }

    /// Stage only the signed runtime in this run's trusted directory.
    /// The mount owner consumes the returned digest and checks it again.
    pub fn stage_runtime(&mut self, mut check: impl FnMut() -> Result<()>) -> Result<[u8; 32]> {
        ensure!(
            rustix::process::geteuid().is_root() && rustix::process::getegid().is_root(),
            "privileged runtime staging required"
        );
        check()?;
        self.revalidate()?;
        let mut staging = runtime::Stage::new(&self.run, self.runtime)?;
        let source = &self.source;
        self.archive
            .stream_resource(&self.spec.runtime, |size, reader| {
                staging
                    .copy(size, reader, || {
                        check()?;
                        source.check()
                    })
                    .map_err(io::Error::other)
            })?;
        // The archive reader checks its CRC, digest and original file stamp
        // after the consumer returns. Only now can these bytes be published.
        staging.publish(|| {
            check()?;
            self.revalidate()
        })?;
        Ok(self.runtime.digest)
    }

    /// Only call after live admission for this exact instance and model. Keep
    /// checking the local lease and revocation snapshot during every readback.
    pub fn publish_model(
        &mut self,
        max_bytes: u64,
        mut check: impl FnMut() -> Result<()>,
    ) -> Result<PublishedModel> {
        check()?;
        self.revalidate()?;
        ensure!(self.bytes <= max_bytes, "insufficient model quota");
        let volume = self.run.join("volume");
        let md = trusted_dir(&volume)?;
        ensure!(md.mode() & 0o7777 == 0o750, "unprotected model volume");
        let space = unix::fstatvfs(File::open(&self.run)?)?;
        ensure!(
            space.f_bavail.saturating_mul(space.f_frsize) >= self.bytes,
            "insufficient disk space for model publication"
        );
        let source = &self.source;
        let mut stage = ModelStage::new(
            &self.run,
            self.index.clone(),
            max_bytes.min(MODEL_LIMIT),
            || {
                check()?;
                source.check()
            },
        )?;
        for (name, _) in self.index.entries() {
            self.archive.stream_resource(
                &format!("{}{name}", self.spec.model_prefix),
                |size, reader| stage.write(name, size, reader).map_err(io::Error::other),
            )?;
        }
        self.revalidate()?;
        let current = trusted_dir(&volume)?;
        ensure!(
            (md.dev(), md.ino(), md.mode(), md.gid())
                == (current.dev(), current.ino(), current.mode(), current.gid()),
            "model volume replaced"
        );
        stage.publish(&volume.join("model"))
    }
}
