//! Authenticate package metadata (Ed25519 manifest signature, layout,
//! contracts, and routes) directly from the ZIP64 archive without hashing the
//! full multi-GB archive, model weights, or runtime image at startup.
use crate::spec::Workload;
use actr_pack::{
    ActrPackageManifest, MAX_ARCHIVE_BYTES, ValidatedActrIdentity, compute_key_id,
    egress::{
        ACTR_CALL_CAPABILITY, HTTP_CAPABILITY, HTTPS_CAPABILITY, PRIVACY_CONTRACT_PATH,
        privacy_contract_capabilities,
    },
    oci::{ACTR_RECEIVE, CONTAINER_PROFILE, DATA_READ_ONLY, GPU_CUDA, OCI_AMD64_PLATFORM, OCI_GUEST_LOG_CAPABILITY, OCI_IPC_PROFILE},
};
use actr_protocol::verifier::{decode_digest, hash_bytes};
use anyhow::{Context, Result, ensure};
use asp_protocol::Artifact;
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use nahwa_integrity::model::{ModelIndex, ModelStage, PublishedModel};
use rustix::fs::{self as unix, Mode, OFlags};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, Metadata},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Mutex,
};
#[cfg(any(target_os = "linux", test))]
use zip::CompressionMethod;
use zip::ZipArchive;

const MAX_MODEL_FILES: usize = 1024;
const MODEL_LIMIT: u64 = 100 << 30;
#[cfg(any(target_os = "linux", test))]
const CODE_LIMIT: u64 = 256 << 20;
const RUNTIME_LIMIT: u64 = 32 << 30;
const INDEX_LIMIT: u64 = 1 << 20;
const MAX_SIGNATURE_BYTES: usize = 64;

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

/// A byte range of a signed, stored resource inside the opened ZIP64 archive.
/// Keeps the original read-only inode open and checks inode stability on each
/// read without re-hashing multi-GB payloads.
#[cfg(any(target_os = "linux", test))]
pub(crate) struct ResourceView {
    file: File,
    owner: u32,
    stamp: Stamp,
    offset: u64,
    size: u64,
}

#[cfg(any(target_os = "linux", test))]
impl ResourceView {
    pub fn len(&self) -> u64 {
        self.size
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Reject modification, replacement, aliasing, or chmod, even on short reads.
    pub fn read_at(&self, out: &mut [u8], offset: u64) -> Result<usize> {
        use std::os::unix::fs::FileExt;
        self.check()?;
        let remaining = self.size.saturating_sub(offset);
        let n = usize::try_from(remaining.min(out.len() as u64))
            .context("resource range overflow")?;
        if n == 0 {
            return Ok(0);
        }
        let start = self
            .offset
            .checked_add(offset)
            .context("resource range overflow")?;
        self.file.read_exact_at(&mut out[..n], start)?;
        self.check()?;
        Ok(n)
    }

    fn check(&self) -> Result<()> {
        let md = self.file.metadata()?;
        ensure!(
            Stamp::file(md, self.owner, self.stamp.size)? == self.stamp,
            "local archive inode changed or aliased"
        );
        let flags = unix::fcntl_getfl(&self.file)?;
        ensure!(
            flags & OFlags::ACCMODE == OFlags::RDONLY,
            "local archive requires a read-only descriptor"
        );
        Ok(())
    }
}

#[cfg(any(target_os = "linux", test))]
fn resource_view(
    archive: &mut ZipArchive<File>,
    manifest: &ActrPackageManifest,
    source_fd: &File,
    stamp: Stamp,
    owner: u32,
    path: &str,
) -> Result<ResourceView> {
    let entry = manifest
        .files
        .iter()
        .find(|e| e.role == "resource" && e.path == path)
        .context("undeclared OCI resource")?;
    let file = archive.by_name(&entry.path)?;
    let offset = file.data_start().context("missing resource data")?;
    ensure!(
        file.compression() == CompressionMethod::Stored
            && file.size() == entry.size
            && file.compressed_size() == entry.size
            && file.name_raw() == entry.path.as_bytes()
            && offset
                .checked_add(entry.size)
                .is_some_and(|n| n <= stamp.size),
        "invalid resource view"
    );
    let view = ResourceView {
        file: source_fd.try_clone()?,
        owner,
        stamp,
        offset,
        size: entry.size,
    };
    view.check()?;
    Ok(view)
}

fn read_zip_entry_bounded(
    archive: &mut ZipArchive<File>,
    path: &str,
    limit: usize,
) -> Result<Vec<u8>> {
    let entry = archive.by_name(path)?;
    ensure!(
        entry.name_raw() == path.as_bytes() && entry.size() <= limit as u64,
        "invalid or oversized ZIP metadata entry: {path}"
    );
    let mut out = Vec::with_capacity(entry.size() as usize);
    entry.take(limit as u64 + 1).read_to_end(&mut out)?;
    ensure!(
        out.len() <= limit,
        "ZIP metadata entry exceeds limit: {path}"
    );
    Ok(out)
}

fn read_signed_metadata(
    archive: &mut ZipArchive<File>,
    manifest: &ActrPackageManifest,
    path: &str,
    limit: usize,
) -> Result<Vec<u8>> {
    let entry = manifest
        .files
        .iter()
        .find(|e| e.path == path)
        .with_context(|| format!("undeclared metadata entry: {path}"))?;
    ensure!(
        entry.size <= limit as u64,
        "metadata entry exceeds limit: {path}"
    );
    let bytes = read_zip_entry_bounded(archive, path, limit)?;
    ensure!(
        bytes.len() as u64 == entry.size
            && hex::encode(hash_bytes(&bytes)).eq_ignore_ascii_case(&entry.sha256),
        "metadata entry digest mismatch: {path}"
    );
    Ok(bytes)
}

fn verify_archive_directory(
    archive: &mut ZipArchive<File>,
    manifest: &ActrPackageManifest,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    for entry in &manifest.files {
        ensure!(
            !matches!(entry.path.as_str(), "manifest.toml" | "manifest.sig")
                && seen.insert(entry.path.as_str()),
            "duplicate or reserved manifest entry: {}",
            entry.path
        );
        let zip_entry = archive.by_name(&entry.path)?;
        ensure!(
            zip_entry.name_raw() == entry.path.as_bytes() && zip_entry.size() == entry.size,
            "ZIP entry mismatch for {}",
            entry.path
        );
    }
    ensure!(
        archive.len() == manifest.files.len() + 2,
        "OCI archive entries do not match its manifest"
    );
    Ok(())
}

fn check_privacy_contract(manifest: &ActrPackageManifest, privacy_raw: &[u8]) -> Result<()> {
    let self_type = manifest.actr_type();
    let caps = privacy_contract_capabilities(privacy_raw, &self_type)
        .context("invalid privacy contract")?;
    ensure!(
        !caps
            .iter()
            .any(|c| c == HTTPS_CAPABILITY || c == HTTP_CAPABILITY),
        "unapproved HTTPS egress"
    );
    let has_deps = !manifest.dependencies.is_empty();
    let has_actr_call = caps.iter().any(|c| c == ACTR_CALL_CAPABILITY);
    if !has_deps {
        ensure!(!has_actr_call, "unapproved egress");
    } else {
        #[derive(serde::Deserialize)]
        struct Doc {
            privacy_contract: Body,
        }
        #[derive(serde::Deserialize)]
        struct Body {
            #[serde(default)]
            roles: Vec<Role>,
            #[serde(default)]
            edges: Vec<Edge>,
        }
        #[derive(serde::Deserialize)]
        struct Role {
            role: String,
            actr_type: String,
        }
        #[derive(serde::Deserialize)]
        struct Edge {
            source: String,
            dependency_alias: Option<String>,
            rpc_routes: Option<Vec<String>>,
        }
        let doc: Doc = toml::from_str(std::str::from_utf8(privacy_raw)?)
            .context("invalid privacy contract TOML")?;
        let roles: BTreeMap<_, _> = doc
            .privacy_contract
            .roles
            .into_iter()
            .map(|r| (r.role, r.actr_type))
            .collect();
        for edge in doc.privacy_contract.edges {
            if let Some(alias) = edge.dependency_alias
                && roles.get(&edge.source).map(String::as_str) == Some(self_type.as_str())
            {
                ensure!(
                    manifest.dependencies.contains_key(&alias)
                        && edge.rpc_routes.as_ref().is_some_and(|r| !r.is_empty()),
                    "unapproved dependency egress"
                );
            }
        }
    }
    for cap in [ACTR_CALL_CAPABILITY, HTTPS_CAPABILITY, HTTP_CAPABILITY] {
        let declared = manifest.host.required_capabilities.iter().any(|c| c == cap);
        let required = caps.iter().any(|c| c == cap);
        ensure!(
            declared == required,
            "host capability {cap} and privacy contract rules do not match"
        );
    }
    Ok(())
}

struct VerifiedMetadata {
    manifest: ActrPackageManifest,
    manifest_raw: Vec<u8>,
    sig_raw: Vec<u8>,
    index: ModelIndex,
    bytes: u64,
    runtime: Runtime,
    proto: Vec<u8>,
    privacy_raw: Vec<u8>,
    lock_raw: Option<Vec<u8>>,
    dep_contracts: BTreeMap<String, Vec<u8>>,
}

fn open_verified_metadata(
    archive: &mut ZipArchive<File>,
    publisher: &VerifyingKey,
    expected: &Expected<'_>,
) -> Result<VerifiedMetadata> {
    let sig_raw = read_zip_entry_bounded(archive, "manifest.sig", MAX_SIGNATURE_BYTES)?;
    let sig_arr: [u8; 64] = sig_raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("manifest.sig must be exactly 64 bytes"))?;
    let manifest_raw = read_zip_entry_bounded(archive, "manifest.toml", INDEX_LIMIT as usize)?;
    publisher
        .verify_strict(&manifest_raw, &Signature::from_bytes(&sig_arr))
        .context("Ed25519 manifest signature verification failed")?;
    ensure!(
        hash_bytes(&manifest_raw) == expected.manifest_sha256,
        "wrong signed manifest"
    );
    let manifest_str = std::str::from_utf8(&manifest_raw).context("manifest is not valid UTF-8")?;
    let manifest = ActrPackageManifest::from_toml(manifest_str)?;
    manifest.validate()?;
    ValidatedActrIdentity::from_actr_type(actr_protocol::ActrType {
        publisher: manifest.actr.publisher.clone(),
        name: manifest.actr.name.clone(),
        version: manifest.actr.version.clone(),
    })
    .map_err(|e| anyhow::anyhow!("invalid actr identity: {e}"))?;
    verify_archive_directory(archive, &manifest)?;

    let index_raw =
        read_signed_metadata(archive, &manifest, &expected.spec.index, INDEX_LIMIT as usize)?;
    let index = ModelIndex::parse(&index_raw, expected.model_sha256)?;
    let (bytes, runtime) = validate_manifest(&manifest, expected, &index)?;

    let privacy_raw =
        read_signed_metadata(archive, &manifest, PRIVACY_CONTRACT_PATH, INDEX_LIMIT as usize)?;
    check_privacy_contract(&manifest, &privacy_raw)?;

    let has_deps = !manifest.dependencies.is_empty();
    let (lock_raw, dep_contracts) = if !has_deps {
        (None, BTreeMap::new())
    } else {
        let mut dep_contracts = BTreeMap::new();
        for (alias, dep) in &manifest.dependencies {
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
            let bytes = read_signed_metadata(archive, &manifest, path, INDEX_LIMIT as usize)?;
            dep_contracts.insert(alias.clone(), bytes);
        }
        let lock =
            read_signed_metadata(archive, &manifest, "manifest.lock.toml", INDEX_LIMIT as usize)?;
        (Some(lock), dep_contracts)
    };

    let proto =
        read_signed_metadata(archive, &manifest, &expected.spec.contract, INDEX_LIMIT as usize)?;
    let routes =
        actr_service_compat::spec_builder::validate_oci_rpc_routes(std::str::from_utf8(&proto)?)?;
    ensure!(
        expected.spec.routes.iter().all(|r| routes.contains(r)),
        "unapproved or non-unary RPC route"
    );

    Ok(VerifiedMetadata {
        manifest,
        manifest_raw,
        sig_raw,
        index,
        bytes,
        runtime,
        proto,
        privacy_raw,
        lock_raw,
        dep_contracts,
    })
}

pub struct Package {
    spec: Workload,
    archive: Mutex<ZipArchive<File>>,
    #[cfg(target_os = "linux")]
    source_fd: File,
    source: Source,
    run: PathBuf,
    run_id: (u64, u64),
    manifest: ActrPackageManifest,
    manifest_raw: Vec<u8>,
    sig_raw: Vec<u8>,
    index: ModelIndex,
    bytes: u64,
    runtime: Runtime,
    publisher: VerifyingKey,
    proto: Vec<u8>,
    privacy_raw: Vec<u8>,
    lock_raw: Option<Vec<u8>>,
    dep_contracts: BTreeMap<String, Vec<u8>>,
    #[cfg(target_os = "linux")]
    guest: [u8; 32],
    #[cfg(target_os = "linux")]
    oci_sha256: [u8; 32],
}

fn stream_resource(
    archive: &Mutex<ZipArchive<File>>,
    manifest: &ActrPackageManifest,
    path: &str,
    consume: impl FnOnce(u64, &mut dyn Read) -> io::Result<()>,
) -> Result<()> {
    let entry = manifest
        .files
        .iter()
        .find(|e| e.path == path && e.role == "resource")
        .context("undeclared OCI resource")?;
    let size = entry.size;
    let expected_path = entry.path.clone();
    let mut archive = archive
        .lock()
        .map_err(|_| anyhow::anyhow!("archive lock poisoned"))?;
    let file = archive.by_name(&expected_path)?;
    ensure!(
        file.name_raw() == expected_path.as_bytes() && file.size() == size,
        "unexpected ZIP resource entry: {expected_path}"
    );
    let mut reader = file.take(size.saturating_add(1));
    consume(size, &mut reader)?;
    ensure!(
        reader.limit() <= 1 && reader.into_inner().read(&mut [0])? == 0,
        "resource length mismatch: {expected_path}"
    );
    Ok(())
}

impl Package {
    /// Open the archive directly with `ZipArchive::new` and authenticate its
    /// manifest signature, metadata, contracts, and routes without hashing the
    /// full archive, model weights, or runtime image.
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
        #[cfg(target_os = "linux")]
        let source_fd = fd.try_clone()?;
        let mut archive = ZipArchive::new(fd)?;
        let meta = open_verified_metadata(&mut archive, &publisher, &expected)?;
        let p = Self {
            spec: expected.spec.clone(),
            archive: Mutex::new(archive),
            #[cfg(target_os = "linux")]
            source_fd,
            source,
            run: run.into(),
            run_id: (run_md.dev(), run_md.ino()),
            manifest: meta.manifest,
            manifest_raw: meta.manifest_raw,
            sig_raw: meta.sig_raw,
            index: meta.index,
            bytes: meta.bytes,
            runtime: meta.runtime,
            publisher,
            proto: meta.proto,
            privacy_raw: meta.privacy_raw,
            lock_raw: meta.lock_raw,
            dep_contracts: meta.dep_contracts,
            #[cfg(target_os = "linux")]
            guest: expected.guest_sha256,
            #[cfg(target_os = "linux")]
            oci_sha256: expected.oci_sha256,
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
        &self.manifest_raw
    }

    /// The request comes from the signed manifest; approval comes from the
    /// independently operator-signed release.
    #[cfg(target_os = "linux")]
    pub(crate) fn guest_log(&self, allowed: bool) -> Result<bool> {
        guest_log(&self.manifest, allowed)
    }
    pub fn signature(&self) -> &[u8] {
        &self.sig_raw
    }

    /// Authenticate dependency metadata from the same verified manifest
    /// metadata loaded during open. Neither an Agent-selected path nor a
    /// detached lock is used.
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
                let entry = self
                    .manifest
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
                let bytes = self.cached_metadata(path).ok_or_else(|| {
                    actr_pack::PackError::InvalidPackage("metadata not loaded".into())
                })?;
                if bytes.len() > limit {
                    return Err(actr_pack::PackError::InvalidPackage(
                        "metadata exceeds requested limit".into(),
                    ));
                }
                Ok(bytes.to_vec())
            },
        )?;
        self.revalidate()
    }

    #[cfg(target_os = "linux")]
    fn cached_metadata(&self, path: &str) -> Option<&[u8]> {
        if path == self.spec.contract {
            return Some(&self.proto);
        }
        if path == PRIVACY_CONTRACT_PATH {
            return Some(&self.privacy_raw);
        }
        if path == "manifest.lock.toml" {
            return self.lock_raw.as_deref();
        }
        for (alias, dep) in &self.manifest.dependencies {
            if dep.contract.as_deref() == Some(path) {
                return self.dep_contracts.get(alias).map(Vec::as_slice);
            }
        }
        None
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
    pub fn dep_contracts(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.dep_contracts
    }
    pub fn publisher(&self) -> &VerifyingKey {
        &self.publisher
    }
    pub fn model_digest(&self) -> [u8; 32] {
        self.index.digest()
    }
    /// Obtain bounded read-only views backed by `CompressionMethod::Stored`
    /// entries in the opened ZIP64 archive.
    #[cfg(target_os = "linux")]
    pub(crate) fn model_views(&mut self) -> Result<BTreeMap<String, ResourceView>> {
        self.revalidate()?;
        let mut archive = self
            .archive
            .lock()
            .map_err(|_| anyhow::anyhow!("archive lock poisoned"))?;
        let mut files = BTreeMap::new();
        for (path, _) in self.index.entries() {
            let view = resource_view(
                &mut archive,
                &self.manifest,
                &self.source_fd,
                self.source.stamp,
                0,
                &format!("{}{path}", self.spec.model_prefix),
            )?;
            ensure!(
                files.insert(path.to_string(), view).is_none(),
                "duplicate resource name"
            );
        }
        drop(archive);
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

    /// Stage only the signed runtime in this run's trusted directory without
    /// performing a full multi-GB SHA-256 readback.
    pub fn stage_runtime(&mut self, mut check: impl FnMut() -> Result<()>) -> Result<[u8; 32]> {
        ensure!(
            rustix::process::geteuid().is_root() && rustix::process::getegid().is_root(),
            "privileged runtime staging required"
        );
        check()?;
        self.revalidate()?;
        let mut staging = runtime::Stage::new(&self.run, self.runtime)?;
        let source = &self.source;
        let runtime_path = self.spec.runtime.clone();
        let entry = self
            .manifest
            .files
            .iter()
            .find(|e| e.path == runtime_path && e.role == "resource")
            .context("undeclared runtime resource")?;
        let size = entry.size;
        let mut archive = self
            .archive
            .lock()
            .map_err(|_| anyhow::anyhow!("archive lock poisoned"))?;
        let file = archive.by_name(&runtime_path)?;
        ensure!(
            file.name_raw() == runtime_path.as_bytes() && file.size() == size,
            "unexpected ZIP runtime entry"
        );
        let mut reader = file.take(size.saturating_add(1));
        staging.copy(size, &mut reader, || {
            check()?;
            source.check()
        })?;
        drop(reader);
        drop(archive);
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
        let names: Vec<String> = self
            .index
            .entries()
            .map(|(name, _)| name.to_string())
            .collect();
        for name in names {
            let full = format!("{}{name}", self.spec.model_prefix);
            stream_resource(&self.archive, &self.manifest, &full, |size, reader| {
                stage.write(&name, size, reader).map_err(io::Error::other)
            })?;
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
