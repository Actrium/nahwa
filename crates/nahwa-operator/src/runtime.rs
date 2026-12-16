//! Offline update of the launcher's separate, measured Runtime executable.
//! The booted UKI, immutable OS volumes and running processes never change here.
use actr_protocol::{
    app_profile::jcs,
    signed_json,
    verifier::{check_proof, compute::execution::Deployment, hash_bytes},
};
use anyhow::{Context, Result, ensure};
use asp_protocol::accelerator::Lease;
use ed25519_dalek::VerifyingKey;
use nahwa_evidence::hex_bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const MAX_BYTES: u64 = 512 << 20;
const BLOCK: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    runtime_public_key: String,
    rootfs: String,
    supervisor_sha256: String,
    current_sha256: String,
    current_version: String,
    minimum_version: String,
    minimum_generation: u64,
    manifest_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    version: String,
    entry: String,
    sha256: String,
    rootfs: String,
    admission: String,
    verity: Verity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verity {
    size: u64,
    offset: u64,
    hash: String,
    salt: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activation {
    format: String,
    policy_sha256: String,
    retired_deployment: String,
    lease: Lease,
    revoked: bool,
    drained: bool,
    released: bool,
    issued_ms: u64,
    expires_ms: u64,
}

// Match the numeric version grammar used by the image builder. A final
// release sorts after every candidate of that same version.
fn version(text: &str) -> Result<([u32; 3], bool, u32)> {
    fn number(s: &str) -> Result<u32> {
        let n = s.parse::<u32>()?;
        ensure!(n.to_string() == s, "noncanonical version number");
        Ok(n)
    }
    let (base, rc) = match text.split_once("-rc.") {
        Some((v, n)) => {
            let rc = number(n)?;
            ensure!(rc != 0, "invalid release candidate");
            (v, rc)
        }
        None => (text, 0),
    };
    let mut fields = base.split('.');
    let mut values = [0; 3];
    for n in &mut values {
        *n = number(fields.next().context("short version")?)?;
    }
    ensure!(fields.next().is_none(), "invalid version");
    Ok((values, rc == 0, rc))
}

fn digest(text: &str) -> Result<[u8; 32]> {
    let bytes = hex_bytes(text)?;
    ensure!(bytes != [0; 32], "empty digest");
    Ok(bytes)
}

fn signed<T: serde::de::DeserializeOwned>(
    key: &VerifyingKey,
    data: &[u8],
    sig: &[u8],
) -> Result<T> {
    ensure!(!key.is_weak(), "weak signing key");
    check_proof(key, data, sig).map_err(anyhow::Error::msg)?;
    let v = signed_json::parse(data)?;
    ensure!(
        data.strip_suffix(b"\n") == Some(jcs(&v).as_bytes()),
        "noncanonical update document"
    );
    Ok(serde_json::from_value(v)?)
}

fn manifest(policy: &Policy, data: &[u8], signature: &[u8]) -> Result<Manifest> {
    ensure!(
        digest(&policy.manifest_sha256)? == hash_bytes(data),
        "wrong Runtime manifest"
    );
    let key = VerifyingKey::from_bytes(&hex_bytes(&policy.runtime_public_key)?)?;
    let m: Manifest = signed(&key, data, signature)?;
    ensure!(
        m.format == "nahwa.runtime.preview/1"
            && m.entry == "bin/actr"
            && m.admission == "none"
            && digest(&m.rootfs)? == digest(&policy.rootfs)?
            && version(&m.version)? > version(&policy.current_version)?
            && version(&m.version)? >= version(&policy.minimum_version)?
            && digest(&m.sha256)? != digest(&policy.current_sha256)?,
        "incompatible, stale or unchanged Runtime"
    );
    Ok(m)
}

impl Verity {
    // Mirror build.py's headerless dm-verity format 1. Hash blocks pack
    // SHA-256 digests, zero padded, with the highest level stored first.
    fn verify(&self, mut image: impl Read, mut tree: impl Read) -> Result<()> {
        ensure!(
            self.offset == 0
                && (8192..=MAX_BYTES).contains(&self.size)
                && self.size.is_multiple_of(BLOCK as u64),
            "invalid Runtime geometry"
        );
        let salt = digest(&self.salt)?;
        let block_hash = |data: &[u8]| {
            Sha256::new()
                .chain_update(salt)
                .chain_update(data)
                .finalize()
        };
        let mut whole = Sha256::new();
        let mut hashes = Vec::new();
        let mut block = [0u8; BLOCK];
        for n in 0..self.size / BLOCK as u64 {
            image.read_exact(&mut block)?;
            if n == 0 {
                ensure!(
                    &block[..4] == b"hsqs"
                        && block[12..16] == 262144u32.to_le_bytes()
                        && block[20..22] == 6u16.to_le_bytes()
                        && block[28..32] == [4, 0, 0, 0],
                    "unexpected Runtime filesystem"
                );
            }
            whole.update(block);
            hashes.extend_from_slice(&block_hash(&block));
        }
        ensure!(
            image.read(&mut [0])? == 0 && <[u8; 32]>::from(whole.finalize()) == salt,
            "Runtime image differs from the signed salt"
        );
        let mut levels = Vec::new();
        while hashes.len() > 32 {
            hashes.resize(hashes.len().next_multiple_of(BLOCK), 0);
            let mut above = Vec::new();
            for chunk in hashes.as_chunks::<BLOCK>().0 {
                above.extend_from_slice(&block_hash(chunk));
            }
            levels.push(hashes);
            hashes = above;
        }
        ensure!(
            hashes.as_slice() == digest(&self.hash)?,
            "wrong Runtime verity root"
        );
        for level in levels.iter().rev() {
            for bytes in level.as_chunks::<BLOCK>().0 {
                tree.read_exact(&mut block)?;
                ensure!(bytes == &block, "Runtime hash block changed");
            }
        }
        ensure!(tree.read(&mut [0])? == 0, "trailing verity data");
        Ok(())
    }
}

fn validate_permit(
    a: &Activation,
    old: &Deployment,
    policy_hash: [u8; 32],
    floor: u64,
    now: u64,
) -> Result<()> {
    a.lease.validate()?;
    ensure!(
        a.format == "nahwa.runtime.activation/1"
            && a.revoked
            && a.drained
            && a.released
            && digest(&a.policy_sha256)? == policy_hash
            && digest(&a.retired_deployment)? == old.digest().map_err(anyhow::Error::msg)?
            && a.lease.owner.service_id == old.service
            && a.lease.owner.pool_id == old.pool
            && a.lease.owner.release_digest == old.archive
            && floor > 0
            && a.lease.generation >= floor
            && a.issued_ms >= a.lease.issued_at_ms
            && (a.issued_ms..a.expires_ms).contains(&now)
            && a.expires_ms - a.issued_ms <= 300_000
            && a.expires_ms <= old.expires_ms,
        "invalid or stale Runtime activation"
    );
    Ok(())
}

// Only root may provision inputs or change the selected tool. The stage
// directory is private and the executable is never run by this process.
fn trusted(path: &Path, directory: bool) -> Result<()> {
    ensure!(
        path.starts_with("/data") && path.canonicalize()? == path,
        "unexpected update path"
    );
    for (i, part) in path.ancestors().enumerate() {
        let md = part.symlink_metadata()?;
        ensure!(
            md.uid() == 0
                && md.mode() & 0o022 == 0
                && if i > 0 || directory {
                    md.is_dir()
                } else {
                    md.is_file()
                        && md.nlink() == 1
                        && md.mode() & 0o6000 == 0
                        && (1..=MAX_BYTES).contains(&md.len())
                },
            "untrusted update input"
        );
    }
    Ok(())
}

fn document(path: &Path) -> Result<Vec<u8>> {
    trusted(path, false)?;
    super::release::read(path, 65536)
}

fn stream(mut file: impl Read, mut out: impl Write, expected: &str) -> Result<()> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut left = MAX_BYTES;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        left = left
            .checked_sub(n as u64)
            .context("oversized Runtime binary")?;
        hasher.update(&buffer[..n]);
        out.write_all(&buffer[..n])?;
    }
    ensure!(
        <[u8; 32]>::from(hasher.finalize()) == digest(expected)?,
        "wrong executable digest"
    );
    Ok(())
}

fn copy_binary(source: &Path, destination: &Path, expected: &str) -> Result<NamedTempFile> {
    trusted(source, false)?;
    executable(File::open(source)?, destination, expected)
}

fn executable(mut input: impl Read, destination: &Path, expected: &str) -> Result<NamedTempFile> {
    let mut header = [0; 64];
    input.read_exact(&mut header)?;
    ensure!(
        &header[..7] == b"\x7fELF\x02\x01\x01"
            && matches!(header[16..18], [2, 0] | [3, 0])
            && header[18..20] == [62, 0],
        "expected a Linux x86-64 Runtime"
    );
    let mut output = NamedTempFile::new_in(destination)?;
    stream(header.as_slice().chain(input), &mut output, expected)?;
    output
        .as_file()
        .set_permissions(Permissions::from_mode(0o555))?;
    output.as_file().sync_all()?;
    stream(File::open(output.path())?, io::sink(), expected)?;
    Ok(output)
}

struct Target {
    control: PathBuf,
    tools: PathBuf,
    operator: VerifyingKey,
    policy: Policy,
    policy_hash: [u8; 32],
}

impl Target {
    fn open(root: &Path) -> Result<Self> {
        ensure!(
            root.parent() == Some(Path::new("/data")),
            "expected launcher state beneath the data volume"
        );
        let control = root.join("control");
        let tools = root.join("tools");
        trusted(&control, true)?;
        trusted(&tools, true)?;
        ensure!(
            control.metadata()?.mode() & 0o077 == 0
                && control.metadata()?.dev() == tools.metadata()?.dev(),
            "expected private controls on the tools filesystem"
        );
        let accounts = signed_json::parse(&document(&control.join("accounts.json"))?)?;
        let operator = VerifyingKey::from_bytes(&hex_bytes(
            accounts["operator"]
                .as_str()
                .context("missing operator key")?,
        )?)?;
        let raw = document(&control.join("runtime-policy.json"))?;
        let policy: Policy = serde_json::from_value(signed_json::parse(&raw)?)?;
        ensure!(
            !operator.is_weak() && hex::encode(operator.as_bytes()) != policy.runtime_public_key,
            "separate signing authorities required"
        );
        let this = Self {
            control,
            tools,
            operator,
            policy,
            policy_hash: hash_bytes(&raw),
        };
        this.current()?;
        Ok(this)
    }
    fn current(&self) -> Result<()> {
        for (name, expected) in [
            ("actr", &self.policy.current_sha256),
            ("actr-oci-supervisor", &self.policy.supervisor_sha256),
        ] {
            let path = self.tools.join(name);
            trusted(&path, false)?;
            ensure!(
                path.metadata()?.mode() & 0o111 != 0,
                "host executable required"
            );
            stream(File::open(path)?, io::sink(), expected)?;
        }
        Ok(())
    }
    fn staged(&self) -> PathBuf {
        self.control
            .join(format!("runtime-{}", self.policy.manifest_sha256))
    }
}

pub(super) fn stage(root: &Path, bundle: &Path, entry: &Path) -> Result<Value> {
    let t = Target::open(root)?;
    ensure!(
        t.policy.minimum_generation > 0 && !t.operator.is_weak(),
        "invalid local update policy"
    );
    let raw = document(&bundle.join("manifest.json"))?;
    let signature = document(&bundle.join("manifest.sig"))?;
    let m = manifest(&t.policy, &raw, &signature)?;
    let image = bundle.join("runtime.squashfs");
    let tree = bundle.join("runtime.verity");
    trusted(&image, false)?;
    trusted(&tree, false)?;
    m.verity.verify(File::open(image)?, File::open(tree)?)?;
    let tmp = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(&t.control)?;
    let binary = copy_binary(entry, tmp.path(), &m.sha256)?;
    binary.persist_noclobber(tmp.path().join("actr"))?;
    for (name, bytes) in [("manifest.json", raw), ("manifest.sig", signature)] {
        let mut file = File::create_new(tmp.path().join(name))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    File::open(tmp.path())?.sync_all()?;
    ensure!(!t.staged().try_exists()?, "Runtime already staged");
    fs::rename(tmp.path(), t.staged())?;
    File::open(&t.control)?.sync_all()?;
    Ok(
        json!({"staged":true,"version":m.version,"manifest_sha256":t.policy.manifest_sha256,"policy_sha256":hex::encode(t.policy_hash),"admission":false}),
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) async fn activate(root: &Path, expected: &str) -> Result<Value> {
    use actr_protocol::verifier::now_ms;
    let t = Target::open(root)?;
    ensure!(
        digest(expected)? == digest(&t.policy.manifest_sha256)?,
        "unexpected stage selection"
    );
    let activation = document(&t.control.join("runtime-activation.json"))?;
    let permit: Activation = signed(
        &t.operator,
        &activation,
        &document(&t.control.join("runtime-activation.sig"))?,
    )?;
    let retired = t.control.join("release");
    let old: Deployment = serde_json::from_value(signed_json::parse(&document(
        &retired.join("deployment.json"),
    )?)?)?;
    old.verify(
        &t.operator,
        &document(&retired.join("deployment.sig"))?,
        now_ms(),
    )
    .map_err(anyhow::Error::msg)?;
    let verify = || {
        validate_permit(
            &permit,
            &old,
            t.policy_hash,
            t.policy.minimum_generation,
            now_ms(),
        )
    };
    verify()?;
    let stage = t.staged();
    let m = manifest(
        &t.policy,
        &document(&stage.join("manifest.json"))?,
        &document(&stage.join("manifest.sig"))?,
    )?;
    // Keep both copies inaccessible to the service account until the rename.
    ensure!(
        stage.metadata()?.mode() & 0o077 == 0,
        "public staging directory"
    );
    let candidate = copy_binary(&stage.join("actr"), &stage, &m.sha256)?;
    let _drain = nahwa_launcher::recover::maintenance(root, &permit.lease).await?;
    let current = Target::open(root)?;
    ensure!(
        activation == document(&t.control.join("runtime-activation.json"))?
            && old
                == serde_json::from_value::<Deployment>(signed_json::parse(&document(
                    &retired.join("deployment.json")
                )?)?)?,
        "retirement scope changed"
    );
    ensure!(
        current.policy_hash == t.policy_hash && current.operator == t.operator,
        "operator policy changed"
    );
    let inventory = nahwa_launcher::inventory::measure(root)?;
    ensure!(
        inventory.digest() == old.inventory && inventory.device == hex::encode(old.device),
        "host differs from the retired assignment"
    );
    let path = t.tools.join("actr");
    // An interrupted activation may have saved the backup before the switch.
    let backup = stage.join("previous-actr");
    if backup.try_exists()? {
        trusted(&backup, false)?;
        stream(File::open(backup)?, io::sink(), &t.policy.current_sha256)?;
    } else {
        let previous = copy_binary(&path, &stage, &t.policy.current_sha256)?;
        previous.persist_noclobber(backup)?;
    }
    File::open(&stage)?.sync_all()?;
    verify()?;
    candidate.persist(path)?;
    File::open(&t.tools)?.sync_all()?;
    File::open(&stage)?.sync_all()?;
    Ok(
        json!({"activated":true,"version":m.version,"runtime_sha256":m.sha256,
        "requires_new_deployment":true,"admission":false,"started":false}),
    )
}

#[cfg(test)]
mod tests;
