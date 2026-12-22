//! Read the provisioning authority and tool pins from the protected OS root.
//!
//! The boot chain must authenticate the root image and its dm-verity root hash
//! before this module is called. File metadata and mount checks alone do not
//! establish the identity of that image.

use crate::enrollment::TOOLS;
use anyhow::{Context, Result, ensure};
use ed25519_dalek::VerifyingKey;
use rustix::fs::{Mode, OFlags, openat};
use serde::Deserialize;
use std::{collections::BTreeMap, fs::File, io::Read, os::unix::fs::MetadataExt};

const FORMAT: &str = "nahwa.provision-trust/1";
#[cfg(target_os = "linux")]
const FRESH_FORMAT: &str = "nahwa.provision-trust/2";
const MANIFEST_NAME: &str = "provision-trust.json";
const MAX_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    operator: String,
    tools: BTreeMap<String, String>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FreshManifest {
    format: String,
    asp_profile_sha256: String,
    tools: BTreeMap<String, String>,
}

/// A manifest loaded from the authenticated, read-only OS root.
pub(super) struct ReleaseTrust {
    operator: String,
    tools: BTreeMap<String, String>,
}

impl ReleaseTrust {
    /// Check metadata and the root mount before accepting the embedded policy.
    #[cfg(target_os = "linux")]
    pub(super) fn load() -> Result<Self> {
        let root = File::open("/").context("open OS root")?;
        Self::parse(&read_manifest(&root, 0, true)?)
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(super) fn operator(&self) -> &str {
        &self.operator
    }

    pub(super) fn tools(&self) -> &BTreeMap<String, String> {
        &self.tools
    }

    /// Match a provisioning request against the policy embedded in the image.
    pub(super) fn authorize(&self, operator: &str, tools: &BTreeMap<String, String>) -> Result<()> {
        ensure!(
            self.operator == operator && &self.tools == tools,
            "provisioning authority or tool pins differ from the OS release"
        );
        Ok(())
    }

    pub(super) fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(
            !raw.is_empty() && raw.len() <= MAX_BYTES,
            "invalid provisioning trust manifest size"
        );
        let manifest: Manifest = parse_manifest(raw)?;
        ensure!(
            manifest.format == FORMAT,
            "unsupported provisioning trust format"
        );

        let operator = pin(&manifest.operator)?;
        let key = VerifyingKey::from_bytes(&operator).context("invalid operator key")?;
        ensure!(!key.is_weak(), "weak operator key");
        check_tools(&manifest.tools)?;
        Ok(Self {
            operator: manifest.operator,
            tools: manifest.tools,
        })
    }
}

fn parse_manifest<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T> {
    ensure!((1..=MAX_BYTES).contains(&raw.len()), "invalid provisioning trust manifest size");
    let body = raw.strip_suffix(b"\n").context("missing manifest terminator")?;
    ensure!(body.is_ascii(), "non-ASCII provisioning trust manifest");
    let mut value: serde_json::Value = serde_json::from_slice(body)?;
    value.sort_all_objects();
    ensure!(serde_json::to_vec(&value)? == body, "noncanonical provisioning trust manifest");
    Ok(serde_json::from_value(value)?)
}

fn check_tools(tools: &BTreeMap<String, String>) -> Result<()> {
    ensure!(tools.len() == TOOLS.len() && TOOLS.iter().all(|(name, _)| tools.contains_key(*name)),
        "unexpected provisioning tool set");
    for digest in tools.values() {
        pin(digest).context("invalid provisioning tool pin")?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn verify_fresh_profile(root: &File, digest: [u8; 32], tools: &BTreeMap<String, String>) -> Result<()> {
    let trust: FreshManifest = parse_manifest(&read_manifest(root, 0, true)?)?;
    ensure!(trust.format == FRESH_FORMAT && pin(&trust.asp_profile_sha256)? == digest && &trust.tools == tools,
        "fresh ASP profile differs from the measured OS provisioning trust");
    check_tools(tools)
}

fn pin(value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).context("invalid digest encoding")?;
    ensure!(
        bytes != [0; 32] && hex::encode(bytes) == value,
        "invalid digest"
    );
    Ok(bytes)
}

fn check_mount(file: &File, readonly: bool) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    let _ = file;
    if readonly {
        #[cfg(target_os = "linux")]
        ensure!(
            rustix::fs::fstatvfs(file)?
                .f_flag
                .contains(rustix::fs::StatVfsMountFlags::RDONLY),
            "provisioning trust is not on a read-only mount"
        );
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("read-only root verification requires Linux");
    }
    Ok(())
}

fn check_directory(file: &File, device: u64, owner: u32, readonly: bool) -> Result<()> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == owner
            && metadata.dev() == device
            && metadata.mode() & 0o7022 == 0,
        "untrusted provisioning trust directory"
    );
    check_mount(file, readonly)
}

fn read_manifest(root: &File, owner: u32, readonly: bool) -> Result<Vec<u8>> {
    read_protected(root, owner, readonly, MANIFEST_NAME)
}

pub(super) fn read_protected(
    root: &File,
    owner: u32,
    readonly: bool,
    name: &str,
) -> Result<Vec<u8>> {
    read_optional_protected(root, owner, readonly, name)?
        .context("missing protected provisioning file")
}

/// Check the parent directories even when the optional file is absent.
pub(super) fn read_optional_protected(
    root: &File,
    owner: u32,
    readonly: bool,
    name: &str,
) -> Result<Option<Vec<u8>>> {
    let device = root.metadata()?.dev();
    check_directory(root, device, owner, readonly)?;
    let directory_flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
    let etc = File::from(openat(root, "etc", directory_flags, Mode::empty())?);
    check_directory(&etc, device, owner, readonly)?;
    let actrium = File::from(openat(&etc, "actrium", directory_flags, Mode::empty())?);
    check_directory(&actrium, device, owner, readonly)?;
    let mut file = match openat(
        &actrium,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(file) => File::from(file),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let before = file.metadata()?;
    ensure!(
        before.is_file()
            && before.uid() == owner
            && before.dev() == device
            && before.nlink() == 1
            && before.mode() & 0o7022 == 0
            && (1..=MAX_BYTES as u64).contains(&before.len()),
        "untrusted provisioning trust manifest"
    );
    check_mount(&file, readonly)?;
    let mut raw = Vec::new();
    (&mut file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    let after = file.metadata()?;
    ensure!(
        raw.len() as u64 == before.len()
            && (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec()
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec()
            ),
        "provisioning trust manifest changed while reading"
    );
    Ok(Some(raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use serde_json::{Value, json};
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::Path,
    };

    fn valid() -> Value {
        let tools: BTreeMap<_, _> = TOOLS
            .iter()
            .enumerate()
            .map(|(index, (name, _))| (name.to_string(), hex::encode([index as u8 + 1; 32])))
            .collect();
        json!({
            "format": FORMAT,
            "operator": hex::encode(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes()),
            "tools": tools,
        })
    }

    fn bytes(value: &Value) -> Vec<u8> {
        let mut value = value.clone();
        value.sort_all_objects();
        let mut raw = serde_json::to_vec(&value).unwrap();
        raw.push(b'\n');
        raw
    }

    #[test]
    fn canonical_manifest_authorizes_only_the_exact_key_and_tool_set() -> Result<()> {
        let value = valid();
        let trust = ReleaseTrust::parse(&bytes(&value))?;
        let tools: BTreeMap<String, String> = serde_json::from_value(value["tools"].clone())?;
        let operator = value["operator"].as_str().unwrap();
        trust.authorize(operator, &tools)?;
        assert!(trust.authorize(&"01".repeat(32), &tools).is_err());
        let mut changed = tools.clone();
        changed.insert("bwrap".into(), "42".repeat(32));
        assert!(trust.authorize(operator, &changed).is_err());
        changed.remove("bwrap");
        assert!(trust.authorize(operator, &changed).is_err());
        changed.insert("other".into(), "42".repeat(32));
        assert!(trust.authorize(operator, &changed).is_err());
        Ok(())
    }

    #[test]
    fn rejects_unknown_missing_duplicate_and_noncanonical_members() {
        let mut value = valid();
        value["extra"] = json!(true);
        assert!(ReleaseTrust::parse(&bytes(&value)).is_err());
        let mut value = valid();
        value["tools"].as_object_mut().unwrap().remove("actr");
        assert!(ReleaseTrust::parse(&bytes(&value)).is_err());
        let mut value = valid();
        value["tools"]["other"] = json!("aa".repeat(32));
        assert!(ReleaseTrust::parse(&bytes(&value)).is_err());
        let mut value = valid();
        value["format"] = json!("nahwa.provision-trust/2");
        assert!(ReleaseTrust::parse(&bytes(&value)).is_err());
        let valid = bytes(&valid());
        let original = String::from_utf8(valid.clone()).unwrap();
        let duplicate = original.replacen(
            "{\"format\":",
            "{\"format\":\"nahwa.provision-trust/1\",\"format\":",
            1,
        );
        assert!(ReleaseTrust::parse(duplicate.as_bytes()).is_err());
        let duplicate_role = original.replacen(
            "\"actr\":",
            &format!("\"actr\":\"{}\",\"actr\":", "01".repeat(32)),
            1,
        );
        assert!(ReleaseTrust::parse(duplicate_role.as_bytes()).is_err());
        assert!(ReleaseTrust::parse(original.trim_end().as_bytes()).is_err());
        assert!(ReleaseTrust::parse(format!("{original}\n").as_bytes()).is_err());
        assert!(ReleaseTrust::parse(format!(" {original}").as_bytes()).is_err());
        assert!(ReleaseTrust::parse(&vec![b'a'; MAX_BYTES + 1]).is_err());
    }

    #[test]
    fn rejects_invalid_key_and_digest_encodings() {
        for operator in [
            "00".repeat(32),
            format!("01{}", "00".repeat(31)),
            "FF".repeat(32),
            "ab".repeat(31),
        ] {
            let mut value = valid();
            value["operator"] = json!(operator);
            assert!(ReleaseTrust::parse(&bytes(&value)).is_err());
        }
        for digest in [
            "00".repeat(32),
            "AA".repeat(32),
            "ab".repeat(31),
            "gg".repeat(32),
        ] {
            let mut value = valid();
            value["tools"]["bwrap"] = json!(digest);
            assert!(ReleaseTrust::parse(&bytes(&value)).is_err());
        }
    }

    fn test_root(path: &Path) -> Result<File> {
        fs::create_dir(path.join("etc"))?;
        fs::create_dir(path.join("etc/actrium"))?;
        fs::write(
            path.join("etc/actrium").join(MANIFEST_NAME),
            bytes(&valid()),
        )?;
        Ok(File::open(path)?)
    }

    #[test]
    fn file_reader_rejects_symlinks_hardlinks_and_writable_inputs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = test_root(dir.path())?;
        let uid = root.metadata()?.uid();
        ReleaseTrust::parse(&read_manifest(&root, uid, false)?)?;
        assert!(read_manifest(&root, uid.wrapping_add(1), false).is_err());
        let file = dir.path().join("etc/actrium").join(MANIFEST_NAME);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666))?;
        assert!(read_manifest(&root, uid, false).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644))?;
        fs::hard_link(&file, dir.path().join("alias"))?;
        assert!(read_manifest(&root, uid, false).is_err());
        fs::remove_file(dir.path().join("alias"))?;
        fs::remove_file(&file)?;
        symlink("/etc/passwd", &file)?;
        assert!(read_manifest(&root, uid, false).is_err());
        Ok(())
    }

    #[test]
    fn file_reader_rejects_replaced_directories_and_oversized_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = test_root(dir.path())?;
        let uid = root.metadata()?.uid();
        let file = dir.path().join("etc/actrium").join(MANIFEST_NAME);
        fs::write(&file, vec![b'a'; MAX_BYTES + 1])?;
        assert!(read_manifest(&root, uid, false).is_err());
        fs::remove_dir_all(dir.path().join("etc/actrium"))?;
        symlink("/etc", dir.path().join("etc/actrium"))?;
        assert!(read_manifest(&root, uid, false).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn file_reader_rejects_a_writable_mount() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = test_root(dir.path())?;
        let uid = root.metadata()?.uid();
        assert!(read_manifest(&root, uid, true).is_err());
        Ok(())
    }
}
