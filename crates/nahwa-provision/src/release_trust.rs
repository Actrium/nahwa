//! Read the provisioning authority and tool pins from the protected OS root.
//!
//! The boot chain must authenticate the root image and its dm-verity root hash
//! before this module is called. File metadata and mount checks alone do not
//! establish the identity of that image.

use crate::enrollment::TOOLS;
use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, openat};
use serde::Deserialize;
use std::{collections::BTreeMap, fs::File, io::Read, os::unix::fs::MetadataExt};

const FORMAT: &str = "nahwa.provision-trust/1";
const MANIFEST_NAME: &str = "provision-trust.json";
const MAX_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    asp_profile_sha256: String,
    tools: BTreeMap<String, String>,
}

/// A manifest loaded from the authenticated, read-only OS root.
pub(super) struct ReleaseTrust {
    asp_profile_sha256: [u8; 32],
    tools: BTreeMap<String, String>,
}

impl ReleaseTrust {
    /// Check metadata and the root mount before accepting the embedded policy.
    #[cfg(target_os = "linux")]
    pub(super) fn load() -> Result<Self> {
        let root = File::open("/").context("open OS root")?;
        Self::parse(&read_manifest(&root, 0, true)?)
    }

    pub(super) fn tools(&self) -> &BTreeMap<String, String> {
        &self.tools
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

        let asp_profile_sha256 = pin(&manifest.asp_profile_sha256)?;
        check_tools(&manifest.tools)?;
        Ok(Self {
            asp_profile_sha256,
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
    let trust = ReleaseTrust::parse(&read_manifest(root, 0, true)?)?;
    ensure!(trust.asp_profile_sha256 == digest && &trust.tools == tools,
        "fresh ASP profile differs from the measured OS provisioning trust");
    Ok(())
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
            "asp_profile_sha256": hex::encode([7u8; 32]),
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
    fn canonical_manifest_binds_only_the_exact_profile_and_tool_set() -> Result<()> {
        let value = valid();
        let trust = ReleaseTrust::parse(&bytes(&value))?;
        let tools: BTreeMap<String, String> = serde_json::from_value(value["tools"].clone())?;
        assert_eq!(trust.asp_profile_sha256, [7u8; 32]);
        assert_eq!(trust.tools(), &tools);
        Ok(())
    }

    #[test]
    fn rejects_unknown_missing_duplicate_and_noncanonical_members() {
        let mut value = valid();
        value["extra"] = json!(true);
        assert!(ReleaseTrust::parse(&bytes(&value)).is_err());
        let mut value = valid();
        value["operator"] = json!("ab".repeat(32));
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
            "{\"asp_profile_sha256\":",
            "{\"asp_profile_sha256\":\"01\",\"asp_profile_sha256\":",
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
    fn rejects_invalid_profile_and_digest_encodings() {
        for profile in [
            "00".repeat(32),
            "FF".repeat(32),
            "ab".repeat(31),
        ] {
            let mut value = valid();
            value["asp_profile_sha256"] = json!(profile);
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
