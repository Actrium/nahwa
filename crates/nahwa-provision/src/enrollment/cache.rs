//! Publish a scheduling hint without exposing the private spool to the Agent.
use super::*;

// A Service has one immutable package. When there is no unique archive,
// report no credit. ASP independently checks its signed digest and size.
pub(super) fn observe(
    root: &Path,
    service: Uuid,
    device: u64,
    owner: (u32, u32),
) -> Result<Vec<u8>> {
    let spool = root.join("spool");
    install::directory(root, owner, 0o711, false)?;
    install::directory(&spool, owner, 0o700, false)?;
    let mut found = None;
    for entry in fs::read_dir(spool)? {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "actr") {
            continue;
        }
        let digest = path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("invalid archive name")?;
        ensure!(
            found.is_none()
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "ambiguous or invalid archive"
        );
        let md = install::regular(&path, i64::MAX as u64)?.metadata()?;
        ensure!(
            md.dev() == device && md.uid() == owner.0 && md.mode() & 0o7222 == 0,
            "untrusted cached archive"
        );
        found = Some(serde_json::to_vec(&serde_json::json!({
            "service_id": service, "sha256": digest, "bytes": md.len()
        }))?);
    }
    found.context("empty spool")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn only_a_unique_immutable_archive_on_the_same_volume_counts() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("service");
        let spool = root.join("spool");
        fs::create_dir_all(&spool)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o711))?;
        fs::set_permissions(&spool, fs::Permissions::from_mode(0o700))?;
        let service = Uuid::new_v4();
        let md = root.metadata()?;
        let hint = |device| observe(&root, service, device, (md.uid(), md.gid()));
        assert!(hint(md.dev()).is_err());
        let archive = spool.join(format!("{}.actr", "ab".repeat(32)));
        fs::write(&archive, b"data")?;
        assert!(hint(md.dev()).is_err());
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o400))?;
        assert!(hint(md.dev() ^ 1).is_err());
        let data: serde_json::Value = serde_json::from_slice(&hint(md.dev())?)?;
        assert_eq!(
            data,
            serde_json::json!({"service_id":service,"sha256":"ab".repeat(32),"bytes":4})
        );
        let other = spool.join(format!("{}.actr", "cd".repeat(32)));
        fs::copy(&archive, &other)?;
        assert!(hint(md.dev()).is_err());
        fs::remove_file(&other)?;
        fs::hard_link(&archive, root.join("alias"))?;
        assert!(hint(md.dev()).is_err());
        fs::remove_file(&archive)?;
        symlink(root.join("alias"), archive)?;
        assert!(hint(md.dev()).is_err());
        Ok(())
    }
}
