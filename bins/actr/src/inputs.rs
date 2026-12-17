//! Read only launcher-authenticated files bound to this service.
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) fn load(input: &Path, name: &str, limit: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(input.join(name))?;
    let md = file.metadata()?;
    ensure!(
        md.is_file()
            && md.uid() == 0
            && md.mode() & 0o022 == 0
            && md.nlink() == 1
            && (1..=limit as u64).contains(&md.len()),
        "unsafe deployment input"
    );
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 == md.len(), "changed deployment input");
    Ok(data)
}

pub(super) fn check_config(input: &Path, key: &[u8; 32], uid: u32) -> Result<()> {
    let doc: toml::Value = toml::from_str(std::str::from_utf8(&load(input, "actr.toml", 65536)?)?)?;
    let root = doc
        .get("hyper")
        .and_then(|v| v.get("data_dir"))
        .and_then(|v| v.as_str())
        .context("missing Runtime state")?;
    let root = Path::new(root);
    let md = root.symlink_metadata()?;
    ensure!(
        root.is_absolute()
            && root.canonicalize()? == root
            && md.is_dir()
            && md.uid() == uid
            && md.mode() & 0o7777 == 0o700,
        "unsafe Runtime state"
    );
    let hyper = doc.get("hyper").context("missing runtime config")?;
    let trust = hyper.get("trust").context("missing publisher trust")?;
    ensure!(
        trust.get("kind").and_then(|v| v.as_str()) == Some("static")
            && trust.get("pubkey_b64").and_then(|v| v.as_str())
                == Some(STANDARD.encode(key).as_str())
            && trust.get("pubkey_file").is_none()
            && doc.get("trust").is_none()
            && hyper
                .get("storage_root")
                .and_then(|v| v.as_str())
                .map(Path::new)
                == Some(root.join("storage").as_path()),
        "unapproved runtime configuration"
    );
    Ok(())
}
