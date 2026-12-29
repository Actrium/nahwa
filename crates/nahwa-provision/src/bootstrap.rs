//! Select the image-bound Fresh ASP bootstrap. Missing user data stays offline.
use crate::fresh::{Profile, Registration};
use anyhow::{Context, Result, ensure};

pub(super) fn reject_legacy_partition(uevent: &str) -> Result<()> {
    ensure!(
        !uevent.lines().any(|line| line == "PARTNAME=actrium-config"),
        "configuration disks are unsupported"
    );
    Ok(())
}

pub(super) fn select(
    profile: Option<Profile>,
    data: Option<&[u8]>,
) -> Result<Option<Registration>> {
    let Some(raw) = data.filter(|v| !v.iter().all(u8::is_ascii_whitespace)) else {
        return Ok(None);
    };
    let profile = profile.context("Fresh ASP profile required for registration")?;
    profile.registration(raw).map(Some)
}

#[cfg(target_os = "linux")]
pub(super) fn metadata() -> Result<Option<Vec<u8>>> {
    crate::cloud::with_provider(std::path::Path::new("/sys/class/dmi/id"), |provider| {
        let count = std::fs::read_dir("/sys/class/net")?.try_fold(0usize, |n, e| {
            Ok::<_, std::io::Error>(n + usize::from(e?.path().join("device").try_exists()?))
        })?;
        eprintln!("ACTRIUM_USER_DATA stage=interface count={count}");
        ensure!(count == 1, "metadata requires one network interface");
        crate::bootstrap_net::with_uplink(provider.address(), || crate::metadata::fetch(provider))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_absent_or_blank_data_leaves_the_machine_unenrolled() {
        for input in [None, Some(&b""[..]), Some(&b" \t\n"[..])] {
            assert!(select(None, input).unwrap().is_none());
        }
        assert!(select(None, Some(br#"{"format":"actrium.fresh-asp-bootstrap/3"}"#)).is_err());
        assert!(reject_legacy_partition("DEVTYPE=partition\nPARTNAME=actrium-config\n").is_err());
        assert!(reject_legacy_partition("PARTNAME=data\n").is_ok());
    }
}
