//! Validate format and the actual kernel mount separately from the operator's
//! content digest. A file with the right magic alone never authorizes a mount.
use anyhow::{Context, Result, ensure};

pub(super) fn superblock(raw: &[u8; 96], size: u64) -> Result<()> {
    let le16 = |n| u16::from_le_bytes([raw[n], raw[n + 1]]);
    let block = u32::from_le_bytes(raw[12..16].try_into()?);
    let used = u64::from_le_bytes(raw[40..48].try_into()?);
    ensure!(
        &raw[0..4] == b"hsqs"
            && (le16(28), le16(30)) == (4, 0)
            && le16(20) == 6 // Zstandard
            && block == 1 << 20
            && le16(22) == 20
            && (96..=size).contains(&used)
            && used.checked_next_multiple_of(4096) == Some(size),
        "invalid runtime image format or padding"
    );
    Ok(())
}

/// The restricted path alphabet has no mountinfo escapes. Any nested mount
/// would replace bytes from the verified image with a different source.
pub(super) fn mounted(raw: &str, root: &str, device: &str) -> Result<()> {
    let mut found = false;
    for line in raw.lines() {
        let mut fields = line.split_ascii_whitespace();
        let observed = fields.nth(2).context("missing mount device")?;
        let origin = fields.next().context("missing mount origin")?;
        let path = fields.next().context("missing mount target")?;
        ensure!(
            !path.strip_prefix(root).is_some_and(|s| s.starts_with('/')),
            "shadowed runtime subtree"
        );
        if path != root {
            continue;
        }
        let options = fields.next().context("missing mount options")?;
        let has = |name| options.split(',').any(|value| value == name);
        ensure!(
            !found
                && origin == "/"
                && observed == device
                && has("ro")
                && has("nodev")
                && has("nosuid")
                && !has("rw")
                && !has("noexec")
                && fields.any(|word| word == "-")
                && fields.next() == Some("squashfs"),
            "untrusted runtime mount"
        );
        found = true;
    }
    ensure!(found, "runtime is not mounted");
    Ok(())
}

/// A lower-only driver projection must be a sibling of the untouched image.
/// The OCI Guest cannot create mounts. Reject stacked or shadowing views.
pub(super) fn driver_mount(raw: &str, view: &str, aliases: &str, source: &str) -> Result<()> {
    let expected = format!("lowerdir={aliases}:{source}");
    let mut found = false;
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").context("invalid mountinfo")?;
        let mut cols = left.split_ascii_whitespace();
        let origin = cols.nth(3).context("missing mount root")?;
        let path = cols.next().context("missing mountpoint")?;
        ensure!(
            !path.strip_prefix(view).is_some_and(|x| x.starts_with('/'))
                && path != aliases
                && !path
                    .strip_prefix(aliases)
                    .is_some_and(|x| x.starts_with('/')),
            "nested driver mount"
        );
        if path != view {
            continue;
        }
        let flags = cols.next().context("missing mount flags")?;
        let mut fs = right.split_ascii_whitespace();
        ensure!(
            !found && origin == "/" && fs.next() == Some("overlay") && fs.next() == Some("overlay"),
            "substituted driver mount"
        );
        let options = fs.next().context("missing driver options")?;
        let has = |s: &str, opt: &str| s.split(',').any(|x| x == opt);
        ensure!(
            fs.next().is_none()
                && ["ro", "nosuid", "nodev"].iter().all(|x| has(flags, x))
                && !has(flags, "rw")
                && !has(flags, "noexec")
                && has(options, "ro")
                && has(options, &expected)
                && options
                    .split(',')
                    .filter(|v| v.starts_with("lowerdir"))
                    .count()
                    == 1
                && options.split(',').all(|v| matches!(
                    v,
                    "ro" | "nouserxattr"
                        | "redirect_dir=on"
                        | "redirect_dir=off"
                        | "redirect_dir=nofollow"
                ) || v == expected),
            "unapproved driver layer or flags"
        );
        found = true;
    }
    ensure!(found, "driver view not mounted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_driver_link_cannot_replace_or_shadow_signed_files() -> Result<()> {
        let good = "5 1 0:5 / /run/view ro,nosuid,nodev - overlay overlay ro,lowerdir=/run/links:/run/image/lib,redirect_dir=on,nouserxattr";
        let verify = |s: &str| driver_mount(s, "/run/view", "/run/links", "/run/image/lib");
        verify(good)?;
        for (from, to) in [
            ("nodev", "dev"),
            ("ro,", "rw,"),
            ("ro,", "ro,noexec,"),
            ("lowerdir=", "upperdir=/tmp,lowerdir="),
            ("lowerdir=", "lowerdir=/tmp:"),
            ("links:", "links:/extra:"),
            ("overlay overlay", "overlay tmpfs"),
            (" / ", " /alias "),
        ] {
            assert!(verify(&good.replace(from, to)).is_err());
        }
        for dst in [
            "/run/view",
            "/run/view/lib",
            "/run/links",
            "/run/links/file",
        ] {
            assert!(verify(&format!("{good}\\n{}", good.replace("/run/view", dst))).is_err())
        }
        Ok(())
    }

    #[test]
    fn runtime_image_requires_the_approved_format_and_exact_size() -> Result<()> {
        let mut bytes = [0; 96];
        bytes[..4].copy_from_slice(b"hsqs");
        bytes[14] = 16;
        bytes[20] = 6;
        bytes[22] = 20;
        bytes[28] = 4;
        bytes[40..48].copy_from_slice(&8100_u64.to_le_bytes());
        superblock(&bytes, 8192)?;
        for size in [0, 4096, 8100, 8191, 8193, 12288] {
            assert!(superblock(&bytes, size).is_err());
        }
        for pos in [0, 12, 20, 22, 28, 30, 46] {
            let mut bad = bytes;
            bad[pos] ^= 1;
            assert!(superblock(&bad, 8192).is_err());
        }
        Ok(())
    }

    #[test]
    fn mount_check_rejects_overlay_aliases_and_mutable_sources() -> Result<()> {
        let ok = "10 3 7:12 / /run/runtime ro,relatime,nosuid,nodev shared:44 - squashfs /dev/loop12 ro\n";
        let validate = |text: &str| mounted(text, "/run/runtime", "7:12");
        validate(ok)?;
        validate(&format!("{ok}{}", ok.replace("runtime", "runtime-other")))?;
        for (from, to) in [
            ("7:12", "7:2"),
            (" / ", " /usr "),
            ("ro,", "rw,"),
            ("nosuid", "suid"),
            ("nodev", "dev"),
            ("relatime", "noexec"),
            ("squashfs", "ext4"),
            ("runtime", "runtimes"),
        ] {
            assert!(validate(&ok.replace(from, to)).is_err());
        }
        assert!(validate(&ok.repeat(2)).is_err());
        assert!(validate(&format!("{ok}{}", ok.replace("runtime", "runtime/usr/lib"))).is_err());
        Ok(())
    }
}
