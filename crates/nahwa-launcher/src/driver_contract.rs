//! The signed workload names driver links, never arbitrary host sources.
//! The host inventory separately pins the bytes of each resolved driver.
use super::{CC_HELPER, DRIVER_LIBS, driver_dir, driver_names};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

/// Match the exact filename installed by the OS image builder. A different
/// library in the same system directory is not a valid symlink destination.
pub(super) fn source(name: &str) -> Result<PathBuf> {
    ensure!(driver_names().any(|n| n == name), "unknown driver input");
    let dir = Path::new(driver_dir(name));
    if name == "nvidia-smi" {
        return Ok(dir.join(name));
    }
    let (stem, _) = name.split_once(".so.").context("invalid driver name")?;
    let (_, version) = CC_HELPER
        .split_once(".so.")
        .context("missing driver version")?;
    Ok(dir.join(format!("{stem}.so.{version}")))
}

pub(super) fn check_elf(name: &str, mut input: impl Read) -> Result<()> {
    let mut header = [0; 20];
    input.read_exact(&mut header)?;
    let kind = u16::from_le_bytes([header[16], header[17]]);
    ensure!(
        &header[..7] == b"\x7fELF\x02\x01\x01"
            && u16::from_le_bytes([header[18], header[19]]) == 62
            && (kind == 3 || (name == "nvidia-smi" && kind == 2)),
        "incompatible host driver ELF"
    );
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
fn reserved(name: &str) -> bool {
    if name == "nvidia-smi" {
        return true;
    }
    let Some((stem, suffix)) = name.split_once(".so") else {
        return false;
    };
    (suffix.is_empty() || suffix.starts_with('.'))
        && DRIVER_LIBS.iter().any(|driver| {
            driver
                .split_once(".so.")
                .is_some_and(|(family, _)| family == stem)
        })
}

/// Walk only the already authenticated, read-only SquashFS. Inspect link
/// text in the Guest namespace without resolving it against the host.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn check_links(root: &Path) -> Result<()> {
    let mut remaining = 1_000_000;
    walk(root, root, 0, &mut remaining)?;
    for name in driver_names().filter(|name| *name != CC_HELPER) {
        let dir = root.join(&driver_dir(name)[1..]);
        ensure!(
            dir.canonicalize()? == dir
                && fs::read_link(dir.join(name))?.as_os_str()
                    == Path::new("/run/driver").join(name).as_os_str(),
            "missing or redirected driver link"
        );
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
fn walk(root: &Path, dir: &Path, depth: u8, remaining: &mut usize) -> Result<()> {
    ensure!(depth <= 64, "runtime tree too deep");
    for entry in fs::read_dir(dir)? {
        *remaining = remaining
            .checked_sub(1)
            .context("too many runtime entries")?;
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        let filename = entry.file_name();
        let name = filename.to_str().context("invalid runtime name")?;
        let relative = path.strip_prefix(root)?;
        ensure!(
            relative != Path::new("etc/ld.so.preload") && relative != Path::new("etc/ld.so.cache"),
            "unapproved runtime loader override"
        );
        if reserved(name) {
            let alias = name == "libcuda.so";
            ensure!(
                kind.is_symlink()
                    && name != CC_HELPER
                    && (alias || driver_names().any(|n| n == name))
                    && relative == Path::new(&driver_dir(name)[1..]).join(name)
                    && (!alias || fs::read_link(path)?.as_os_str() == "libcuda.so.1"),
                "runtime shadows an approved driver"
            );
        } else if kind.is_dir() {
            walk(root, &path, depth + 1, remaining)?;
        } else if kind.is_symlink() {
            let target = fs::read_link(path)?;
            ensure!(
                !target.components().any(|component| {
                    let part = component.as_os_str();
                    part == "driver" || part.to_str().is_some_and(reserved)
                }),
                "unapproved driver alias"
            );
        } else {
            ensure!(kind.is_file(), "special file in runtime");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::LIB_DIR;
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn only_the_pinned_driver_build_and_architecture_are_eligible() -> Result<()> {
        assert_eq!(
            source("libcuda.so.1")?,
            Path::new(LIB_DIR).join("libcuda.so.580.178.04")
        );
        assert_eq!(source("nvidia-smi")?, Path::new("/usr/bin/nvidia-smi"));
        for name in [
            "libc.so.6",
            "libcudart.so.13",
            "../libcuda.so.1",
            "libcuda.so.2",
        ] {
            assert!(source(name).is_err());
        }
        let mut header = [0; 20];
        header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        header[16] = 3;
        header[18] = 62;
        check_elf("libcuda.so.1", &header[..])?;
        for i in [0, 4, 5, 6, 16, 18] {
            let mut bad = header;
            bad[i] ^= 1;
            assert!(check_elf("libcuda.so.1", &bad[..]).is_err());
        }
        assert!(check_elf("libcuda.so.1", &header[..19]).is_err());
        Ok(())
    }

    #[test]
    fn workload_may_link_to_drivers_but_cannot_replace_them() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        for name in driver_names().filter(|name| *name != CC_HELPER) {
            let dir = root.join(&driver_dir(name)[1..]);
            fs::create_dir_all(&dir)?;
            symlink(Path::new("/run/driver").join(name), dir.join(name))?;
        }
        let lib = root.join(&LIB_DIR[1..]);
        symlink("libcuda.so.1", lib.join("libcuda.so"))?;
        let app = root.join("opt/engine/lib");
        fs::create_dir_all(&app)?;
        fs::create_dir(root.join("etc"))?;
        fs::write(app.join("libcudart.so.13"), b"application library")?;
        check_links(&root)?;
        for bad in [
            lib.join(CC_HELPER),
            app.join("libcuda.so"),
            app.join("libcuda.so.1"),
            app.join("libnvidia-ml.so.580.178.04"),
            app.join("nvidia-smi"),
            root.join("etc/ld.so.preload"),
            root.join("etc/ld.so.cache"),
        ] {
            fs::write(&bad, b"shadow")?;
            assert!(check_links(&root).is_err());
            fs::remove_file(bad)?;
        }
        for dst in [
            "/run/driver/libcuda.so.1",
            "../../../run/driver",
            "libcuda.so",
        ] {
            symlink(dst, app.join("alias"))?;
            assert!(check_links(&root).is_err());
            fs::remove_file(app.join("alias"))?;
        }
        let cuda = lib.join("libcuda.so.1");
        fs::remove_file(&cuda)?;
        assert!(check_links(&root).is_err());
        symlink("/run/driver/libnvidia-ml.so.1", &cuda)?;
        assert!(check_links(&root).is_err());
        Ok(())
    }
}
