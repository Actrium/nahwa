//! Driver discovery for secure ELF execution. The only addition to the
//! authenticated library directory is a fixed link to the measured driver.
//! Neither the image nor the driver view has a writable upper layer.
use crate::bundle::{CC_HELPER, LIB_DIR};
use anyhow::{Context, Result, ensure};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use std::{
    ffi::CString,
    fs::{self, File, Permissions},
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

pub(super) struct View {
    view: PathBuf,
    aliases: PathBuf,
    source: PathBuf,
    identity: u64,
    active: bool,
}

fn link_target() -> PathBuf {
    Path::new("/run/driver").join(CC_HELPER)
}

fn no_shadow(source: &Path, aliases: &Path) -> Result<()> {
    for dir in [source, aliases] {
        let m = dir.symlink_metadata()?;
        ensure!(
            dir.canonicalize()? == dir && m.uid() == 0 && m.is_dir() && m.mode() & 0o022 == 0,
            "untrusted driver layer"
        );
    }
    let link = aliases.join(CC_HELPER);
    let md = link.symlink_metadata()?;
    ensure!(
        source
            .join(CC_HELPER)
            .symlink_metadata()
            .is_err_and(|e| e.kind() == ErrorKind::NotFound)
            && fs::read_dir(aliases)?.count() == 1
            && md.is_symlink()
            && md.uid() == 0
            && md.nlink() == 1
            && fs::read_link(link)? == link_target(),
        "driver link must be the only additional library entry"
    );
    Ok(())
}

impl View {
    pub(super) fn mount(root: &Path) -> Result<Self> {
        // The parent already verified all ancestors and the restricted path
        // alphabet excludes overlay separators, escapes and option injection.
        let aliases = root.with_file_name("driver-links");
        let view = root.with_file_name("driver-view");
        let source = root.join(&LIB_DIR[1..]);
        fs::create_dir(&aliases)?;
        symlink(link_target(), aliases.join(CC_HELPER))?;
        fs::set_permissions(&aliases, Permissions::from_mode(0o555))?;
        no_shadow(&source, &aliases)?;
        fs::create_dir(&view)?;
        let lower = CString::new(format!(
            "lowerdir={}:{}",
            aliases.display(),
            source.display()
        ))?;
        mount(
            "overlay",
            &view,
            "overlay",
            MountFlags::RDONLY | MountFlags::NODEV | MountFlags::NOSUID,
            lower.as_c_str(),
        )?;
        let mut mapped = Self {
            view,
            aliases,
            source,
            identity: 0,
            active: true,
        };
        mapped.identity = mapped.view.symlink_metadata()?.dev();
        mapped.check()?;
        Ok(mapped)
    }

    pub(super) fn check(&self) -> Result<()> {
        no_shadow(&self.source, &self.aliases)?;
        ensure!(
            self.active
                && self.view.symlink_metadata()?.dev() == self.identity
                && fs::read_link(self.view.join(CC_HELPER))? == link_target(),
            "driver view replaced"
        );
        let mut table = String::new();
        const MAX: u64 = 8 << 20;
        File::open("/proc/self/mountinfo")?
            .take(MAX + 1)
            .read_to_string(&mut table)?;
        ensure!(table.len() as u64 <= MAX, "oversized mount table");
        let utf = |p: &PathBuf| p.to_str().map(str::to_owned).context("invalid driver path");
        super::checks::driver_mount(
            &table,
            &utf(&self.view)?,
            &utf(&self.aliases)?,
            &utf(&self.source)?,
        )
    }

    pub(super) fn detach(&mut self) -> Result<()> {
        if self.active {
            ensure!(
                self.view.symlink_metadata()?.dev() == self.identity,
                "refusing to detach a replaced view"
            );
            unmount(&self.view, UnmountFlags::NOFOLLOW)?;
            self.active = false;
        }
        Ok(())
    }
}

impl Drop for View {
    fn drop(&mut self) {
        let _ = self.detach();
    }
}
