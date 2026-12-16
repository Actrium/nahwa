//! Verify the complete public model and trusted runtime views before publication.
pub mod model;
pub mod tree;

/// Only search permissions are needed while traversing trusted ancestors.
/// Explicitly reopen the pinned final directory before reading its contents.
fn descend(parent: &std::fs::File, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags, openat};
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY;
    let flags = access | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    Ok(std::fs::File::from(openat(
        parent,
        name,
        flags,
        Mode::empty(),
    )?))
}
