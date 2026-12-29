//! A partial install can be resumed only for the identity that created it.
//! Once sealed, even missing files are grounds to stop, never to reinitialize.
use super::*;
use rustix::fs::{Gid, Uid, fchown};
use std::{
    io::Seek,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
};

type Owner = (u32, u32);
const ROOT: Owner = (0, 0);

pub(super) fn exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn metadata(md: &fs::Metadata, owner: Owner, mode: u32) -> bool {
    (md.uid(), md.gid()) == owner && md.mode() & 0o7777 == mode
}

pub(super) fn directory(path: &Path, owner: Owner, mode: u32, create: bool) -> Result<()> {
    prepare_dir(path, owner, mode, create, ROOT)
}

fn prepare_dir(path: &Path, owner: Owner, mode: u32, create: bool, creator: Owner) -> Result<()> {
    let parent = path.parent().context("directory without parent")?;
    if create && !exists(path)? {
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let md = dir.metadata()?;
    ensure!(
        md.dev() == parent.metadata()?.dev(),
        "nested provisioning mount"
    );
    if create {
        // Complete only a pristine mkdir interrupted before its final mode or
        // ownership was applied. Never repair a populated or sealed tree.
        if !metadata(&md, owner, mode) {
            ensure!(
                (metadata(&md, creator, 0o700)
                    || (owner.0 == creator.0 && metadata(&md, creator, mode)))
                    && path.read_dir()?.next().is_none(),
                "unexpected unfinished directory"
            );
            dir.set_permissions(fs::Permissions::from_mode(mode))?;
            if owner != creator {
                fchown(
                    &dir,
                    Some(Uid::from_raw(owner.0)),
                    Some(Gid::from_raw(owner.1)),
                )?;
            }
        }
        dir.sync_all()?;
        File::open(parent)?.sync_all()?;
    }
    let installed = path.symlink_metadata()?;
    ensure!(
        installed.is_dir()
            && metadata(&installed, owner, mode)
            && (md.dev(), md.ino()) == (installed.dev(), installed.ino()),
        "untrusted provisioning directory"
    );
    Ok(())
}

fn regular(path: &Path, max: u64) -> Result<File> {
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_file()
            && md.nlink() == 1
            && (1..=max).contains(&md.len())
            && md.dev()
                == path
                    .parent()
                    .context("file without parent")?
                    .metadata()?
                    .dev()
            && path.canonicalize()? == path,
        "untrusted enrollment file"
    );
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let opened = f.metadata()?;
    ensure!(
        (opened.dev(), opened.ino()) == (md.dev(), md.ino()) && opened.nlink() == 1,
        "enrollment file changed"
    );
    Ok(f)
}

pub(super) fn read(path: &Path, owner: Owner, mode: u32, max: u64) -> Result<Vec<u8>> {
    let f = regular(path, max)?;
    let md = f.metadata()?;
    ensure!(
        metadata(&md, owner, mode),
        "invalid enrollment file owner or mode"
    );
    let mut bytes = Vec::new();
    (&f).take(max + 1).read_to_end(&mut bytes)?;
    let after = f.metadata()?;
    ensure!(
        bytes.len() as u64 == md.len()
            && after.nlink() == 1
            && (md.ctime(), md.ctime_nsec()) == (after.ctime(), after.ctime_nsec()),
        "enrollment file changed"
    );
    Ok(bytes)
}

fn publish(
    path: &Path,
    input: impl Read,
    mode: u32,
    group: u32,
    digest: Option<&str>,
) -> Result<()> {
    publish_with_owner(path, input, mode, None, group, digest)
}

fn publish_owned(
    path: &Path,
    input: impl Read,
    mode: u32,
    owner: Owner,
    digest: Option<&str>,
) -> Result<()> {
    publish_with_owner(path, input, mode, Some(owner.0), owner.1, digest)
}

fn publish_with_owner(
    path: &Path,
    mut input: impl Read,
    mode: u32,
    uid: Option<u32>,
    group: u32,
    digest: Option<&str>,
) -> Result<()> {
    let parent = path.parent().context("file without parent")?;
    let dir = File::open(parent)?;
    // The Guest uses ext4 and tmpfs. Unlinked inodes prevent a crash from
    // leaving temporary files in an unbound service root or a loader path.
    #[cfg(target_os = "linux")]
    use rustix::fs::{AtFlags, Mode, OFlags, linkat, openat};
    #[cfg(target_os = "linux")]
    let mut tmp = File::from(openat(
        &dir,
        ".",
        OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?);
    #[cfg(not(target_os = "linux"))]
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(target_os = "linux")]
    let file = &mut tmp;
    #[cfg(not(target_os = "linux"))]
    let file = tmp.as_file_mut();
    io::copy(&mut input, file)?;
    if let Some(pin) = digest {
        file.rewind()?;
        check_digest(file, pin)?;
    }
    let current_uid = file.metadata()?.uid();
    let desired_uid = uid.filter(|uid| *uid != current_uid).map(Uid::from_raw);
    fchown(&*file, desired_uid, Some(Gid::from_raw(group)))?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    #[cfg(target_os = "linux")]
    linkat(
        &tmp,
        "",
        &dir,
        path.file_name().context("missing name")?,
        AtFlags::EMPTY_PATH,
    )?;
    #[cfg(not(target_os = "linux"))]
    tmp.persist_noclobber(path)?;
    dir.sync_all()?;
    Ok(())
}

// The caller supplies the owner from the verified OS account database, never
// from an enrollment or workload input. Existing files must match exactly.
pub(super) fn exact_owned(
    path: &Path,
    data: &[u8],
    mode: u32,
    owner: Owner,
    create: bool,
) -> Result<()> {
    if create && !exists(path)? {
        publish_owned(path, data, mode, owner, None)?;
    }
    ensure!(
        read(path, owner, mode, data.len() as u64)? == data,
        "installed data differs from authorized enrollment"
    );
    Ok(())
}

pub(super) fn exact(path: &Path, data: &[u8], mode: u32, group: u32, create: bool) -> Result<()> {
    exact_owned(path, data, mode, (0, group), create)
}

fn check_digest(file: &mut File, expected: &str) -> Result<()> {
    let mut h = Sha256::new();
    let len = io::copy(file, &mut h)?;
    ensure!(
        len == file.metadata()?.len() && hex::encode(h.finalize()) == expected,
        "wrong installed executable"
    );
    Ok(())
}

pub(super) fn identity(name: &str) -> Result<Owner> {
    let passwd = fs::read_to_string("/etc/passwd")?;
    let mut rows = passwd
        .lines()
        .map(|l| l.split(':'))
        .filter(|r| r.clone().next() == Some(name));
    let mut row = rows.next().context("missing service identity")?;
    let uid = row.nth(2).context("missing uid")?.parse()?;
    let gid = row.next().context("missing gid")?.parse()?;
    ensure!(
        rows.next().is_none() && [uid, gid].iter().all(|v| (1..65534).contains(v)),
        "invalid system identity"
    );
    Ok((uid, gid))
}

fn tools(e: &Enrollment, root: &Path, agent: Owner, unpack: Owner, create: bool) -> Result<()> {
    let base = root.join("tools");
    let dirs = [
        "agent",
        "launcher",
        "seccomp",
        "seccomp/lib",
        "nvat",
        "nvat/usr",
        "nvat/usr/bin",
        "nvat/usr/lib",
        "nvat/usr/lib/x86_64-linux-gnu",
    ];
    for d in dirs {
        directory(&base.join(d), ROOT, 0o755, create)?;
    }

    // Always compare both copies with the signed pin, even on re-entry.
    // The registration input cannot authorize an executable absent from this OS.
    for (name, source) in TOOLS {
        let dst = if name == NVAT {
            base.join(name).with_file_name("libnvat.so.2.1.0")
        } else {
            base.join(name)
        };
        let (mode, group) = match name {
            "agent/actr" => (0o750, agent.1),
            "launcher/actr" => (0o700, 0),
            "nahwa-collector" => (0o750, unpack.1),
            NVAT | "seccomp/lib/libseccomp.so.2" => (0o644, 0),
            _ => (0o755, 0),
        };
        let pin = &e.tools[name];
        let source = regular(Path::new(source), 512 << 20)?;
        let md = source.metadata()?;
        let volume = if name == "actr" {
            "/opt/actr/runtime"
        } else {
            "/"
        };
        ensure!(
            md.uid() == 0
                && md.mode() & 0o6022 == 0
                && md.dev() == fs::metadata(volume)?.dev()
                && md.dev() != base.metadata()?.dev(),
            "invalid OS component"
        );
        if create && !exists(&dst)? {
            publish(&dst, &source, mode, group, Some(pin))?;
        }
        let mut installed = regular(&dst, 512 << 20)?;
        ensure!(
            metadata(&installed.metadata()?, (0, group), mode),
            "wrong installed program permissions"
        );
        check_pair(source, &mut installed, pin)?;
    }
    let link = base.join(NVAT);
    let library_dir = link.parent().context("missing collector library path")?;
    if create && !exists(&link)? {
        symlink("libnvat.so.2.1.0", &link)?;
        File::open(library_dir)?.sync_all()?;
    }
    let md = link.symlink_metadata()?;
    ensure!(
        md.uid() == 0 && md.nlink() == 1 && link.read_link()?.as_os_str() == "libnvat.so.2.1.0",
        "invalid collector library set"
    );
    let mut allowed: BTreeSet<_> = TOOLS.iter().map(|(name, _)| base.join(name)).collect();
    allowed.insert(library_dir.join("libnvat.so.2.1.0"));
    allowed.extend(dirs.iter().map(|name| base.join(name)));
    for dir in std::iter::once(base.clone()).chain(dirs.iter().map(|name| base.join(name))) {
        for child in dir.read_dir()? {
            let path = child?.path();
            if path == base.join("cdi.json") {
                // Deployment-bound CDI data is checked by the launcher.
                let md = path.symlink_metadata()?;
                ensure!(
                    md.is_file() && md.uid() == 0 && md.nlink() == 1 && md.mode() & 0o7133 == 0,
                    "invalid device description"
                );
            } else {
                ensure!(allowed.remove(&path), "unexpected host tool");
            }
        }
    }
    ensure!(allowed.is_empty(), "incomplete host tools");
    Ok(())
}

fn check_pair(mut source: File, installed: &mut File, pin: &str) -> Result<()> {
    source.rewind()?;
    check_digest(&mut source, pin)?;
    check_digest(installed, pin)
}

// The volume has already been authenticated. An interrupted mkdir can
// precede the atomic binding file, but no child can precede it.
fn unbound(root: &Path, owner: Owner) -> Result<bool> {
    if !exists(root)? {
        return Ok(true);
    }
    let md = root.symlink_metadata()?;
    ensure!(
        md.is_dir() && (metadata(&md, owner, 0o711) || metadata(&md, owner, 0o700)),
        "untrusted enrollment root"
    );
    if exists(&root.join(".enrollment"))? {
        return Ok(false);
    }
    ensure!(
        root.read_dir()?.next().is_none(),
        "unbound directory has contents"
    );
    Ok(true)
}

// Only an unpublished tree may be completed. Its initial empty directory
// is durable before the P5 pin, so a missing published tree cannot be reset.
pub(super) fn install_assignment(
    pool: &Path,
    root: &Path,
    owner: Owner,
    assignment: Assignment,
    binding: &Binding,
    populate: impl FnOnce(&Path, bool) -> Result<()>,
) -> Result<bool> {
    use rustix::fs::{RenameFlags, renameat_with};
    let data = root.parent().context("missing volume")?;
    let pending = root.with_extension("installing");
    let leases = data.join("nahwa-device-leases");
    let id = &assignment.placement_sha256;
    ensure!(
        binding.service_id == assignment.service_id,
        "unrelated boot"
    );
    let placement = binding.placement_digest()?;
    match Assignment::load(pool, owner)? {
        Some(saved) => ensure!(saved == assignment, "different pinned assignment"),
        None => {
            ensure!(
                !exists(root)? && unbound(&pending, owner)?,
                "unrecognized workload tree"
            );
            if !exists(&leases)? {
                // Only a new volume can start with no GPU fence history.
                for entry in data.read_dir()? {
                    let entry = entry?;
                    ensure!(
                        entry.path() == pending
                            || !entry.file_name().as_encoded_bytes().starts_with(b"nahwa-"),
                        "missing prior device fences"
                    );
                }
                prepare_dir(&leases, owner, 0o700, true, owner)?;
            }
            directory(&leases, owner, 0o700, false)?;
            prepare_dir(&pending, owner, 0o711, true, owner)?;
            assignment.pin(pool, owner)?;
        }
    }
    directory(&leases, owner, 0o700, false)?;
    let staging = exists(&pending)?;
    ensure!(
        staging != exists(root)?,
        "missing or ambiguous workload tree"
    );
    let dir = if staging { pending.as_path() } else { root };
    directory(dir, owner, 0o711, false)?;
    let empty = unbound(dir, owner)?;
    ensure!(staging || !empty, "missing enrollment");
    exact_owned(&dir.join(".enrollment"), id, 0o600, owner, empty)?;
    let seal = dir.join(".prepared");
    let create = staging && !exists(&seal)?;
    if !create {
        exact_owned(&seal, id, 0o600, owner, false)?;
    }
    let control = dir.join("control");
    if staging {
        check_staging(dir, owner, create)?;
    }
    populate(dir, create)?;
    if create {
        exact_owned(&seal, id, 0o600, owner, true)?;
    }
    let boot = control.join("boot-binding.json");
    let refresh = if exists(&boot)? {
        let prior: Binding = serde_json::from_slice(&read(&boot, owner, 0o600, 8192)?)?;
        ensure!(
            prior.placement_digest()? == placement,
            "different stored service placement"
        );
        prior != *binding
    } else {
        ensure!(staging, "missing sealed boot binding");
        exact_owned(&boot, &serde_json::to_vec(binding)?, 0o600, owner, true)?;
        false
    };
    if staging {
        let parent = File::open(data)?;
        renameat_with(
            &parent,
            pending.file_name().context("invalid staging path")?,
            &parent,
            root.file_name().context("invalid workload path")?,
            RenameFlags::NOREPLACE,
        )?;
        parent.sync_all()?;
    }
    Ok(refresh)
}

// Before first publication there can be no runtime or agent-generated files.
// The installer independently checks owners, contents and pinned tool digests.
fn check_staging(root: &Path, owner: Owner, create: bool) -> Result<()> {
    for entry in root.read_dir()? {
        let name = entry?.file_name();
        ensure!(
            matches!(
                name.to_str(),
                Some(
                    ".enrollment"
                        | ".prepared"
                        | "control"
                        | "home"
                        | "server-tmp"
                        | "logs"
                        | "spool"
                        | "tools"
                        | "actor-state"
                        | "agent"
                )
            ),
            "unknown staged workload file"
        );
    }
    let control = root.join("control");
    if exists(&control)? {
        directory(&control, owner, 0o700, false)?;
        for entry in control.read_dir()? {
            let name = entry?.file_name();
            ensure!(
                matches!(
                    name.to_str(),
                    Some("accounts.json" | "service.id" | "service-client")
                ) || (!create && name == "boot-binding.json"),
                "unexpected staged control file"
            );
        }
    }
    Ok(())
}

// Local storage is already mounted and ASP has confirmed the current boot.
pub(super) fn prepare_workload(e: &Enrollment, root: &Path, create: bool) -> Result<()> {
    e.validate()?;
    ensure!(
        !e.service.is_nil() && e.storage_bytes > 0 && e.invitation.is_none(),
        "invalid workload enrollment"
    );
    let agent = identity("asp-agent")?;
    let hyper = identity("asp-service")?;
    let guest = identity("asp-sandbox")?;
    let unpack = identity("asp-launcher")?;
    let owners = [agent, hyper, guest, unpack];
    ensure!(
        owners
            .map(|u| u.0)
            .into_iter()
            .collect::<BTreeSet<_>>()
            .len()
            == 4
            && owners
                .map(|u| u.1)
                .into_iter()
                .collect::<BTreeSet<_>>()
                .len()
                == 4,
        "service identities overlap"
    );

    for d in [
        "control",
        "control/service-client",
        "home",
        "server-tmp",
        "logs",
        "spool",
    ] {
        directory(&root.join(d), ROOT, 0o700, create)?;
    }
    directory(&root.join("tools"), ROOT, 0o755, create)?;
    directory(&root.join("actor-state"), hyper, 0o700, create)?;
    let ids = serde_json::to_vec(&serde_json::json!({
        "guest_uid":guest.0,"guest_gid":guest.1,
        "hyper_uid":hyper.0,"hyper_gid":hyper.1,
        "unpack_uid":unpack.0,"unpack_gid":unpack.1,
    }))?;
    exact(&root.join("control/accounts.json"), &ids, 0o600, 0, create)?;
    exact(
        &root.join("control/service.id"),
        e.service.to_string().as_bytes(),
        0o600,
        0,
        create,
    )?;
    directory(&root.join("agent"), ROOT, 0o711, create)?;
    // Only large package downloads and OCI scratch use the service volume.
    directory(&root.join("agent/work"), agent, 0o700, create)?;
    if root.extension().is_some_and(|ext| ext == "installing") {
        for subdir in [
            "home",
            "server-tmp",
            "logs",
            "spool",
            "actor-state",
            "agent/work",
            "control/service-client",
        ] {
            ensure!(
                root.join(subdir).read_dir()?.next().is_none(),
                "unexpected staged data"
            );
        }
        for entry in root.join("agent").read_dir()? {
            ensure!(
                entry?.file_name() == "work",
                "unexpected staged Agent state"
            );
        }
    }
    tools(e, root, agent, unpack, create)
}

fn agent_files(e: &Enrollment, root: &Path, agent: Owner, create: bool) -> Result<()> {
    directory(&root.join("agent/state"), agent, 0o700, create)?;
    for (name, bytes) in [
        ("agent/provider", e.provider.as_bytes().to_vec()),
        ("agent/asp-ca.pem", e.ca_pem.as_bytes().to_vec()),
    ] {
        let (mode, gid) = if name.starts_with("agent/") {
            (0o640, agent.1)
        } else {
            (0o600, 0)
        };
        exact(&root.join(name), &bytes, mode, gid, create)?;
    }
    for name in ["agent/package-origin", "agent/package-ca.pem"] {
        ensure!(!exists(&root.join(name))?, "unapproved package source");
    }
    Ok(())
}

fn require_saved_identity(root: &Path) -> Result<()> {
    for name in [
        ".prepared",
        "control/pool.id",
        "control/agent-ca.pem",
        "control/agent-spki.sha256",
        "agent/state/agent-key.pem",
        "agent/state/agent-enrollment.json",
    ] {
        ensure!(
            exists(&root.join(name))?,
            "missing identity for pool reauthentication"
        );
    }
    Ok(())
}

// This path never probes the service volume. The only host component it
// launches comes directly from the verified operating system.
pub(super) fn pool(e: &Enrollment, initialize: bool) -> Result<File> {
    let root = Path::new(POOL);
    let agent = identity("asp-agent")?;
    let mut binary = regular(Path::new(AGENT_BIN), 512 << 20)?;
    let md = binary.metadata()?;
    ensure!(
        metadata(&md, (0, agent.1), 0o750) && md.dev() == fs::metadata("/")?.dev(),
        "unexpected enrollment agent"
    );
    check_digest(&mut binary, &e.tools["agent/actr"])?;
    let fresh = unbound(root, ROOT)?;
    ensure!(
        !fresh || (initialize && e.invitation.is_some()),
        "missing persistent enrollment"
    );
    directory(root, ROOT, 0o711, fresh)?;
    let lock = File::open(root)?;
    lock.try_lock().context("registration busy")?;
    let identity = e.binding()?;
    exact(&root.join(".enrollment"), &identity, 0o600, 0, fresh)?;
    let seal = root.join(".prepared");
    let create = initialize && e.invitation.is_some() && !exists(&seal)?;
    if e.invitation.is_none() {
        require_saved_identity(root)?;
    }
    directory(&root.join("control"), ROOT, 0o700, create)?;
    directory(&root.join("agent"), ROOT, 0o711, create)?;
    for forbidden in [
        "tools",
        "agent/control.sock",
        "agent/oci.toml",
        "control/service.id",
    ] {
        ensure!(
            !exists(&root.join(forbidden))?,
            "unexpected deployment state"
        );
    }
    agent_files(e, root, agent, create)?;
    exact(&seal, &identity, 0o600, 0, create)?;
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_needs_the_complete_saved_identity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(require_saved_identity(dir.path()).is_err());
        for name in [
            ".prepared",
            "control/pool.id",
            "control/agent-ca.pem",
            "control/agent-spki.sha256",
            "agent/state/agent-key.pem",
            "agent/state/agent-enrollment.json",
        ] {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap())?;
            assert!(require_saved_identity(dir.path()).is_err());
            fs::write(path, b"fixture")?;
        }
        require_saved_identity(dir.path())
    }

    #[test]
    fn promotion_rejects_registration_invitations_and_zero_storage_before_io() -> Result<()> {
        let mut e = super::super::tests::enrollment();
        assert!(prepare_workload(&e, &e.root(), false).is_err());
        e.invitation = None;
        e.service = Uuid::from_u128(1);
        assert!(prepare_workload(&e, &e.root(), false).is_err());
        Ok(())
    }

    #[test]
    fn only_the_empty_directory_before_binding_can_resume() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?.join("service");
        let md = temp.path().metadata()?;
        let owner = (md.uid(), md.gid());
        assert!(unbound(&root, owner)?);
        fs::create_dir(&root)?;
        for mode in [0o700, 0o711] {
            fs::set_permissions(&root, fs::Permissions::from_mode(mode))?;
            assert!(unbound(&root, owner)?);
            assert!(unbound(&root, (owner.0, owner.1 ^ 1)).is_err());
            prepare_dir(&root, owner, 0o711, true, owner)?;
            assert_eq!(root.metadata()?.mode() & 0o7777, 0o711);
        }
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
        assert!(unbound(&root, owner).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o711))?;
        fs::write(root.join(".other"), b"saved")?;
        assert!(unbound(&root, owner).is_err());
        assert_eq!(fs::read(root.join(".other"))?, b"saved");
        symlink(&root, temp.path().join("alias"))?;
        assert!(unbound(&temp.path().join("alias"), owner).is_err());
        Ok(())
    }

    #[test]
    fn incomplete_directories_do_not_relax_reentry_checks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let md = root.metadata()?;
        let owner = (md.uid(), md.gid());
        let path = root.join("tools");
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        assert!(prepare_dir(&path, owner, 0o755, false, owner).is_err());
        fs::write(path.join("unexpected"), b"saved")?;
        assert!(prepare_dir(&path, owner, 0o755, true, owner).is_err());
        assert_eq!(path.metadata()?.mode() & 0o7777, 0o700);
        assert_eq!(fs::read(path.join("unexpected"))?, b"saved");
        let target = root.join("state");
        prepare_dir(&target, owner, 0o755, true, owner)?;
        prepare_dir(&target, owner, 0o755, false, owner)?;
        symlink(&target, root.join("redirect"))?;
        assert!(prepare_dir(&root.join("redirect"), owner, 0o755, true, owner).is_err());
        Ok(())
    }

    #[test]
    fn publish_is_atomic_and_never_replaces_existing_content() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let target = dir.join(".enrollment");
        let group = dir.metadata()?.gid();
        let bytes = b"binding";
        let pin = hex::encode(Sha256::digest(bytes));
        assert!(publish(&target, b"wrong".as_slice(), 0o600, group, Some(&pin)).is_err());
        assert!(dir.read_dir()?.next().is_none());
        publish(&target, bytes.as_slice(), 0o600, group, Some(&pin))?;
        assert!(publish(&target, b"different".as_slice(), 0o600, group, None).is_err());
        assert_eq!(fs::read(&target)?, bytes);
        assert_eq!(target.metadata()?.nlink(), 1);
        assert_eq!(dir.read_dir()?.count(), 1);
        Ok(())
    }

    #[test]
    fn owned_identity_file_does_not_replace_or_repair_existing_content() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let md = dir.metadata()?;
        let owner = (md.uid(), md.gid());
        let path = dir.join("agent-key.pem");
        exact_owned(&path, b"credential", 0o600, owner, true)?;
        exact_owned(&path, b"credential", 0o600, owner, true)?;
        assert!(exact_owned(&path, b"replacement", 0o600, owner, true).is_err());
        assert_eq!(read(&path, owner, 0o600, 64)?, b"credential");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
        assert!(exact_owned(&path, b"credential", 0o600, owner, true).is_err());
        assert_eq!(path.metadata()?.mode() & 0o777, 0o640);
        Ok(())
    }

    #[test]
    fn a_valid_new_pin_cannot_replace_the_embedded_executable() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let os = temp.path().join("os");
        let installed = temp.path().join("installed");
        let approved = hex::encode(Sha256::digest(b"embedded"));
        let replacement = hex::encode(Sha256::digest(b"external"));
        let check = |pin: &str| check_pair(File::open(&os)?, &mut File::open(&installed)?, pin);
        fs::write(&os, b"embedded")?;
        fs::write(&installed, b"embedded")?;
        check(&approved)?;
        fs::write(&installed, b"external")?;
        assert!(check(&approved).is_err());
        assert!(check(&replacement).is_err());
        assert_eq!(fs::read(&installed)?, b"external");
        Ok(())
    }
}
