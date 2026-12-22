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
    if create && !exists(path)? {
        publish(path, data, mode, group, None)?;
    }
    ensure!(
        read(path, (0, group), mode, data.len() as u64)? == data,
        "installed data differs from authorized enrollment"
    );
    Ok(())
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

#[cfg(target_os = "linux")]
pub(super) fn refresh_tools(e: &Enrollment) -> Result<()> {
    let root = e.root();
    let base = root.join("tools");
    let backup = root.join(format!("tools-before-{}", crate::boot::root_hash()?));
    if !exists(&backup)? {
        directory(&base, ROOT, 0o755, false)?;
        fs::rename(&base, &backup)?;
        File::open(&root)?.sync_all()?;
    }
    directory(&backup, ROOT, 0o755, false)?;
    directory(&base, ROOT, 0o755, true)?;
    tools(e, identity("asp-agent")?, identity("asp-launcher")?, true)?;
    let cdi = read(&backup.join("cdi.json"), ROOT, 0o600, 65536)?;
    exact(&base.join("cdi.json"), &cdi, 0o600, 0, true)
}

fn tools(e: &Enrollment, agent: Owner, unpack: Owner, create: bool) -> Result<()> {
    let root = e.root();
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
    // A new seed alone cannot authorize an executable absent from this OS.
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
// precede the atomic binding file, but no child or lease can precede it.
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

fn check_initial_leases(leases: &Path, verified_external_leases: bool) -> Result<()> {
    ensure!(
        exists(leases)? == verified_external_leases,
        "first enrollment lease directory differs from the approved volume layout"
    );
    Ok(())
}

pub(super) fn materialize(
    e: &Enrollment,
    initialize: bool,
    verified_external_leases: bool,
) -> Result<()> {
    materialize_inner(e, initialize, verified_external_leases, false)
}

// This creates only the fixed Service root after the caller has authorized
// the actual volume. It does not move credentials, start the Agent, or seal
// an enrollment. Promotion must validate the complete identity first.
pub(super) fn prepare_promotion(e: &Enrollment, verified_external_leases: bool) -> Result<()> {
    e.validate()?;
    ensure!(
        e.invitation.is_none()
            && (e.registration_profile.is_none() || e.fresh_asp)
            && !e.service.is_nil()
            && e.storage_bytes > 0,
        "invalid promotion enrollment"
    );
    materialize_inner(e, true, verified_external_leases, true)
}

fn materialize_inner(
    e: &Enrollment,
    initialize: bool,
    verified_external_leases: bool,
    promotion: bool,
) -> Result<()> {
    let root = e.root();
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

    let leases = Path::new("/data/nahwa-device-leases");
    let fresh = unbound(&root, ROOT)?;
    if fresh {
        ensure!(
            initialize && (e.invitation.is_some() || promotion),
            "missing first enrollment"
        );
        check_initial_leases(leases, verified_external_leases)?;
    }
    directory(&root, ROOT, 0o711, fresh)?;
    let identity = e.binding()?;
    exact(&root.join(".enrollment"), &identity, 0o600, 0, fresh)?;
    let seal = root.join(".prepared");
    let create = initialize && (e.invitation.is_some() || promotion) && !exists(&seal)?;
    // The signed whole-device mount already pinned the host lease inode.
    // Keep it intact, including durable generations and quarantine state.
    directory(leases, ROOT, 0o700, create && !verified_external_leases)?;
    for d in [
        "control",
        "control/release",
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
        "operator":e.operator,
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
    exact(
        &root.join("agent/oci.toml"),
        e.oci().as_bytes(),
        0o640,
        agent.1,
        create,
    )?;
    tools(e, agent, unpack, create)?;
    agent_files(e, &root, agent, create, !promotion || !create)?;
    if promotion && create {
        Ok(())
    } else {
        exact(&seal, &identity, 0o600, 0, create)
    }
}

fn agent_files(
    e: &Enrollment,
    root: &Path,
    agent: Owner,
    create: bool,
    verify_credentials: bool,
) -> Result<()> {
    directory(&root.join("agent/state"), agent, 0o700, create)?;
    for (name, bytes) in [
        ("agent/provider", e.provider.as_bytes().to_vec()),
        ("agent/asp-ca.pem", e.ca_pem.as_bytes().to_vec()),
        (
            "control/agent-ca.pem",
            e.agent_ca_pem
                .as_ref()
                .unwrap_or(&e.ca_pem)
                .as_bytes()
                .to_vec(),
        ),
        ("agent/config.toml", e.config(root).into_bytes()),
    ] {
        let (mode, gid) = if name.starts_with("agent/") {
            (0o640, agent.1)
        } else {
            (0o600, 0)
        };
        exact(&root.join(name), &bytes, mode, gid, create)?;
    }
    for (name, value) in [
        ("agent/package-origin", &e.package_origin),
        ("agent/package-ca.pem", &e.package_ca_pem),
    ] {
        let path = root.join(name);
        if root != Path::new(LIMITED)
            && let Some(value) = value
        {
            exact(&path, value.as_bytes(), 0o640, agent.1, create)?;
        } else {
            ensure!(!exists(&path)?, "unapproved package source");
        }
    }
    if verify_credentials {
        agent::credentials(root, agent, e.invitation.is_some())?;
    }
    Ok(())
}

// This path never probes the service volume. The only host component it
// launches comes directly from the verified operating system.
pub(super) fn limited(e: &Enrollment, initialize: bool) -> Result<File> {
    let root = Path::new(LIMITED);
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
        "missing temporary enrollment"
    );
    directory(root, ROOT, 0o711, fresh)?;
    let lock = File::open(root)?;
    lock.try_lock().context("registration busy")?;
    let identity = e.binding()?;
    exact(&root.join(".enrollment"), &identity, 0o600, 0, fresh)?;
    let seal = root.join(".prepared");
    let create = initialize && e.invitation.is_some() && !exists(&seal)?;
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
    agent_files(e, root, agent, create, true)?;
    exact(&seal, &identity, 0o600, 0, create)?;
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promotion_rejects_registration_invitations_and_zero_storage_before_io() -> Result<()> {
        let tools: BTreeMap<String, String> = TOOLS
            .iter()
            .enumerate()
            .map(|(index, (name, _))| (name.to_string(), format!("{:064x}", index + 1)))
            .collect();
        let mut enrollment: Enrollment = serde_json::from_value(serde_json::json!({
            "service": Uuid::from_u128(1).to_string(),
            "operator": hex::encode(
                ed25519_dalek::SigningKey::from_bytes(&[7; 32])
                    .verifying_key()
                    .to_bytes()
            ),
            "invitation": "ab".repeat(32),
            "provider": "pool.example",
            "port": 8443,
            "ca_pem": "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n",
            "agent_ca_pem": null,
            "cpu_millis": 1,
            "memory_bytes": 1,
            "storage_bytes": 1,
            "tools": tools
        }))?;
        assert_eq!(
            prepare_promotion(&enrollment, false)
                .unwrap_err()
                .to_string(),
            "invalid promotion enrollment"
        );
        enrollment.invitation = None;
        enrollment.storage_bytes = 0;
        assert_eq!(
            prepare_promotion(&enrollment, false)
                .unwrap_err()
                .to_string(),
            "invalid promotion enrollment"
        );
        Ok(())
    }

    #[test]
    fn first_enrollment_preserves_only_the_authorized_external_lease_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let leases = temp.path().join("leases");
        check_initial_leases(&leases, false)?;
        assert!(check_initial_leases(&leases, true).is_err());
        fs::create_dir(&leases)?;
        let previous = leases.join("generation");
        fs::write(&previous, b"preserve generation")?;
        check_initial_leases(&leases, true)?;
        assert!(check_initial_leases(&leases, false).is_err());
        assert_eq!(fs::read(&previous)?, b"preserve generation");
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
