//! Serve only verified byte ranges. The model directory is hidden until
//! admission. Fencing rejects new reads; stop the entire Guest cgroup before
//! unmounting, since a process may already hold memory-mapped pages.
mod state;
#[cfg(test)]
mod tests;

use actr_pack::oci::resources::ResourceView;
use actr_protocol::verifier::now_ms;
use anyhow::{Context, Result, ensure};
use fuser::{
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry, ReplyOpen,
    Request, Session, SessionACL,
};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use state::{Gate, Node, ROOT};
use std::{
    collections::BTreeMap,
    ffi::{CString, OsStr},
    fs::{self, File, OpenOptions},
    future::Future,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::{Duration, Instant, UNIX_EPOCH},
};

type Tree = BTreeMap<u64, Node<ResourceView>>;
type FsResult<T> = Result<T, i32>;

async fn before_admission_deadline<T>(
    end: Instant,
    action: impl Future<Output = Result<T>>,
) -> Result<T> {
    ensure!(Instant::now() < end, "runtime admission expired");
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(end), action)
        .await
        .context("runtime admission expired")?;
    // A synchronous check inside the future may return without yielding.
    ensure!(Instant::now() < end, "runtime admission expired");
    result
}

struct Model {
    tree: Tree,
    uid: u32,
    gid: u32,
    access: Mutex<Gate>,
}

impl Model {
    fn gate(&self) -> MutexGuard<'_, Gate> {
        self.access.lock().unwrap_or_else(|e| {
            let mut guard = e.into_inner();
            *guard = Gate::Fenced;
            guard
        })
    }

    fn current(&self) -> bool {
        self.gate().visible(now_ms(), Instant::now())
    }

    fn checked(&self, uid: u32, ino: u64) -> FsResult<&Node<ResourceView>> {
        if uid != 0 && uid != self.uid {
            return Err(libc::EACCES);
        }
        if ino != ROOT && !self.current() {
            return Err(libc::ENOENT);
        }
        self.tree.get(&ino).ok_or(libc::ENOENT)
    }

    fn attr(&self, uid: u32, ino: u64) -> FsResult<FileAttr> {
        let node = self.checked(uid, ino)?;
        let (kind, perm, size, nlink) = if let Some(resource) = &node.file {
            (FileType::RegularFile, 0o440, resource.len(), 1)
        } else {
            (
                FileType::Directory,
                if ino == ROOT { 0o750 } else { 0o550 },
                0,
                2,
            )
        };
        Ok(FileAttr {
            ino,
            size,
            kind,
            perm,
            nlink,
            blocks: size.div_ceil(512),
            atime: UNIX_EPOCH,
            mtime: UNIX_EPOCH,
            ctime: UNIX_EPOCH,
            crtime: UNIX_EPOCH,
            uid: 0,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn open(&self, uid: u32, ino: u64, flags: i32, dir: bool, reply: ReplyOpen) {
        match self.checked(uid, ino) {
            Err(err) => reply.error(err),
            Ok(_)
                if flags & (libc::O_ACCMODE | libc::O_APPEND | libc::O_TRUNC | libc::O_CREAT)
                    != libc::O_RDONLY =>
            {
                reply.error(libc::EROFS)
            }
            Ok(n) if n.file.is_some() == dir => {
                reply.error(if dir { libc::ENOTDIR } else { libc::EISDIR })
            }
            // Do not request direct I/O. Weight loaders require read-only mmap.
            Ok(_) => reply.opened(ino, 0),
        }
    }

    fn validate(&self) -> Result<()> {
        for node in self.tree.values() {
            if let Some(file) = &node.file {
                // Even an empty read checks the pinned archive descriptor.
                ensure!(file.read_at(&mut [], 0)? == 0, "invalid archive resource");
            }
        }
        let mut gate = self.gate();
        ensure!(
            matches!(*gate, Gate::Hidden) || gate.visible(now_ms(), Instant::now()),
            "model fenced or expired"
        );
        Ok(())
    }
}

struct ModelFs(Arc<Model>);

impl Filesystem for ModelFs {
    fn lookup(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let attr = self.0.checked(req.uid(), parent).and_then(|dir| {
            let ino = name
                .to_str()
                .and_then(|n| dir.entries.get(n))
                .ok_or(libc::ENOENT)?;
            self.0.attr(req.uid(), *ino)
        });
        match attr {
            Ok(attr) => reply.entry(&Duration::ZERO, &attr, 1),
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&mut self, req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        match self.0.attr(req.uid(), ino) {
            Ok(attr) => reply.attr(&Duration::ZERO, &attr),
            Err(e) => reply.error(e),
        }
    }

    fn open(&mut self, req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        self.0.open(req.uid(), ino, flags, false, reply);
    }

    fn opendir(&mut self, req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        self.0.open(req.uid(), ino, flags, true, reply);
    }

    fn readdir(
        &mut self,
        req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if fh != ino || offset < 0 {
            return reply.error(libc::EINVAL);
        }
        let dir = match self.0.checked(req.uid(), ino) {
            Ok(n) if n.file.is_none() => n,
            Ok(_) => return reply.error(libc::ENOTDIR),
            Err(e) => return reply.error(e),
        };
        let head = [(".", ino), ("..", dir.parent)];
        let entries = dir
            .entries
            .iter()
            .map(|(name, child)| (name.as_str(), *child));
        for (pos, (name, child)) in head
            .into_iter()
            .chain(entries)
            .enumerate()
            .skip(offset as usize)
        {
            match self.0.attr(req.uid(), child) {
                Ok(attr) => {
                    if reply.add(child, (pos + 1) as i64, attr.kind, name) {
                        break;
                    }
                }
                Err(libc::ENOENT) if ino == ROOT => break,
                Err(e) => return reply.error(e),
            }
        }
        reply.ok();
    }

    fn read(
        &mut self,
        req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _owner: Option<u64>,
        reply: ReplyData,
    ) {
        if ino != fh {
            return reply.error(libc::EBADF);
        }
        let resource = match self.0.checked(req.uid(), ino) {
            Ok(n) => match n.file.as_ref() {
                Some(v) => v,
                None => return reply.error(libc::EISDIR),
            },
            Err(e) => return reply.error(e),
        };
        let Some((start, n)) = state::range(resource.len(), offset, size) else {
            return reply.error(libc::EINVAL);
        };
        let mut bytes = vec![0; n];
        let read = resource.read_at(&mut bytes, start);
        // Serialize publication of this reply against fence, not disk I/O.
        let mut gate = self.0.gate();
        if !matches!(read,Ok(actual) if actual==n) {
            *gate = Gate::Fenced;
            return reply.error(libc::EIO);
        }
        if !gate.visible(now_ms(), Instant::now()) {
            return reply.error(libc::EACCES);
        }
        reply.data(&bytes);
    }

    fn destroy(&mut self) {
        *self.0.gate() = Gate::Fenced;
    }
}

fn directory(path: &Path, gid: u32) -> Result<(u64, u64)> {
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_dir() && md.uid() == 0 && md.gid() == gid && md.mode() & 0o7777 == 0o750,
        "unexpected volume directory"
    );
    Ok((md.dev(), md.ino()))
}

fn mount_id(raw: &str, path: &str) -> Result<Option<u64>> {
    let mut id = None;
    for line in raw.lines() {
        let mut fields = line.split_ascii_whitespace();
        let number = fields.next().context("no mount id")?;
        let origin = fields.nth(2).context("no mount root")?;
        let target = fields.next().context("no mount path")?;
        ensure!(
            !target
                .strip_prefix(path)
                .is_some_and(|s| s.starts_with('/')),
            "shadowed model mount"
        );
        if target != path {
            continue;
        }
        let flags = fields.next().context("no mount flags")?;
        let has = |opt| flags.split(',').any(|f| f == opt);
        ensure!(
            id.is_none()
                && origin == "/"
                && has("ro")
                && !has("rw")
                && has("nosuid")
                && has("noexec")
                && has("nodev")
                && fields.any(|field| field == "-")
                && fields.next() == Some("fuse")
                && fields.next() == Some("model-view"),
            "untrusted model mount"
        );
        let opts = fields.next().context("missing FUSE options")?;
        for opt in [
            "user_id=0",
            "group_id=0",
            "default_permissions",
            "allow_other",
        ] {
            ensure!(
                opts.split(',').any(|item| item == opt),
                "invalid FUSE permissions"
            );
        }
        id = Some(number.parse()?);
    }
    Ok(id)
}

fn mounted(path: &Path) -> Result<Option<u64>> {
    let mut raw = String::new();
    const LIMIT: u64 = 8 << 20;
    File::open("/proc/self/mountinfo")?
        .take(LIMIT + 1)
        .read_to_string(&mut raw)?;
    ensure!(raw.len() as u64 <= LIMIT, "oversized mount table");
    mount_id(&raw, path.to_str().context("invalid volume path")?)
}

/// The launcher owns the mount and thread, never a process inside the Guest.
pub(crate) struct Volume {
    path: PathBuf,
    original: (u64, u64),
    id: u64,
    model: Arc<Model>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Volume {
    pub(crate) fn mount(
        path: &Path,
        files: BTreeMap<String, ResourceView>,
        uid: u32,
        gid: u32,
    ) -> Result<Self> {
        Self::mount_tree(path, state::index(files)?, uid, gid)
    }

    fn mount_tree(path: &Path, tree: Tree, uid: u32, gid: u32) -> Result<Self> {
        ensure!(
            rustix::process::geteuid().is_root()
                && (1..u32::MAX).contains(&uid)
                && (1..u32::MAX).contains(&gid)
                && path.is_absolute()
                && path
                    .parent()
                    .is_some_and(|parent| parent.parent().is_some())
                && path.canonicalize()? == path
                && path
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"._/-".contains(c)),
            "invalid model mount target"
        );
        for ancestor in path.ancestors() {
            let md = ancestor.symlink_metadata()?;
            ensure!(
                md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
                "untrusted volume path"
            );
        }
        let original = directory(path, gid)?;
        ensure!(
            mounted(path)?.is_none() && fs::read_dir(path)?.next().is_none(),
            "occupied volume"
        );
        let model = Arc::new(Model {
            tree,
            uid,
            gid,
            access: Mutex::new(Gate::Hidden),
        });
        model.validate()?;
        let fd = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open("/dev/fuse")?;
        let md = fd.metadata()?;
        ensure!(
            md.file_type().is_char_device()
                && md.uid() == 0
                && (rustix::fs::major(md.rdev()), rustix::fs::minor(md.rdev())) == (10, 229),
            "unexpected FUSE device"
        );
        let options = CString::new(format!(
            "fd={},rootmode=40750,user_id=0,group_id=0,default_permissions,allow_other",
            fd.as_raw_fd()
        ))?;
        let flags =
            MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        // Use only the already-open kernel device. Do not invoke a privileged mount helper.
        mount("model-view", path, "fuse", flags, options.as_c_str())?;
        let started = (|| -> Result<_> {
            let id = mounted(path)?.context("missing model view")?;
            let mut session = Session::from_fd(ModelFs(model.clone()), fd.into(), SessionACL::All);
            let worker = thread::Builder::new()
                .name("model-view".into())
                .spawn(move || session.run())?;
            Ok((id, worker))
        })();
        let (id, worker) = match started {
            Ok(pair) => pair,
            Err(e) => {
                unmount(path, UnmountFlags::NOFOLLOW).context("failed to unwind model mount")?;
                return Err(e);
            }
        };
        let result = Self {
            path: path.into(),
            original,
            id,
            model,
            worker: Some(worker),
        };
        result.check()?;
        ensure!(
            directory(path, gid)?.0 != original.0,
            "FUSE filesystem not active"
        );
        Ok(result)
    }

    pub(crate) fn check(&self) -> Result<()> {
        let state = (|| -> Result<()> {
            ensure!(
                self.worker.as_ref().is_some_and(|w| !w.is_finished())
                    && mounted(&self.path)? == Some(self.id),
                "model view offline"
            );
            self.model.validate()
        })();
        state.inspect_err(|_| self.fence())
    }

    pub(crate) fn authorize(&self, until_ms: u64) -> Result<()> {
        self.check()?;
        self.model
            .gate()
            .authorize(until_ms, now_ms(), Instant::now())
    }

    pub(crate) async fn while_authorized<T>(
        &self,
        action: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let end = {
            let mut gate = self.model.gate();
            ensure!(
                gate.visible(now_ms(), Instant::now()),
                "runtime admission expired"
            );
            match *gate {
                Gate::Admitted { end, .. } => end,
                _ => anyhow::bail!("runtime admission expired"),
            }
        };
        let result = before_admission_deadline(end, action).await?;
        ensure!(self.model.current(), "runtime admission expired");
        Ok(result)
    }

    pub(crate) fn fence(&self) {
        *self.model.gate() = Gate::Fenced;
    }

    fn close(&mut self) -> Result<()> {
        self.fence();
        if self.worker.is_none() {
            return Ok(());
        }
        ensure!(
            mounted(&self.path)? == Some(self.id),
            "model mount replaced"
        );
        unmount(&self.path, UnmountFlags::NOFOLLOW)?;
        let worker = self.worker.take().context("model worker absent")?;
        let start = Instant::now();
        while !worker.is_finished() {
            ensure!(
                start.elapsed() < Duration::from_secs(5),
                "model view still referenced"
            );
            thread::sleep(Duration::from_millis(10));
        }
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("model worker aborted"))??;
        ensure!(
            mounted(&self.path)?.is_none()
                && directory(&self.path, self.model.gid)? == self.original,
            "unexpected volume after unmount"
        );
        Ok(())
    }

    pub(crate) fn unmount(mut self) -> Result<()> {
        self.close()
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
