//! Stream a signed public model into one private, independently owned tree.
//! The caller must hold the deployment lease and supply a current admission check.

use anyhow::{Context, Result, ensure};
use rustix::fs::{self, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{File, Metadata, Permissions},
    io::{Read, Seek, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

// The container enforces its independent entry and metadata budgets.
const MAX_FILES: usize = 1024;
const MAX_INDEX: usize = 1024 * 1024;
const CHUNK: usize = 1024 * 1024;
const MAX_BYTES: u64 = 512 << 30;

fn valid_name(s: &str) -> bool {
    s.len() < 4096
        && s.split('/').count() <= 32
        && s.split('/').all(|part| {
            (1..=255).contains(&part.len())
                && !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || b"_.+-".contains(&ch))
        })
}

#[derive(Clone)]
pub struct ModelIndex {
    digest: [u8; 32],
    files: BTreeMap<String, [u8; 32]>,
    dirs: BTreeSet<String>,
}

impl ModelIndex {
    /// Use the digest from the ASP-approved deployment, never from the archive alone.
    pub fn parse(raw: &[u8], expected: [u8; 32]) -> Result<Self> {
        ensure!(
            (1..=MAX_INDEX).contains(&raw.len()) && raw.is_ascii(),
            "invalid model index"
        );
        ensure!(
            <[u8; 32]>::from(Sha256::digest(raw)) == expected,
            "model index digest mismatch"
        );
        let mut files = BTreeMap::<String, [u8; 32]>::new();
        let mut dirs = BTreeSet::new();
        for line in std::str::from_utf8(raw)?.split_inclusive('\n') {
            let (digest, name) = line
                .strip_suffix('\n')
                .and_then(|s| s.split_once("  ./"))
                .context("invalid model record")?;
            ensure!(
                valid_name(name) && files.len() < MAX_FILES,
                "invalid model path or file count"
            );
            ensure!(
                files
                    .last_key_value()
                    .is_none_or(|(p, _)| p.as_str() < name),
                "unordered or repeated model path"
            );
            ensure!(
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "noncanonical SHA-256"
            );
            let mut bytes = [0; 32];
            hex::decode_to_slice(digest, &mut bytes)?;
            for (i, _) in name.match_indices('/') {
                ensure!(
                    !files.contains_key(&name[..i]),
                    "file is a directory prefix"
                );
                dirs.insert(name[..i].to_owned());
                ensure!(dirs.len() <= MAX_FILES, "too many model directories");
            }
            files.insert(name.into(), bytes);
        }
        ensure!(!files.is_empty(), "empty model index");
        Ok(Self {
            digest: expected,
            files,
            dirs,
        })
    }

    pub fn entries(&self) -> impl ExactSizeIterator<Item = (&str, [u8; 32])> {
        self.files
            .iter()
            .map(|(name, digest)| (name.as_str(), *digest))
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Id(u64, u64);

fn id(md: &Metadata) -> Id {
    Id(md.dev(), md.ino())
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    id: Id,
    length: u64,
    mode: u32,
    change: (i64, i64),
    modified: (i64, i64),
}

fn stamp(md: &Metadata) -> Stamp {
    Stamp {
        id: id(md),
        length: md.len(),
        mode: md.mode(),
        change: (md.ctime(), md.ctime_nsec()),
        modified: (md.mtime(), md.mtime_nsec()),
    }
}

fn child(parent: &File, name: &str, dir: bool) -> Result<File> {
    let kind =
        FileType::from_raw_mode(fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode);
    ensure!(
        kind == if dir {
            FileType::Directory
        } else {
            FileType::RegularFile
        },
        "link or special model entry"
    );
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    if dir {
        flags |= OFlags::DIRECTORY;
    }
    let file = File::from(fs::openat(parent, name, flags, Mode::empty())?);
    let md = file.metadata()?;
    ensure!(
        md.is_dir() == dir && (dir || (md.is_file() && md.nlink() == 1)),
        "invalid model entry or hard link"
    );
    Ok(file)
}

fn directory(path: &Path, owner: u32) -> Result<File> {
    let absolute = std::env::current_dir()?.join(path);
    let mut dir = File::open("/")?;
    for part in absolute.components() {
        match part {
            Component::RootDir => continue,
            Component::Normal(name) => {
                dir = crate::descend(&dir, name)?;
                let md = dir.metadata()?;
                ensure!(
                    md.uid() == owner
                        || md.uid() == 0
                        || md.uid() == rustix::process::geteuid().as_raw(),
                    "untrusted path owner"
                );
                ensure!(
                    md.mode() & 0o022 == 0 || (md.uid() == 0 && md.mode() & 0o1000 != 0),
                    "unsafe directory permissions"
                );
            }
            _ => anyhow::bail!("invalid model directory"),
        }
    }
    let md = dir.metadata()?;
    ensure!(
        md.uid() == owner && md.mode() & 0o022 == 0,
        "untrusted model directory"
    );
    child(&dir, ".", true)
}

fn scan(root: &File, owner: u32, index: &ModelIndex) -> Result<BTreeMap<String, Stamp>> {
    fn visit(
        dir: &File,
        prefix: &str,
        owner: u32,
        index: &ModelIndex,
        found: &mut BTreeMap<String, Stamp>,
    ) -> Result<()> {
        let before = stamp(&dir.metadata()?);
        for entry in Dir::read_from(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_str()?;
            if matches!(name, "." | "..") {
                continue;
            }
            let rel = format!("{prefix}{name}");
            let nested = index.dirs.contains(&rel);
            ensure!(
                nested || index.files.contains_key(&rel),
                "unexpected model entry"
            );
            let handle = child(dir, name, nested)?;
            let md = handle.metadata()?;
            ensure!(
                md.uid() == owner && md.mode() & 0o022 == 0,
                "untrusted model entry"
            );
            ensure!(
                found.insert(rel.clone(), stamp(&md)).is_none(),
                "duplicate model entry"
            );
            if nested {
                visit(&handle, &format!("{rel}/"), owner, index, found)?;
            }
        }
        ensure!(
            before == stamp(&dir.metadata()?),
            "directory changed during scan"
        );
        Ok(())
    }
    let mut found = BTreeMap::new();
    visit(root, "", owner, index, &mut found)?;
    ensure!(
        found.len() == index.files.len() + index.dirs.len(),
        "missing model entry"
    );
    Ok(found)
}

fn parent_of(root: &File, rel: &str) -> Result<File> {
    let mut dir = root.try_clone()?;
    if let Some((parents, _)) = rel.rsplit_once('/') {
        for name in parents.split('/') {
            dir = child(&dir, name, true)?;
        }
    }
    Ok(dir)
}

fn leaf(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap()
}

pub struct PublishedModel {
    path: PathBuf,
    directory: File,
    index: ModelIndex,
    sealed: BTreeMap<String, Stamp>,
    bytes: u64,
}

impl PublishedModel {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn files(&self) -> usize {
        self.index.files.len()
    }
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn digest(&self) -> [u8; 32] {
        self.index.digest()
    }

    /// Revalidate the published name and inode inventory before passing a
    /// directory handle to the supervisor. Authorization is checked separately.
    pub fn verified_directory(&self) -> Result<&File> {
        let current = directory(&self.path, effective_uid())?.metadata()?;
        ensure!(
            id(&current) == id(&self.directory.metadata()?)
                && current.mode() & 0o777 == 0o555
                && scan(&self.directory, effective_uid(), &self.index)? == self.sealed,
            "published model changed"
        );
        Ok(&self.directory)
    }
}

/// The temporary wrapper stays 0700 until the verified payload is moved out.
/// Only owned inodes are removed if a read, authorization or publication fails.
pub struct ModelStage<F> {
    index: ModelIndex,
    max_bytes: u64,
    bytes: u64,
    check: F,
    private_parent: File,
    name: OsString,
    scratch: File,
    payload: File,
    moved: Option<(File, String)>,
    owned: BTreeMap<String, Stamp>,
    failed: bool,
    published: bool,
    buffer: Vec<u8>,
}

fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

impl<F: FnMut() -> Result<()>> ModelStage<F> {
    pub fn new(
        private_parent: &Path,
        index: ModelIndex,
        max_bytes: u64,
        mut check: F,
    ) -> Result<Self> {
        ensure!(
            (1..=MAX_BYTES).contains(&max_bytes),
            "invalid model byte budget"
        );
        check()?;
        let parent = directory(private_parent, effective_uid())?;
        let temp = tempfile::Builder::new()
            .prefix(".checking-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(private_parent)?;
        let name = temp
            .path()
            .file_name()
            .context("missing scratch name")?
            .to_owned();
        let scratch = child(
            &parent,
            name.to_str().context("invalid scratch name")?,
            true,
        )?;
        let md = scratch.metadata()?;
        ensure!(
            md.uid() == effective_uid()
                && md.mode() & 0o777 == 0o700
                && id(&md) == id(&temp.path().symlink_metadata()?),
            "invalid scratch directory"
        );
        fs::mkdirat(&scratch, "payload", Mode::RWXU)?;
        let payload = child(&scratch, "payload", true)?;
        let _ = temp.keep();
        let mut stage = Self {
            index,
            max_bytes,
            bytes: 0,
            check,
            private_parent: parent,
            name,
            scratch,
            payload,
            moved: None,
            owned: BTreeMap::new(),
            failed: false,
            published: false,
            buffer: vec![0; CHUNK],
        };
        for rel in &stage.index.dirs {
            let parent = parent_of(&stage.payload, rel)?;
            fs::mkdirat(&parent, leaf(rel), Mode::RWXU)?;
            let dir = child(&parent, leaf(rel), true)?;
            stage.owned.insert(rel.clone(), stamp(&dir.metadata()?));
        }
        Ok(stage)
    }

    /// The resource length comes from the signed package manifest. The reader
    /// must expose only this entry and reach EOF at its declared boundary.
    pub fn write(&mut self, name: &str, signed_size: u64, mut input: impl Read) -> Result<()> {
        ensure!(!self.failed, "staging aborted");
        self.failed = true;
        (self.check)()?;
        let expected = *self
            .index
            .files
            .get(name)
            .context("undeclared model file")?;
        ensure!(!self.owned.contains_key(name), "repeated model file");
        let total = self
            .bytes
            .checked_add(signed_size)
            .context("model size overflow")?;
        ensure!(total <= self.max_bytes, "model exceeds byte budget");
        let dir = parent_of(&self.payload, name)?;
        let mut out = File::from(fs::openat(
            &dir,
            leaf(name),
            OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        self.owned.insert(name.to_owned(), stamp(&out.metadata()?));
        let mut remaining = signed_size;
        let mut hash = Sha256::new();
        loop {
            (self.check)()?;
            let limit = remaining.saturating_add(1).min(CHUNK as u64) as usize;
            let n = input.read(&mut self.buffer[..limit])?;
            ensure!(n <= limit, "invalid reader length");
            if n == 0 {
                break;
            }
            remaining = remaining
                .checked_sub(n as u64)
                .context("model resource larger than declared")?;
            hash.update(&self.buffer[..n]);
            out.write_all(&self.buffer[..n])?;
        }
        ensure!(
            remaining == 0 && <[u8; 32]>::from(hash.finalize()) == expected,
            "model content mismatch"
        );
        out.set_permissions(Permissions::from_mode(0o444))?;
        out.sync_all()?;
        // Hash the actual, now sealed inode too. The source digest alone
        // cannot detect changes to the output during a long running write.
        let sealed = stamp(&out.metadata()?);
        out.rewind()?;
        let mut reader = Read::by_ref(&mut out).take(signed_size + 1);
        let mut readback = Sha256::new();
        loop {
            (self.check)()?;
            let n = reader.read(&mut self.buffer)?;
            if n == 0 {
                break;
            }
            readback.update(&self.buffer[..n]);
        }
        ensure!(
            <[u8; 32]>::from(readback.finalize()) == expected,
            "model readback mismatch"
        );
        #[cfg(target_os = "linux")]
        if signed_size >= 64 << 20 {
            let _ = fs::fadvise(&out, 0, None, fs::Advice::DontNeed);
        }
        let md = out.metadata()?;
        ensure!(
            md.nlink() == 1 && md.len() == signed_size && stamp(&md) == sealed,
            "model output changed"
        );
        self.owned.insert(name.to_owned(), stamp(&md));
        self.bytes = total;
        self.failed = false;
        Ok(())
    }

    /// When the source is an operator-controlled directory, enumerate it twice
    /// and require all names and identities to survive the copy unchanged.
    pub fn copy_directory(&mut self, source: &Path, owner: u32) -> Result<()> {
        let result = self.copy_inner(source, owner);
        self.failed |= result.is_err();
        result
    }

    fn copy_inner(&mut self, source: &Path, owner: u32) -> Result<()> {
        ensure!(
            !self.failed && self.owned.len() == self.index.dirs.len(),
            "not a fresh stage"
        );
        (self.check)()?;
        let root = directory(source, owner)?;
        let initial = stamp(&root.metadata()?);
        let inventory = scan(&root, owner, &self.index)?;
        for (name, original) in &inventory {
            if !self.index.files.contains_key(name) {
                continue;
            }
            let dir = parent_of(&root, name)?;
            let mut file = child(&dir, leaf(name), false)?;
            ensure!(
                stamp(&file.metadata()?) == *original,
                "model source changed"
            );
            self.write(name, original.length, &mut file)?;
            ensure!(
                stamp(&file.metadata()?) == *original,
                "model changed during copy"
            );
        }
        ensure!(
            initial == stamp(&directory(source, owner)?.metadata()?)
                && scan(&root, owner, &self.index)? == inventory,
            "model source replaced"
        );
        Ok(())
    }

    pub fn publish(mut self, destination: &Path) -> Result<PublishedModel> {
        ensure!(
            !self.failed && self.owned.len() == self.index.dirs.len() + self.index.files.len(),
            "incomplete model"
        );
        let destination_parent = destination.parent().context("missing destination parent")?;
        let parent = directory(destination_parent, effective_uid())?;
        let name = destination.file_name().context("invalid destination")?;
        for rel in self.index.dirs.iter().rev() {
            let parent = parent_of(&self.payload, rel)?;
            let dir = child(&parent, leaf(rel), true)?;
            ensure!(
                id(&dir.metadata()?) == self.owned[rel].id,
                "staging directory replaced"
            );
            dir.set_permissions(Permissions::from_mode(0o555))?;
            self.owned.insert(rel.clone(), stamp(&dir.metadata()?));
        }
        // Changing a directory's parent may require write access to the
        // directory itself. Retain 0700 across the no-clobber rename.
        (self.check)()?;
        ensure!(
            scan(&self.payload, effective_uid(), &self.index)? == self.owned,
            "staged model changed"
        );
        ensure!(
            id(&child(&self.scratch, "payload", true)?.metadata()?)
                == id(&self.payload.metadata()?),
            "staging root replaced"
        );
        let name = name.to_str().context("invalid destination name")?;
        fs::renameat_with(
            &self.scratch,
            "payload",
            &parent,
            name,
            RenameFlags::NOREPLACE,
        )?;
        self.moved = Some((parent, name.into()));
        (self.check)()?;
        let parent = directory(destination_parent, effective_uid())?;
        let published = child(&parent, name, true)?.metadata()?;
        ensure!(
            id(&published) == id(&self.payload.metadata()?) && published.mode() & 0o777 == 0o700,
            "private model directory replaced"
        );
        ensure!(
            scan(&self.payload, effective_uid(), &self.index)? == self.owned,
            "staged model changed"
        );
        let directory = self.payload.try_clone()?;
        // Only this transition publishes the complete tree to the sandbox UID.
        self.payload
            .set_permissions(Permissions::from_mode(0o555))?;
        self.published = true;
        Ok(PublishedModel {
            path: destination.to_owned(),
            directory,
            index: self.index.clone(),
            sealed: std::mem::take(&mut self.owned),
            bytes: self.bytes,
        })
    }
}

impl<F> Drop for ModelStage<F> {
    fn drop(&mut self) {
        if !self.published {
            let _ = self.payload.set_permissions(Permissions::from_mode(0o700));
            for (name, expected) in &self.owned {
                if self.index.dirs.contains(name)
                    && let Ok(dir) =
                        parent_of(&self.payload, name).and_then(|p| child(&p, leaf(name), true))
                    && dir.metadata().is_ok_and(|md| id(&md) == expected.id)
                {
                    let _ = dir.set_permissions(Permissions::from_mode(0o700));
                }
            }
            for (name, expected) in self.owned.iter().rev() {
                let is_dir = self.index.dirs.contains(name);
                if let Ok(dir) = parent_of(&self.payload, name)
                    && let Ok(file) = child(&dir, leaf(name), is_dir)
                    && file.metadata().is_ok_and(|md| id(&md) == expected.id)
                {
                    let flags = if is_dir {
                        AtFlags::REMOVEDIR
                    } else {
                        AtFlags::empty()
                    };
                    let _ = fs::unlinkat(&dir, leaf(name), flags);
                }
            }
            let (dir, entry) = self
                .moved
                .as_ref()
                .map_or((&self.scratch, "payload"), |(dir, name)| {
                    (dir, name.as_str())
                });
            if let Ok(current) = child(dir, entry, true)
                && let (Ok(a), Ok(b)) = (current.metadata(), self.payload.metadata())
                && id(&a) == id(&b)
            {
                let _ = fs::unlinkat(dir, entry, AtFlags::REMOVEDIR);
            }
        }
        if let Some(name) = self.name.to_str()
            && let Ok(current) = child(&self.private_parent, name, true)
            && let (Ok(a), Ok(b)) = (current.metadata(), self.scratch.metadata())
            && id(&a) == id(&b)
        {
            let _ = fs::unlinkat(&self.private_parent, name, AtFlags::REMOVEDIR);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, fs as disk, os::unix::fs::symlink};

    const CONFIG: &[u8] = b"{}";
    const WEIGHT: &[u8] = b"abc";

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let config = root.join("input/config.json");
        disk::create_dir_all(root.join("input/sub")).unwrap();
        disk::write(config, CONFIG).unwrap();
        disk::write(root.join("input/sub/weight"), WEIGHT).unwrap();
        (scratch, root)
    }

    fn index() -> ModelIndex {
        let raw = format!(
            "{:x}  ./config.json\n{:x}  ./sub/weight\n",
            Sha256::digest(CONFIG),
            Sha256::digest(WEIGHT)
        );
        parse(&raw).unwrap()
    }
    fn parse(raw: &str) -> Result<ModelIndex> {
        ModelIndex::parse(raw.as_bytes(), Sha256::digest(raw.as_bytes()).into())
    }

    #[test]
    fn canonical_and_complete_index() {
        let d = "a".repeat(64);
        let first = format!("{d}  ./config.json\n");
        assert!(ModelIndex::parse(first.as_bytes(), [0; 32]).is_err());
        for name in [
            "config.json",
            "/not-relative",
            "x//y",
            "x/../y",
            "x/./y",
            "x\\y",
            "x\ry",
            "x\0y",
            "x/",
            "config.json/file",
            "abc",
        ] {
            assert!(parse(&format!("{first}{d}  ./{name}\n")).is_err(), "{name}");
        }
        for bad in [
            first.trim_end().into(),
            first.replace("  ./", " ./"),
            first.replace(&d, &d.to_uppercase()),
        ] {
            assert!(parse(&bad).is_err());
        }
        assert_eq!(
            parse(&first.replace("config.json", "weights.bin"))
                .unwrap()
                .entries()
                .len(),
            1
        );
        let mut raw = first;
        for i in 1..MAX_FILES {
            raw.push_str(&format!("{d}  ./w{i:04}\n"));
        }
        assert_eq!(parse(&raw).unwrap().entries().len(), MAX_FILES);
        assert!(parse(&format!("{raw}{d}  ./zzz\n")).is_err());
        assert!(parse(&"0".repeat(MAX_INDEX + 1)).is_err());
    }

    #[test]
    fn strict_copy_and_atomic_publication() {
        let (_scratch, root) = setup();
        let src = root.join("input");
        let dst = root.join("model");
        let mut stage = ModelStage::new(&root, index(), 5, || Ok(())).unwrap();
        stage.copy_directory(&src, effective_uid()).unwrap();
        assert!(!dst.exists());
        disk::write(src.join("sub/weight"), b"changed").unwrap();
        let model = stage.publish(&dst).unwrap();
        assert_eq!(model.files(), 2);
        assert_eq!(model.bytes(), 5);
        assert_eq!(model.path(), dst);
        assert_eq!(model.digest(), index().digest());
        assert!(model.verified_directory().is_ok());
        assert_eq!(disk::read(dst.join("sub/weight")).unwrap(), WEIGHT);
        for (name, mode) in [
            ("", 0o555),
            ("sub", 0o555),
            ("sub/weight", 0o444),
            ("config.json", 0o444),
        ] {
            assert_eq!(dst.join(name).metadata().unwrap().mode() & 0o777, mode);
        }
        let moved = root.join("old-model");
        disk::rename(&dst, &moved).unwrap();
        disk::create_dir(&dst).unwrap();
        assert!(model.verified_directory().is_err());
        for dir in [&moved, &moved.join("sub")] {
            disk::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn directory_rejects_links_changes_untrusted_modes_and_extra_entries() {
        for case in 0..8 {
            let (_scratch, root) = setup();
            let src = root.join("input");
            let weight = src.join("sub/weight");
            match case {
                0 => disk::remove_file(&weight).unwrap(),
                1 => disk::write(&weight, b"bad").unwrap(),
                2 => disk::create_dir(src.join("other")).unwrap(),
                3 => disk::hard_link(&weight, root.join("linked")).unwrap(),
                4 => disk::set_permissions(&weight, Permissions::from_mode(0o666)).unwrap(),
                5 => disk::set_permissions(src.join("sub"), Permissions::from_mode(0o777)).unwrap(),
                6 => {
                    disk::rename(src.join("sub"), root.join("moved")).unwrap();
                    symlink(root.join("moved"), src.join("sub")).unwrap();
                }
                _ => {
                    disk::remove_file(&weight).unwrap();
                    symlink(src.join("config.json"), &weight).unwrap();
                }
            }
            let mut stage = ModelStage::new(&root, index(), 5, || Ok(())).unwrap();
            assert!(
                stage.copy_directory(&src, effective_uid()).is_err(),
                "{case}"
            );
            assert!(stage.publish(&root.join("model")).is_err());
            assert!(!root.join("model").exists());
        }
    }

    #[test]
    fn identical_bytes_on_a_replaced_inode_still_abort() {
        let (_scratch, root) = setup();
        let src = root.join("input");
        let count = Cell::new(0);
        let mut stage = ModelStage::new(&root, index(), 5, || {
            count.set(count.get() + 1);
            if count.get() == 4 {
                let name = src.join("config.json");
                disk::rename(&name, root.join("old"))?;
                disk::write(&name, CONFIG)?;
            }
            Ok(())
        })
        .unwrap();
        assert!(stage.copy_directory(&src, effective_uid()).is_err());
        assert!(root.join("old").exists());
        assert!(stage.publish(&root.join("model")).is_err());
    }

    #[test]
    fn bounded_streams_do_not_publish_partial_or_corrupt_outputs() {
        let (_scratch, root) = setup();
        for (name, size, source) in [
            ("config.json", 1, CONFIG),
            ("config.json", 3, CONFIG),
            ("config.json", 2, &b"xx"[..]),
            ("config.json", u64::MAX, CONFIG),
            ("../escape", 2, CONFIG),
            ("unknown", 2, CONFIG),
        ] {
            let mut stage = ModelStage::new(&root, index(), 5, || Ok(())).unwrap();
            assert!(stage.write(name, size, source).is_err());
            assert!(stage.publish(&root.join("model")).is_err());
            assert_eq!(disk::read_dir(&root).unwrap().count(), 1);
        }
        let mut stage = ModelStage::new(&root, index(), 5, || Ok(())).unwrap();
        stage.write("config.json", 2, CONFIG).unwrap();
        assert!(stage.write("config.json", 2, CONFIG).is_err());
        assert!(stage.publish(&root.join("model")).is_err());
        let mut stage = ModelStage::new(&root, index(), 5, || Ok(())).unwrap();
        stage.write("config.json", 2, CONFIG).unwrap();
        assert!(stage.publish(&root.join("model")).is_err());
    }

    #[test]
    fn check_during_hash_and_right_before_publication() {
        let (_scratch, root) = setup();
        let src = root.join("input");
        let dst = root.join("model");
        for phase in [4, usize::MAX] {
            let mut count = 0;
            let mut stage = ModelStage::new(&root, index(), 5, || {
                count += 1;
                ensure!(count != phase && !dst.exists(), "fenced");
                Ok(())
            })
            .unwrap();
            let result = stage
                .copy_directory(&src, effective_uid())
                .and_then(|_| stage.publish(&dst));
            assert_eq!(result.err().unwrap().to_string(), "fenced");
            assert!(!dst.exists());
            assert_eq!(disk::read_dir(&root).unwrap().count(), 1);
        }
    }

    #[test]
    fn changing_an_output_during_the_write_does_not_publish() {
        let (_scratch, root) = setup();
        let mut calls = 0;
        let mut stage = ModelStage::new(&root, index(), 5, || {
            calls += 1;
            if calls == 4 {
                let stage = disk::read_dir(&root)?
                    .flatten()
                    .find(|f| f.file_name().to_string_lossy().starts_with(".checking-"))
                    .unwrap();
                let file = stage.path().join("payload/config.json");
                assert_eq!(disk::read(&file)?, CONFIG);
                disk::write(file, b"xx")?;
            }
            Ok(())
        })
        .unwrap();
        let err = stage.write("config.json", 2, CONFIG).unwrap_err();
        assert_eq!(err.to_string(), "model readback mismatch");
        assert!(stage.publish(&root.join("model")).is_err());
        assert_eq!(disk::read_dir(root).unwrap().count(), 1);
    }

    #[test]
    fn refusing_overwrite_does_not_remove_existing_directory() {
        let (_scratch, root) = setup();
        let dst = root.join("model");
        disk::create_dir(&dst).unwrap();
        let prior = id(&dst.metadata().unwrap());
        let mut stage = ModelStage::new(&root, index(), 5, || Ok(())).unwrap();
        stage.write("config.json", 2, CONFIG).unwrap();
        stage.write("sub/weight", 3, WEIGHT).unwrap();
        assert!(stage.publish(&dst).is_err());
        assert!(id(&dst.metadata().unwrap()) == prior);
        assert_eq!(disk::read_dir(&root).unwrap().count(), 2);
    }

    #[test]
    fn private_tree_must_still_match_and_cleanup_spares_foreign_files() {
        let (_scratch, root) = setup();
        let mut stage = ModelStage::new(&root, index(), 5, || Ok(())).unwrap();
        stage
            .copy_directory(&root.join("input"), effective_uid())
            .unwrap();
        let unowned = root.join(&stage.name).join("payload/other");
        disk::write(&unowned, b"not owned by this stage").unwrap();
        assert!(stage.publish(&root.join("model")).is_err());
        assert!(unowned.is_file());
        assert!(!unowned.with_file_name("config.json").exists());
    }
}
