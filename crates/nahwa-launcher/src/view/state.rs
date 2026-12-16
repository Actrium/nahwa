//! Authorization and immutable directory index. None of the names are
//! resolved against the host filesystem after the package has been verified.
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    time::{Duration, Instant},
};

pub(super) const ROOT: u64 = 1;

pub(super) struct Node<T> {
    pub parent: u64,
    pub entries: BTreeMap<String, u64>,
    pub file: Option<T>,
}

impl<T> Node<T> {
    fn new(parent: u64, file: Option<T>) -> Self {
        Self {
            parent,
            entries: BTreeMap::new(),
            file,
        }
    }
}

pub(super) fn index<T>(files: BTreeMap<String, T>) -> Result<BTreeMap<u64, Node<T>>> {
    ensure!(
        (1..=1024).contains(&files.len()),
        "unexpected model inventory"
    );
    let mut tree = BTreeMap::from([(ROOT, Node::new(ROOT, None))]);
    for (name, file) in files {
        ensure!(
            name.len() < 4096 && name.split('/').count() <= 32,
            "invalid model path"
        );
        let mut parent = ROOT;
        let mut parts = std::iter::once("model").chain(name.split('/')).peekable();
        let mut value = Some(file);
        while let Some(part) = parts.next() {
            ensure!(
                (1..=255).contains(&part.len())
                    && !matches!(part, "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-+".contains(&b)),
                "invalid model component"
            );
            let last = parts.peek().is_none();
            let ino = tree.len() as u64 + 1;
            let dir = tree.get_mut(&parent).expect("known parent");
            ensure!(dir.file.is_none(), "file as directory");
            match dir.entries.entry(part.into()) {
                Entry::Occupied(entry) => {
                    ensure!(!last, "duplicate or shadowed entry");
                    parent = *entry.get();
                }
                Entry::Vacant(entry) => {
                    entry.insert(ino);
                    tree.insert(
                        ino,
                        Node::new(parent, if last { value.take() } else { None }),
                    );
                    parent = ino;
                }
            }
        }
    }
    Ok(tree)
}

pub(super) enum Gate {
    Hidden,
    Admitted {
        until: u64,
        end: Instant,
        observed: u64,
    },
    Fenced,
}

impl Gate {
    // Never reopen an expired instance, even after a wall clock rollback.
    pub fn visible(&mut self, now: u64, tick: Instant) -> bool {
        match self {
            Self::Admitted {
                until,
                end,
                observed,
            } if now >= *observed && now < *until && tick < *end => {
                *observed = now;
                true
            }
            Self::Admitted { .. } => {
                *self = Self::Fenced;
                false
            }
            _ => false,
        }
    }

    pub fn authorize(&mut self, until: u64, now: u64, tick: Instant) -> Result<()> {
        self.visible(now, tick);
        let valid = match self {
            Self::Fenced => false,
            Self::Admitted { until: prior, .. } => until >= *prior,
            Self::Hidden => true,
        };
        if !valid || now == 0 || until <= now || until - now > 600_000 {
            *self = Self::Fenced;
            anyhow::bail!("invalid or superseded model authorization");
        }
        let mut end = tick + Duration::from_millis(until - now);
        if let Self::Admitted {
            until: prior,
            end: old,
            ..
        } = self
        {
            // Re-sampling the same signed wall deadline cannot extend it.
            end = end.min(*old + Duration::from_millis(until - *prior));
        }
        *self = Self::Admitted {
            until,
            end,
            observed: now,
        };
        Ok(())
    }
}

pub(super) fn range(len: u64, offset: i64, size: u32) -> Option<(u64, usize)> {
    let offset = u64::try_from(offset).ok()?;
    if size > 16 << 20 {
        return None;
    }
    Some((
        offset,
        len.saturating_sub(offset).min(u64::from(size)) as usize,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confined_signed_inventory() -> Result<()> {
        let files = BTreeMap::from([
            ("weights.bin".to_owned(), 1),
            ("a/part-0".to_owned(), 2),
            ("a/part-1".to_owned(), 3),
        ]);
        let tree = index(files.clone())?;
        let model = &tree[&tree[&ROOT].entries["model"]];
        assert_eq!(model.parent, ROOT);
        assert_eq!(model.entries.len(), 2);
        assert_eq!(tree[&model.entries["weights.bin"]].file, Some(1));
        let nested = &tree[&model.entries["a"]];
        assert_eq!(nested.entries.len(), 2);
        assert_eq!(tree[&nested.entries["part-0"]].file, Some(2));
        assert_eq!(tree[&nested.entries["part-1"]].file, Some(3));
        for name in [
            "",
            "a",
            "/foo",
            "foo//bar",
            "foo/../bar",
            "foo/.",
            "a\\b",
            "ctrl\n",
            "weights.bin/entry",
            &"x".repeat(256),
            &format!("{}leaf", "dir/".repeat(32)),
        ] {
            let mut other = files.clone();
            other.insert(name.into(), 0);
            assert!(index(other).is_err(), "admitted {name:?}");
        }
        Ok(())
    }

    #[test]
    fn inventory_accepts_one_through_1024_arbitrary_regular_files() -> Result<()> {
        let mut files = BTreeMap::new();
        assert!(index(files.clone()).is_err());
        files.insert("one".into(), 0);
        let one = index(files.clone())?;
        let model = &one[&one[&ROOT].entries["model"]];
        assert_eq!(model.entries.len(), 1);
        assert_eq!(one[&model.entries["one"]].file, Some(0));
        for i in 1..1024 {
            files.insert(format!("part-{i}"), i);
        }
        let tree = index(files.clone())?;
        assert_eq!(tree[&tree[&ROOT].entries["model"]].entries.len(), 1024);
        files.insert("excess".into(), 1024);
        assert!(index(files).is_err());
        Ok(())
    }

    #[test]
    fn hidden_until_admission_fenced_on_rollback_or_expiry() -> Result<()> {
        let t = Instant::now();
        for (now, elapsed) in [(2100, 20), (1300, 1100), (1200, 110)] {
            let mut gate = Gate::Hidden;
            assert!(!gate.visible(1000, t));
            gate.authorize(2000, 1000, t)?;
            assert!(gate.visible(1300, t + Duration::from_millis(10)));
            gate.authorize(2100, 1300, t + Duration::from_millis(15))?;
            assert!(!gate.visible(now, t + Duration::from_millis(elapsed)));
            assert!(
                gate.authorize(3100, 1450, t + Duration::from_millis(1150))
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn attached_read_ranges_stop_at_eof() {
        assert_eq!(range(5, -1, 1), None);
        assert_eq!(range(5, 0, u32::MAX), None);
        assert_eq!(range(5, 6, 8), Some((6, 0)));
        assert_eq!(range(5, 4, 2), Some((4, 1)));
        assert_eq!(range(1 << 36, 1 << 35, 1 << 20), Some((1 << 35, 1 << 20)));
    }
}
