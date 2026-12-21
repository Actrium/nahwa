use super::*;

#[tokio::test]
async fn admission_deadline_bounds_pending_authority_work() -> Result<()> {
    assert_eq!(
        before_admission_deadline(Instant::now() + Duration::from_secs(1), async { Ok(7) }).await?,
        7
    );
    let pending = before_admission_deadline(
        Instant::now() + Duration::from_millis(10),
        std::future::pending::<Result<()>>(),
    )
    .await;
    assert_eq!(
        pending.unwrap_err().to_string(),
        "runtime admission expired"
    );
    Ok(())
}

#[tokio::test]
async fn admission_deadline_rejects_late_synchronous_completion() {
    let mut ran = false;
    let result = before_admission_deadline(Instant::now() + Duration::from_millis(100), async {
        ran = true;
        thread::sleep(Duration::from_millis(125));
        Ok(())
    })
    .await;
    assert!(ran, "the test must exercise late synchronous completion");
    assert_eq!(result.unwrap_err().to_string(), "runtime admission expired");
}

fn empty_tree() -> Tree {
    BTreeMap::from([
        (
            ROOT,
            Node {
                parent: ROOT,
                entries: BTreeMap::from([("model".to_owned(), 2)]),
                file: None,
            },
        ),
        (
            2,
            Node {
                parent: ROOT,
                entries: BTreeMap::new(),
                file: None,
            },
        ),
    ])
}

#[test]
fn root_metadata_is_stable_when_the_model_is_hidden() -> Result<()> {
    let model = Model {
        tree: empty_tree(),
        uid: 123,
        gid: 456,
        access: Mutex::new(Gate::Hidden),
    };
    model.validate()?;
    for uid in [0, 123] {
        let root = model.attr(uid, ROOT).unwrap();
        assert_eq!((root.uid, root.gid, root.perm), (0, 456, 0o750));
        assert_eq!(model.attr(uid, 2), Err(libc::ENOENT));
    }
    assert_eq!(model.attr(124, ROOT), Err(libc::EACCES));
    let now = now_ms();
    model.gate().authorize(now + 60_000, now, Instant::now())?;
    assert_eq!(model.attr(123, 2).unwrap().kind, FileType::Directory);
    assert_eq!(model.attr(124, 2), Err(libc::EACCES));
    *model.gate() = Gate::Fenced;
    assert!(model.validate().is_err());
    assert_eq!(model.attr(123, 2), Err(libc::ENOENT));
    assert!(
        model
            .gate()
            .authorize(now + 61_000, now, Instant::now())
            .is_err()
    );
    Ok(())
}

#[test]
fn deny_mount_substitution_aliases_and_missing_protections() -> Result<()> {
    let path = "/data/worker/volume";
    let line = "44 7 0:29 / /data/worker/volume ro,nosuid,nodev,noexec,relatime shared:1 - fuse model-view ro,user_id=0,group_id=0,default_permissions,allow_other\n";
    assert_eq!(mount_id(line, path)?, Some(44));
    assert!(mount_id(&line.repeat(2), path).is_err());
    for (from, to) in [
        ("ro,", "rw,"),
        ("nosuid", "suid"),
        ("nodev", "dev"),
        ("noexec", "exec"),
        ("fuse ", "tmpfs "),
        ("user_id=0", "user_id=10"),
        ("default_permissions", "other"),
        ("model-view", "other"),
        ("/volume ", "/volume/model "),
    ] {
        assert!(mount_id(&line.replace(from, to), path).is_err());
    }
    Ok(())
}

#[test]
#[ignore = "requires Linux root, /dev/fuse and an empty root-owned private mount target"]
fn mount_empty_view() -> Result<()> {
    let path = PathBuf::from(std::env::var_os("NAHWA_VIEW_TEST_VOLUME").context("missing volume")?);
    let uid = std::env::var("NAHWA_VIEW_TEST_UID")?.parse()?;
    let gid = std::env::var("NAHWA_VIEW_TEST_GID")?.parse()?;
    let view = Volume::mount_tree(&path, empty_tree(), uid, gid)?;
    let model = path.join("model");
    view.check()?;
    ensure!(
        !model.try_exists()? && fs::read_dir(&path)?.next().is_none(),
        "model visible before admission"
    );
    view.authorize(now_ms() + 60_000)?;
    ensure!(
        model.is_dir() && fs::read_dir(&path)?.count() == 1,
        "model missing after admission"
    );
    ensure!(
        fs::create_dir(model.join("unapproved")).is_err(),
        "writable view"
    );
    view.authorize(now_ms() + 61_000)?;
    view.check()?;
    view.fence();
    ensure!(
        view.check().is_err() && !model.try_exists()? && fs::read_dir(&path)?.next().is_none(),
        "model visible after fence"
    );
    ensure!(
        view.authorize(now_ms() + 62_000).is_err(),
        "reopened fenced view"
    );
    view.unmount()
}
