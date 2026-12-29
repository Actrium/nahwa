use super::*;
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

#[test]
fn spooled_archive_only_requires_free_space_for_unpack_and_runtime() -> Result<()> {
    let archive = 12 << 30;
    let runtime = 1 << 30;
    let extra = runtime + (512 << 20);
    let limit = archive + extra;
    check_launch_space(archive, runtime, limit, extra)?;
    assert!(check_launch_space(archive, runtime, limit, extra - 1).is_err());
    assert!(check_launch_space(archive, runtime, limit - 1, u64::MAX).is_err());
    assert!(check_launch_space(archive, u64::MAX, u64::MAX, u64::MAX).is_err());
    assert!(check_launch_space(u64::MAX, runtime, u64::MAX, u64::MAX).is_err());
    Ok(())
}

fn workload() -> Workload {
    Workload {
        service: "example.org/caption-worker@3.2.1".into(),
        entry: "/app/caption".into(),
        oci: "bin/caption-image.oci.tar".into(),
        contract: "proto/caption.proto".into(),
        runtime_dir: "/opt/engine".into(),
        index: "assets/index.sha256".into(),
        model_prefix: "assets/model/".into(),
        runtime: "assets/worker.squashfs".into(),
        routes: vec!["demo.Caption.Generate".into()],
    }
}
fn artifact() -> Artifact {
    let key = SigningKey::from_bytes(&[33; 32]).verifying_key();
    Artifact {
        actor_type: workload().service,
        sha256: "ab".repeat(32),
        public_key: STANDARD.encode(key.as_bytes()),
        key_id: compute_key_id(key.as_bytes()),
    }
}
fn fixture<'a>(
    a: &'a Artifact,
    spec: &'a Workload,
) -> Result<(ActrPackageManifest, ModelIndex, Expected<'a>)> {
    let names = ["config.json", "part"];
    let raw = names
        .iter()
        .map(|s| format!("{}  ./{s}\n", "01".repeat(32)))
        .collect::<String>();
    let hash = hash_bytes(raw.as_bytes());
    let index = ModelIndex::parse(raw.as_bytes(), hash)?;
    let expected = Expected {
        spec,
        size: 1,
        artifact: a,
        manifest_sha256: [8; 32],
        model_sha256: hash,
        oci_sha256: [11; 32],
        guest_sha256: [12; 32],
    };
    let f = |path: &str, role: &str, media: &str, digest: [u8; 32]| json!({"path":path,"role":role,"media-type":media,"size":4,"sha256":hex::encode(digest)});
    let mut files = vec![
        f(&spec.oci, "workload", "application/x-tar", [3; 32]),
        f(&spec.contract, "contract", "text/plain", [4; 32]),
        f(
            PRIVACY_CONTRACT_PATH,
            "contract",
            "application/toml",
            [5; 32],
        ),
        f(&spec.index, "resource", "application/octet-stream", hash),
    ];
    files.extend(names.iter().map(|s| {
        f(
            &format!("{}{s}", spec.model_prefix),
            "resource",
            "application/octet-stream",
            [1; 32],
        )
    }));
    let mut image = f(
        &spec.runtime,
        "resource",
        "application/octet-stream",
        [7; 32],
    );
    image["size"] = json!(4096);
    files.push(image);
    let manifest = serde_json::from_value(json!({
        "format":"actr-package/2",
        "actr":{"publisher":"example.org","name":"caption-worker","version":"3.2.1"},
        "workload":{"profile":"actr.container/1","entry":spec.oci,"rpc-contract":spec.contract,
            "oci":{"platform":"linux/amd64","ipc":"actr.oci-ipc/1","args":[spec.entry],"digest":format!("sha256:{}","0b".repeat(32))}},
        "host":{"profile":"actr.oci-host/1","api":"1.0.0","required-capabilities":["actr.receive","gpu.cuda","fs.data.read-only"]},
        "signature":{"algorithm":"ed25519","key-id":a.key_id},
        "files":files,
    }))?;
    Ok((manifest, index, expected))
}

#[test]
fn matches_signed_inventory_and_exclusive_profile() -> Result<()> {
    let spec = workload();
    let a = artifact();
    let (m, index, pins) = fixture(&a, &spec)?;
    let (total, image) = validate_manifest(&m, &pins, &index)?;
    assert_eq!(total, 8);
    assert_eq!(image.size, 4096);
    assert_eq!(image.digest, [7; 32]);

    // Relaxed manifest fields: extra args, capabilities, extensions.actrium,
    // reordered files, and extra signed files are accepted.
    let mut relaxed = m.clone();
    relaxed
        .workload
        .oci
        .as_mut()
        .unwrap()
        .args
        .push("--port=8000".into());
    relaxed.host.required_capabilities.push("net.https".into());
    relaxed.extensions.actrium = Some(serde_json::from_value(json!({"title": "AI Assistant"}))?);
    relaxed.files.swap(4, 5);
    validate_manifest(&relaxed, &pins, &index)?;

    // Integrity checks still hold: wrong model digest, size overflow, missing index, duplicates.
    let mut changed = m.clone();
    changed.files[5].sha256 = "02".repeat(32);
    assert!(validate_manifest(&changed, &pins, &index).is_err());
    let mut changed = m.clone();
    changed.files[5].size = u64::MAX;
    assert!(validate_manifest(&changed, &pins, &index).is_err());
    let mut changed = m.clone();
    changed.files.remove(3);
    assert!(validate_manifest(&changed, &pins, &index).is_err());
    let mut changed = m;
    changed.files.push(changed.files[0].clone());
    assert!(validate_manifest(&changed, &pins, &index).is_err());
    Ok(())
}

#[test]
fn guest_log_follows_manifest_request() -> Result<()> {
    let spec = workload();
    let artifact = artifact();
    let (manifest, index, pins) = fixture(&artifact, &spec)?;

    assert!(!guest_log(&manifest, false)?);
    assert!(!guest_log(&manifest, true)?);
    validate_manifest(&manifest, &pins, &index)?;

    let mut requested = manifest.clone();
    requested
        .host
        .required_capabilities
        .push(OCI_GUEST_LOG_CAPABILITY.into());
    validate_manifest(&requested, &pins, &index)?;
    assert!(guest_log(&requested, false)?);
    assert!(guest_log(&requested, true)?);
    Ok(())
}

#[test]
fn requires_external_identity_and_archive_bounds() -> Result<()> {
    let spec = workload();
    let mut a = artifact();
    let (_, _, mut pins) = fixture(&a, &spec)?;
    pins.validate()?;
    assert_eq!(MAX_ARCHIVE_BYTES, 128_u64 << 30);
    for size in [MAX_ARCHIVE_BYTES - 1, MAX_ARCHIVE_BYTES] {
        pins.size = size;
        pins.validate()?;
    }
    for size in [0, MAX_ARCHIVE_BYTES + 1, u64::MAX] {
        pins.size = size;
        assert!(pins.validate().is_err());
    }
    a.sha256 = "../other".into();
    assert!(fixture(&a, &spec)?.2.validate().is_err());
    a = artifact();
    a.key_id = "other".into();
    assert!(fixture(&a, &spec)?.2.validate().is_err());
    a = artifact();
    a.public_key = STANDARD.encode([0; 32]);
    assert!(fixture(&a, &spec)?.2.validate().is_err());
    Ok(())
}

#[test]
fn spool_rejects_links_writes_and_replaced_inodes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let f = root.path().join("archive");
    let uid = rustix::process::geteuid().as_raw();
    fs::write(&f, b"check")?;
    fs::set_permissions(&f, fs::Permissions::from_mode(0o600))?;
    assert!(Stamp::file(f.symlink_metadata()?, uid, 5).is_err());
    fs::set_permissions(&f, fs::Permissions::from_mode(0o444))?;
    let trusted = Stamp::file(f.symlink_metadata()?, uid, 5)?;
    let soft = root.path().join("link");
    symlink(&f, &soft)?;
    assert!(Stamp::file(soft.symlink_metadata()?, uid, 5).is_err());
    fs::hard_link(&f, root.path().join("hard"))?;
    assert!(Stamp::file(f.symlink_metadata()?, uid, 5).is_err());
    fs::remove_file(&f)?;
    fs::write(&f, b"check")?;
    fs::set_permissions(&f, fs::Permissions::from_mode(0o444))?;
    assert!(trusted != Stamp::file(f.symlink_metadata()?, uid, 5)?);
    Ok(())
}

#[test]
fn requires_one_signed_runtime_with_a_separate_budget() -> Result<()> {
    let spec = workload();
    let a = artifact();
    let (mut m, index, pins) = fixture(&a, &spec)?;
    let last = m.files.len() - 1;
    m.files[last].size = RUNTIME_LIMIT;
    assert_eq!(validate_manifest(&m, &pins, &index)?.1.size, RUNTIME_LIMIT);
    for n in [0, 96, 4095, 4097, RUNTIME_LIMIT + 1, u64::MAX] {
        let mut bad = m.clone();
        bad.files[last].size = n;
        assert!(validate_manifest(&bad, &pins, &index).is_err());
    }
    for field in ["path", "digest", "missing", "duplicate"] {
        let mut bad = m.clone();
        match field {
            "path" => bad.files[last].path = "resources/other.squashfs".into(),
            "digest" => bad.files[last].sha256 = "00".repeat(32),
            "missing" => {
                bad.files.pop();
            }
            "duplicate" => bad.files.push(bad.files[last].clone()),
            _ => unreachable!(),
        }
        assert!(validate_manifest(&bad, &pins, &index).is_err(), "{field}");
    }
    // Relaxed layout metadata (role/media-type/order) is accepted.
    let mut relaxed = m.clone();
    relaxed.files[last].role = "contract".into();
    relaxed.files[last].media_type = "text/plain".into();
    relaxed.files.swap(last, 4);
    validate_manifest(&relaxed, &pins, &index)?;
    Ok(())
}

fn sample_image(root: &Path, spec: &Workload) -> Result<[u8; 32]> {
    fn append<W: io::Write>(
        tar: &mut tar::Builder<W>,
        name: &str,
        bytes: &[u8],
        mode: u32,
    ) -> Result<()> {
        let mut h = tar::Header::new_ustar();
        h.set_size(bytes.len() as u64);
        h.set_mode(mode);
        tar.append_data(&mut h, name, bytes)?;
        Ok(())
    }
    let mut layer = tar::Builder::new(Vec::new());
    append(&mut layer, &spec.entry[1..], b"fixture", 0o755)?;
    for link in ["bin", "sbin", "lib", "lib64"] {
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_mode(0o777);
        layer.append_link(&mut h, link, format!("usr/{link}"))?;
    }
    fs::create_dir_all(root.join("bin"))?;
    let mut image = tar::Builder::new(File::create(root.join(&spec.oci))?);
    let mut blob = |kind: &str, bytes: &[u8]| -> Result<serde_json::Value> {
        let hash = hex::encode(hash_bytes(bytes));
        append(&mut image, &format!("blobs/sha256/{hash}"), bytes, 0o644)?;
        Ok(
            json!({"mediaType":format!("application/vnd.oci.image.{kind}"),
            "digest":format!("sha256:{hash}"),"size":bytes.len()}),
        )
    };
    let layer = blob("layer.v1.tar", &layer.into_inner()?)?;
    let config = blob(
        "config.v1+json",
        &serde_json::to_vec(&json!({
           "os":"linux","architecture":"amd64","config":{"Entrypoint":[spec.entry]},
           "rootfs":{"type":"layers","diff_ids":[layer["digest"]]}
        }))?,
    )?;
    let manifest =
        serde_json::to_vec(&json!({"schemaVersion":2,"config":config,"layers":[layer]}))?;
    let desc = blob("manifest.v1+json", &manifest)?;
    let index = serde_json::to_vec(&json!({"schemaVersion":2,"manifests":[desc]}))?;
    append(&mut image, "index.json", &index, 0o644)?;
    append(
        &mut image,
        "oci-layout",
        br#"{"imageLayoutVersion":"1.0.0"}"#,
        0o644,
    )?;
    image.finish()?;
    Ok(hash_bytes(&manifest))
}

#[test]
fn authenticates_an_independently_named_single_file_workload() -> Result<()> {
    use actr_pack::oci::{
        OciArchive, OciLimits, pack_oci_package,
        writer::{self, Resource},
    };
    use std::{collections::BTreeMap, io::Cursor};
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let spec = Workload {
        runtime: "abi/isolated.squashfs".into(),
        ..workload()
    };
    spec.validate()?;
    let signing = SigningKey::from_bytes(&[33; 32]);
    let key = signing.verifying_key();
    let mut a = artifact();
    let (mut m, _, _) = fixture(&a, &spec)?;
    m.files.truncate(3);
    let oci_sha256 = sample_image(dir, &spec)?;
    m.workload.oci.as_mut().unwrap().digest = format!("sha256:{}", hex::encode(oci_sha256));
    fs::create_dir_all(dir.join("contracts"))?;
    fs::create_dir_all(dir.join("proto"))?;
    fs::write(
        dir.join(PRIVACY_CONTRACT_PATH),
        format!(
            "[privacy_contract]\nschema_version=1\nrelease_id=\"{}\"\n",
            spec.service
        ),
    )?;
    let proto = br#"syntax = "proto3"; package demo; message Request {} message Reply {}
        service Caption {rpc Generate(Request) returns (Reply);}"#;
    fs::write(dir.join(&spec.contract), proto)?;
    let limits = OciLimits::default();
    let base = pack_oci_package(m, dir, &signing, Cursor::new(Vec::new()), limits)?;
    let base = OciArchive::snapshot(Cursor::new(base.into_inner()), limits)?.verify(&key, None)?;
    let data = b"{\"public\":true}";
    let inventory = format!("{}  ./config.json\n", hex::encode(hash_bytes(data)));
    // This test covers archive authentication. The privileged mount is a separate gate.
    let runtime = vec![7; 4096];
    let files = BTreeMap::from([
        (spec.index.clone(), inventory.as_bytes()),
        (format!("{}config.json", spec.model_prefix), data.as_slice()),
        (spec.runtime.clone(), runtime.as_slice()),
    ]);
    let resources = files
        .iter()
        .map(|(path, bytes)| Resource {
            path: path.clone(),
            size: bytes.len() as u64,
            sha256: hash_bytes(bytes),
        })
        .collect::<Vec<_>>();
    let raw = writer::prepare(&base, &resources, limits)?;
    let signature = writer::sign(&base, &resources, &raw, &signing, limits)?;
    let path = dir.join("service.actr");
    let archive = writer::assemble(
        &base,
        &raw,
        &signature,
        |name| Ok(Cursor::new(files[name])),
        &path,
        limits,
    )?;
    a.sha256 = hex::encode(archive.sha256);
    let mut pins = Expected {
        spec: &spec,
        artifact: &a,
        size: archive.size,
        manifest_sha256: hash_bytes(&raw),
        model_sha256: hash_bytes(inventory.as_bytes()),
        oci_sha256,
        guest_sha256: hash_bytes(b"fixture"),
    };
    assert_eq!(pins.validate()?, (key, archive.sha256));
    let fd = File::open(&path)?;
    let owner = fd.metadata()?.uid();
    let stamp = Stamp::file(fd.metadata()?, owner, archive.size)?;
    let view_fd = fd.try_clone()?;
    let mut zip = ZipArchive::new(fd)?;
    let meta = open_verified_metadata(&mut zip, &key, &pins)?;
    assert_eq!(meta.bytes, data.len() as u64);
    assert_eq!(meta.index.entries().len(), 1);
    assert_eq!(meta.proto, proto);
    assert_eq!(meta.runtime.digest, hash_bytes(&runtime));

    // Verify ResourceView reads stored entries directly and rejects aliasing.
    let view = resource_view(
        &mut zip,
        &meta.manifest,
        &view_fd,
        stamp,
        owner,
        &format!("{}config.json", spec.model_prefix),
    )?;
    assert_eq!(view.len(), data.len() as u64);
    assert!(!view.is_empty());
    let mut out = vec![0u8; data.len()];
    assert_eq!(view.read_at(&mut out, 0)?, data.len());
    assert_eq!(out, data);
    assert_eq!(view.read_at(&mut out, data.len() as u64)?, 0);

    for mutator in [
        (|s: &mut Workload| s.oci = "bin/other.oci.tar".into()) as fn(&mut Workload),
        |s| s.contract = "proto/other.proto".into(),
        |s| s.index = "assets/other.sha256".into(),
        |s| s.runtime = "abi/different.squashfs".into(),
        |s| s.model_prefix = "assets/unexpected/".into(),
        |s| s.service = "example.org/caption-worker@3.2.2".into(),
    ] {
        let mut changed = spec.clone();
        mutator(&mut changed);
        changed.validate()?;
        let bad = Expected {
            spec: &changed,
            ..pins
        };
        assert!(open_verified_metadata(&mut zip, &key, &bad).is_err());
    }
    // Empty routes and differing spec.routes are accepted.
    let mut empty_routes = spec.clone();
    empty_routes.routes.clear();
    empty_routes.validate()?;
    open_verified_metadata(
        &mut zip,
        &key,
        &Expected {
            spec: &empty_routes,
            ..pins
        },
    )?;
    for bad in [
        "/tmp/example",
        "/app/../other",
        "/app/run --exec",
        "/app/nested/name",
        "/app/.hidden",
    ] {
        let changed = Workload {
            entry: bad.into(),
            ..spec.clone()
        };
        assert!(
            Expected {
                spec: &changed,
                ..pins
            }
            .validate()
            .is_err()
        );
    }
    pins.model_sha256 = [5; 32];
    assert!(open_verified_metadata(&mut zip, &key, &pins).is_err());
    pins.model_sha256 = hash_bytes(inventory.as_bytes());
    pins.manifest_sha256 = [9; 32];
    assert!(open_verified_metadata(&mut zip, &key, &pins).is_err());
    pins.manifest_sha256 = hash_bytes(&raw);
    let wrong_key = SigningKey::from_bytes(&[99; 32]).verifying_key();
    assert!(open_verified_metadata(&mut zip, &wrong_key, &pins).is_err());

    // ResourceView must fail once the archive inode is aliased.
    fs::hard_link(&path, dir.join("alias"))?;
    assert!(view.read_at(&mut out, 0).is_err());
    Ok(())
}
