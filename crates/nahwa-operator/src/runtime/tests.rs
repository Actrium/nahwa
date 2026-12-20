use super::*;
use asp_protocol::accelerator::Owner;
use ed25519_dalek::{Signer, SigningKey};
use uuid::Uuid;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn vk(n: u8) -> [u8; 32] {
    key(n).verifying_key().to_bytes()
}

fn sample() -> (Policy, Vec<u8>, Vec<u8>) {
    let value = json!({
        "format":"nahwa.runtime.preview/1","admission":"none","entry":"bin/actr",
        "rootfs":hex::encode([1;32]),"sha256":hex::encode([2;32]),
        "version":"0.2.0-rc.2",
        "verity":{"size":8192,"offset":0,"hash":hex::encode([3;32]),"salt":hex::encode([4;32])},
    });
    let raw = (jcs(&value) + "\n").into_bytes();
    let sig = key(5).sign(&raw).to_bytes().to_vec();
    let p = Policy {
        runtime_public_key: hex::encode(vk(5)),
        rootfs: hex::encode([1; 32]),
        supervisor_sha256: hex::encode([8; 32]),
        current_sha256: hex::encode([6; 32]),
        current_version: "0.2.0-rc.1".into(),
        minimum_version: "0.1.0".into(),
        minimum_generation: 2,
        manifest_sha256: hex::encode(hash_bytes(&raw)),
    };
    (p, raw, sig)
}

#[test]
fn requires_signed_new_version_matching_the_approved_os() {
    let (mut p, raw, sig) = sample();
    assert_eq!(manifest(&p, &raw, &sig).unwrap().version, "0.2.0-rc.2");
    assert!(manifest(&p, &raw, &[]).is_err());
    assert!(manifest(&p, &raw, &key(8).sign(&raw).to_bytes()).is_err());
    p.minimum_version = "0.2.0".into();
    assert!(manifest(&p, &raw, &sig).is_err());
    p.minimum_version = "0.1.0".into();
    p.current_version = "0.2.0-rc.2".into();
    assert!(manifest(&p, &raw, &sig).is_err());
    p.current_version = "0.2.0".into();
    assert!(manifest(&p, &raw, &sig).is_err());
    p.current_version = "0.1.0".into();
    p.rootfs = hex::encode([9; 32]);
    assert!(manifest(&p, &raw, &sig).is_err());
    assert!(version("1.0.0-rc.10").unwrap() > version("1.0.0-rc.2").unwrap());
    for bad in ["", "0.1.2-rc.0", "0.1.02", "1.2", "1.2.0.dev", "1.2.0+foo"] {
        assert!(version(bad).is_err());
    }
    assert!(stage(Path::new("."), Path::new("."), Path::new("bin/actr")).is_err());
}

#[test]
fn rejects_wrong_entry_admission_and_ambiguous_documents() {
    let (mut p, raw, _) = sample();
    for (name, changed) in [
        ("entry", "bin/actr-oci-supervisor"),
        ("admission", "allowed"),
        ("format", "other"),
    ] {
        let mut data = signed_json::parse(&raw).unwrap();
        data[name] = json!(changed);
        let bytes = (jcs(&data) + "\n").into_bytes();
        p.manifest_sha256 = hex::encode(hash_bytes(&bytes));
        assert!(manifest(&p, &bytes, &key(5).sign(&bytes).to_bytes()).is_err());
    }
    let mut bytes = raw;
    bytes.push(b'\n');
    p.manifest_sha256 = hex::encode(hash_bytes(&bytes));
    assert!(manifest(&p, &bytes, &key(5).sign(&bytes).to_bytes()).is_err());
}

#[test]
fn verity_covers_every_block_and_rejects_extra_bytes() {
    // 129 blocks give two bottom blocks and one top block.
    let mut image = vec![0; 129 * BLOCK];
    image[..4].copy_from_slice(b"hsqs");
    image[12..16].copy_from_slice(&262144u32.to_le_bytes());
    image[20] = 6;
    image[28] = 4;
    let salt = hash_bytes(&image);
    let hash = |b: &[u8]| hash_bytes(&[salt.as_slice(), b].concat());
    let mut tree = vec![0; 3 * BLOCK];
    for (n, block) in image.as_chunks::<BLOCK>().0.iter().enumerate() {
        let offset = BLOCK + n * 32;
        tree[offset..offset + 32].copy_from_slice(&hash(block));
    }
    for i in 0..2 {
        let expected = hash(&tree[(i + 1) * BLOCK..(i + 2) * BLOCK]);
        tree[i * 32..(i + 1) * 32].copy_from_slice(&expected);
    }
    let v = Verity {
        size: image.len() as u64,
        offset: 0,
        hash: hex::encode(hash(&tree[..BLOCK])),
        salt: hex::encode(salt),
    };
    v.verify(image.as_slice(), tree.as_slice()).unwrap();
    assert!(v.verify(image.as_slice(), &tree[..BLOCK]).is_err());
    tree.push(0);
    assert!(v.verify(image.as_slice(), tree.as_slice()).is_err());
    tree.pop();
    tree[BLOCK] ^= 1;
    assert!(v.verify(image.as_slice(), tree.as_slice()).is_err());
    tree[BLOCK] ^= 1;
    image[BLOCK * 128] ^= 1;
    assert!(v.verify(image.as_slice(), tree.as_slice()).is_err());
}

#[test]
fn executable_selection_cannot_modify_the_supervisor() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("actr");
    let supervisor = dir.path().join("actr-oci-supervisor");
    fs::write(&path, b"old").unwrap();
    fs::write(&supervisor, b"supervisor").unwrap();
    let mut bytes = vec![0; 100_000];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16] = 3;
    bytes[18] = 62;
    let approved = hex::encode(hash_bytes(&bytes));
    let staged = executable(bytes.as_slice(), dir.path(), &approved).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"old");
    bytes[18] = 1;
    assert!(
        executable(
            bytes.as_slice(),
            dir.path(),
            &hex::encode(hash_bytes(&bytes))
        )
        .is_err()
    );
    bytes[18] = 62;
    bytes[100] ^= 1;
    assert!(executable(bytes.as_slice(), dir.path(), &approved).is_err());
    staged.persist(&path).unwrap();
    assert_eq!(hex::encode(hash_bytes(&fs::read(&path).unwrap())), approved);
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o555);
    assert_eq!(fs::read(&supervisor).unwrap(), b"supervisor");
}

#[test]
fn requires_fresh_operator_authorization_after_retirement() {
    let old = Deployment {
        package_ref: "backend".into(),
        service: Uuid::from_u128(10),
        pool: Uuid::from_u128(11),
        realm: "runtime1@example.invalid".into(),
        release: [1; 32],
        profile: [2; 32],
        profile_sequence: 3,
        archive: [4; 32],
        manifest: [5; 32],
        model: [6; 32],
        guest: [7; 32],
        reference: [8; 32],
        hardware_profile: [9; 32],
        inventory: [10; 32],
        device: [11; 32],
        launcher: vk(2),
        verifier: vk(3),
        peer: vk(4),
        generation: 1,
    };
    let lease = Lease {
        owner: Owner {
            pool_id: old.pool,
            slot: 0,
            service_id: old.service,
            operation_id: Uuid::from_u128(12),
            instance_id: Uuid::from_u128(13),
            revision: 1,
            release_digest: old.archive,
        },
        generation: 5,
        issued_at_ms: 1,
        expires_at_ms: 2000,
    };
    let value = json!({"format":"nahwa.runtime.activation/1","policy_sha256":hex::encode([12;32]),
        "retired_deployment":hex::encode(old.digest().unwrap()),"lease":lease,
        "revoked":true,"drained":true,"released":true,"issued_ms":1000,"expires_ms":3000});
    let key = key(6);
    let bytes = (jcs(&value) + "\n").into_bytes();
    let sig = key.sign(&bytes).to_bytes();
    let permit: Activation = signed(&key.verifying_key(), &bytes, &sig).unwrap();
    validate_permit(&permit, &old, [12; 32], 5, 1001).unwrap();
    assert!(validate_permit(&permit, &old, [12; 32], 6, 1001).is_err());
    assert!(validate_permit(&permit, &old, [12; 32], 5, 3000).is_err());
    assert!(validate_permit(&permit, &old, [13; 32], 5, 1001).is_err());
    let mut later = value.clone();
    later["issued_ms"] = json!(6000);
    later["expires_ms"] = json!(6500);
    let raw = (jcs(&later) + "\n").into_bytes();
    let later =
        signed::<Activation>(&key.verifying_key(), &raw, &key.sign(&raw).to_bytes()).unwrap();
    validate_permit(&later, &old, [12; 32], 5, 6001).unwrap();
    assert!(validate_permit(&later, &old, [12; 32], 5, 6500).is_err());
    for flag in ["revoked", "released", "drained"] {
        let mut v = value.clone();
        v[flag] = json!(false);
        let raw = (jcs(&v) + "\n").into_bytes();
        assert!(signed::<Activation>(&key.verifying_key(), &raw, &sig).is_err());
        let changed = signed(&key.verifying_key(), &raw, &key.sign(&raw).to_bytes()).unwrap();
        assert!(validate_permit(&changed, &old, [12; 32], 5, 1001).is_err());
    }
}
