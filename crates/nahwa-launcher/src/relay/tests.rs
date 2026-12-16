use super::*;
use actr_pack::{ActrPackOptions, pack_actr_package};
use actr_protocol::app_profile::sign_document;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;

const TEST: &str = "test.example";
const SERVICE: &str = "example.org/tiny-solver@2.3.4";
const FRONT: &str = "example.org/tiny-front@3.0.2";
const PROTO: &str = "schema/solver.proto";
const SOURCE: &str = r#"syntax="proto3";package sample;
message Data { uint32 id=1; }
service Tiny { rpc Solve(Data) returns (Data); rpc Other(Data) returns (Data); }"#;

fn policy() -> Workload {
    Workload {
        service: SERVICE.into(),
        front: FRONT.into(),
        entry: "/app/tiny".into(),
        oci: "bin/tiny-solver.oci.tar".into(),
        contract: PROTO.into(),
        front_entry: "ui/solver.js".into(),
        front_mode: "external".into(),
        runtime_dir: "/opt/engine".into(),
        dependency: "service".into(),
        index: "assets/shards.sha256".into(),
        model_prefix: "assets/weights/".into(),
        runtime: "assets/runtime.squashfs".into(),
        routes: vec!["sample.Tiny.Solve".into()],
    }
}

fn fixture() -> (Deployment, Value) {
    let public = SigningKey::from_bytes(&[3; 32]).verifying_key();
    let package = |ty: &str, digest: String| {
        json!({
            "sha256":digest, "actor_type":ty, "public_key":STANDARD.encode(public.as_bytes()),
            "key_id": compute_key_id(public.as_bytes())
        })
    };
    let mut deployment: Deployment = serde_json::from_value(json!({
        "realm":format!("example@{TEST}"),
        "issuer":format!("https://{TEST}/issuer"),
        "signaling":format!("wss://{TEST}/signaling/ws"),
        "ice_urls":[], "service_href":"https://packages.example/code.actr",
        "open_join":false, "profile_sequence":2,
        "cpu_millis":1000, "memory_bytes":1024, "storage_bytes":4096,
        "package":{
            "name":"runtime", "profile":"actr.container/1", "service":package(SERVICE,"ab".repeat(32)),
            "front":package(FRONT,"cd".repeat(32))
        }
    })).unwrap();
    deployment.service_href = "https://sealed.example/must-not-be-forwarded".into();
    let profile = json!({
        "schema":"actr.app/v1", "sequence":2,
        "app":{"name":deployment.realm,"display_name":"Example","status":"active","application_template_id":"example"},
        "issuer":{"url":deployment.issuer,"keys":[{"id":"1","algorithm":"Ed25519","public_key":STANDARD.encode([1u8;32]),"status":"active"}]},
        "provider":{"id":TEST,"ice":[],"signaling":[{"url":deployment.signaling,"priority":1,"control_plane_id":"test","ticket_audience":"test"}]},
        "policy":{"membership":"invite-only"},
        "issued_at":"2026-12-01T00:00:00Z",
        "primary_package":"service","front_package":"ui",
        "packages":{"service":{"href":"https://test.example/s.actr","sha256":"ab".repeat(32),"type":SERVICE},
        "ui":{"href":"https://test.example/f.actr","sha256":"cd".repeat(32),"type":FRONT,"dependencies":{"service":"service"}}}
    });
    (deployment, profile)
}

fn signed(mut p: Value) -> Vec<u8> {
    sign_document(&mut p, "test", &SigningKey::from_bytes(&[11; 32]));
    serde_json::to_vec(&p).unwrap()
}

#[test]
fn deployment_is_bound_to_current_profile_and_both_artifacts() {
    let (mut d, p) = fixture();
    let raw = signed(p.clone());
    let spec = policy();
    let pin = hash_bytes(&raw);
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    selection(&spec, &d, &raw, pin).unwrap();
    let mut changed = raw.clone();
    changed.push(b' ');
    assert!(selection(&spec, &d, &changed, pin).is_err());
    for (pointer, replacement) in [
        ("/policy/membership", json!("open")),
        ("/sequence", json!(1)),
        ("/app/name", json!(format!("other@{TEST}"))),
        ("/app/status", json!("retired")),
        ("/provider/id", json!("unrelated.example")),
        ("/packages/service/sha256", json!("dc".repeat(32))),
        ("/packages/ui/dependencies", json!({})),
        ("/packages/ui/type", json!("example.org/unrelated@0.1.0")),
        ("/packages/ui/sha256", json!("ff".repeat(32))),
    ] {
        let mut bad = p.clone();
        *bad.pointer_mut(pointer).unwrap() = replacement;
        let bad = signed(bad);
        d.realm_profile = Some(String::from_utf8(bad.clone()).unwrap());
        assert!(
            selection(&spec, &d, &bad, hash_bytes(&bad)).is_err(),
            "{pointer}"
        );
    }
    assert!(selection(&spec, &d, &raw, pin).is_err());
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    d.open_join = true;
    assert!(selection(&spec, &d, &raw, pin).is_err());
    d.open_join = false;
    d.profile_sequence = 3;
    assert!(selection(&spec, &d, &raw, pin).is_err());
}

#[test]
fn reject_unrelated_authorities_and_paths() {
    for path in [
        "@other.example",
        ".other.example/path",
        ":444/a",
        "/a?x",
        "/x#y",
        "/path\\escape",
        "/../issuer",
    ] {
        assert!(!test_url(&format!("https://{TEST}{path}"), "https", TEST));
    }
    assert!(test_url(&format!("wss://{TEST}:443/ws"), "wss", TEST));
}

fn lock() -> String {
    let service = build_self_contained_service_spec(
        "tiny-solver",
        ProtoFile {
            name: "solver.proto".into(),
            content: SOURCE.into(),
            path: None,
        },
    )
    .unwrap();
    format!(
        r#"[metadata]
version=2
[[dependency]]
name="tiny-solver"
alias="service"
actr_type="{SERVICE}"
fingerprint="{}"
files=[{{path="{PROTO}",fingerprint="{}"}}]
"#,
        service.fingerprint, service.protobufs[0].fingerprint
    )
}

#[test]
fn dependency_lock_has_one_exact_service_and_contract() {
    let mut spec = policy();
    let raw = lock();
    front_lock(raw.as_bytes(), &spec, "tiny-solver", SOURCE).unwrap();
    for bad in [
        raw.replace(PROTO, "wrong.proto"),
        raw.replace(SERVICE, FRONT),
        raw.replace("version=2", "version=1"),
        raw.replace("semantic:", "semantic:f"),
        raw.replace("alias=\"service\"", "alias=\"wrong\""),
        format!("{raw}[[dependency]]\nname='extra'\n"),
    ] {
        assert!(front_lock(bad.as_bytes(), &spec, "tiny-solver", SOURCE).is_err());
    }
    spec.routes.push("sample.Tiny.NotInContract".into());
    assert!(front_lock(raw.as_bytes(), &spec, "tiny-solver", SOURCE).is_err());
}

fn entry(path: &str, role: &str, media: &str, payload: &[u8]) -> Value {
    json!({"path":path,"role":role,"media-type":media,"size":payload.len(),
      "sha256":hex::encode(hash_bytes(payload))})
}

#[test]
fn authenticated_detached_metadata() -> Result<()> {
    let (mut deployment, mut profile) = fixture();
    let spec = policy();
    let signer = SigningKey::from_bytes(&[3; 32]);
    let key = signer.verifying_key();
    let guest = b"function main(){}";
    let lock = lock();
    let f: ActrPackageManifest = serde_json::from_value(json!({
        "format":"actr-package/2",
        "actr":{"publisher":"example.org","name":"tiny-front","version":"3.0.2"},
        "workload":{"profile":"keel.guest/1","entry":spec.front_entry,
                "keel":{"runtime":"js","guest-api":"keel.guest/1"}},
        "host":{"profile":"actr.host/1","api":"1.0.0","required-capabilities":["service.call"]},
        "dependencies":{"service":{"actr":"example.org/tiny-solver","version":"=2.3.4","contract":PROTO}},
        "signature":{"algorithm":"ed25519","key-id":"placeholder"},
        "files":[entry(&spec.front_entry,"workload","text/javascript",guest),
              entry(PROTO,"contract","text/plain",SOURCE.as_bytes()),
              entry("manifest.lock.toml","lock","application/toml",lock.as_bytes())]
    }))?;
    let front = pack_actr_package(&ActrPackOptions {
        manifest: f,
        signing_key: signer.clone(),
        payloads: [
            (spec.front_entry.clone(), guest.to_vec()),
            (PROTO.into(), SOURCE.as_bytes().to_vec()),
            ("manifest.lock.toml".into(), lock.into_bytes()),
        ]
        .into(),
    })?;
    let m: ActrPackageManifest = serde_json::from_value(json!({
        "format":"actr-package/2",
        "actr":{"publisher":"example.org","name":"tiny-solver","version":"2.3.4"},
        "workload":{"profile":"actr.container/1","entry":spec.oci,"rpc-contract":PROTO,
                "oci":{"digest":format!("sha256:{}","ab".repeat(32)),"platform":"linux/amd64",
                    "ipc":"actr.oci-ipc/1","args":[spec.entry]}},
        "host":{"profile":"actr.oci-host/1","api":"1.0.0",
                "required-capabilities":["gpu.cuda","fs.data.read-only","actr.receive"]},
        "signature":{"algorithm":"ed25519","key-id":compute_key_id(key.as_bytes())},
        "files":[entry(&spec.oci,"workload","application/x-tar",b"stub"),
          entry(PROTO,"contract","text/plain",SOURCE.as_bytes()),
          entry("contracts/privacy.toml","contract","application/toml",b"privacy"),
          entry(&spec.index,"resource","application/octet-stream",b"index"),
          entry("assets/weights/data","resource","application/octet-stream",b"data"),
          entry(&spec.runtime,"resource","application/octet-stream",b"runtime")]
    }))?;
    let manifest = m.to_toml()?;
    let signature = signer.sign(manifest.as_bytes()).to_bytes();
    let front_digest = hex::encode(hash_bytes(&front));
    deployment.package.front.as_mut().unwrap().sha256 = front_digest.clone();
    profile["packages"]["ui"]["sha256"] = json!(front_digest);
    let raw = signed(profile);
    deployment.realm_profile = Some(String::from_utf8(raw.clone())?);
    let verifier = SigningKey::from_bytes(&[7; 32]).verifying_key();
    let mut launch = Launch {
        spec: &spec,
        root: Path::new("/data/test"),
        run: Path::new("/data/test/run-1"),
        unit: "nahwa-test",
        uid: 1001,
        gid: 1001,
        guest_uid: 1002,
        guest_gid: 1002,
        relay_sha256: [4; 32],
        deployment: &deployment,
        profile: &raw,
        profile_sha256: hash_bytes(&raw),
        publisher: &key,
        verifier: &verifier,
        manifest: manifest.as_bytes(),
        signature: &signature,
        proto: SOURCE.as_bytes(),
    };
    let values = launch.metadata(&front)?;
    assert_eq!(values.len(), 10);
    let lookup = |name: &str| {
        values
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap()
            .1
            .as_slice()
    };
    assert_eq!(
        lookup("runtime.sha256"),
        hex::encode(launch.relay_sha256).as_bytes()
    );
    assert_eq!(lookup("profile.json"), raw);
    assert_eq!(lookup("front.actr"), front);
    for (name, target) in [("front.toml", SERVICE), ("actr.toml", FRONT)] {
        let document: toml::Value = toml::from_str(std::str::from_utf8(lookup(name))?)?;
        let rules = document["acl"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["type"].as_str(), Some(target));
        assert_eq!(rules[0]["realm"].as_str(), Some("self"));
    }
    let wire = signed_json::parse(lookup("deployment.json"))?;
    assert_eq!(lookup("contract.proto"), SOURCE.as_bytes());
    assert_eq!(wire["routes"], json!(spec.routes));
    assert_eq!(wire["front_mode"], "external");
    assert_eq!(wire["model_index"], spec.index);
    assert_eq!(wire["audience"], TEST);
    assert_eq!(wire["open_join"], false);
    assert_eq!(wire["profile_sequence"], 2);
    assert!(wire.get("service_href").is_none());
    let cfg: toml::Value = toml::from_str(std::str::from_utf8(lookup("actr.toml"))?)?;
    assert_eq!(
        cfg["deployment"]["realm"].as_str(),
        Some(deployment.realm.as_str())
    );
    assert!(launch.metadata(&front[..front.len() - 1]).is_err());
    let mut different = spec.clone();
    different.entry = "/app/other".into();
    assert!(
        Launch {
            spec: &different,
            ..launch
        }
        .metadata(&front)
        .is_err()
    );
    different = spec.clone();
    different.front_mode = "co-located".into();
    assert!(
        Launch {
            spec: &different,
            ..launch
        }
        .metadata(&front)
        .is_ok()
    );
    let original = launch.proto;
    launch.proto = b"unapproved";
    assert!(launch.metadata(&front).is_err());
    launch.proto = original;
    launch.signature = &[0; 64];
    assert!(launch.metadata(&front).is_err());
    Ok(())
}
