use super::*;
use actr_protocol::app_profile::sign_document;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;

const TEST: &str = "test.example";
const SERVICE: &str = "example.org/tiny-solver@2.3.4";
const CALLER: &str = "example.org/document-client@3.0.2";
const PROTO: &str = "schema/solver.proto";
const SOURCE: &str = r#"syntax="proto3";package sample;
message Data { uint32 id=1; }
service Tiny { rpc Solve(Data) returns (Data); rpc Other(Data) returns (Data); }"#;

fn policy() -> Workload {
    Workload {
        service: SERVICE.into(),
        caller_type: CALLER.into(),
        entry: "/app/tiny".into(),
        oci: "bin/tiny-solver.oci.tar".into(),
        contract: PROTO.into(),
        runtime_dir: "/opt/engine".into(),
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
    let service_href = format!("https://{TEST}/packages/{}.actr", "ab".repeat(32));
    let deployment: Deployment = serde_json::from_value(json!({
        "realm":format!("example@{TEST}"),
        "issuer":format!("https://{TEST}/issuer"),
        "signaling":format!("wss://{TEST}/signaling/ws"),
        "ice_urls":[], "service_href":service_href,
        "open_join":false, "profile_sequence":2, "generate_peer_acl":true,
        "cpu_millis":1000, "memory_bytes":1024, "storage_bytes":4096,
        "package":{
            "name":"runtime", "profile":"actr.container/1", "service":package(SERVICE,"ab".repeat(32)),
            "front":package(CALLER,"cd".repeat(32))
        }
    })).unwrap();
    let profile = json!({
        "schema":"actr.app/v1", "sequence":2,
        "app":{"name":deployment.realm,"display_name":"Example","status":"active","application_template_id":"example"},
        "issuer":{"url":deployment.issuer,"keys":[{"id":"1","algorithm":"Ed25519","public_key":STANDARD.encode([1u8;32]),"status":"active"}]},
        "provider":{"id":TEST,"ice":[],"signaling":[{"url":deployment.signaling,"priority":1,"control_plane_id":"test","ticket_audience":"test"}]},
        "policy":{"membership":"invite-only"},
        "issued_at":"2026-12-01T00:00:00Z",
        "primary_package":"solver","front_package":"ui",
        "packages":{
            "solver":{"href":service_href,"sha256":"ab".repeat(32),"type":SERVICE},
            "ui":{"href":format!("https://{TEST}/packages/{}.actr","cd".repeat(32)),
                  "sha256":"cd".repeat(32),"type":CALLER,"dependencies":{"service":"solver"}}
        }
    });
    (deployment, profile)
}

fn signed(mut p: Value) -> Vec<u8> {
    sign_document(&mut p, "test", &SigningKey::from_bytes(&[11; 32]));
    serde_json::to_vec(&p).unwrap()
}

#[test]
fn deployment_is_bound_to_current_profile_and_service() {
    let (mut d, p) = fixture();
    let raw = signed(p.clone());
    let spec = policy();
    let pin = hash_bytes(&raw);
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    selection(&spec, &d, &raw, pin).unwrap();
    let mut altered = policy();
    altered.caller_type = "example.org/other-client@3.0.2".into();
    assert!(selection(&altered, &d, &raw, pin).is_err());
    let mut absent = p.clone();
    absent.as_object_mut().unwrap().remove("front_package");
    absent["packages"].as_object_mut().unwrap().remove("ui");
    let missing = signed(absent);
    d.realm_profile = Some(String::from_utf8(missing.clone()).unwrap());
    assert!(selection(&spec, &d, &missing, hash_bytes(&missing)).is_err());
    let mut extended = p.clone();
    extended["packages"]["extra"] = p["packages"]["ui"].clone();
    let extra = signed(extended);
    d.realm_profile = Some(String::from_utf8(extra.clone()).unwrap());
    assert!(selection(&spec, &d, &extra, hash_bytes(&extra)).is_err());
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    let mut changed = raw.clone();
    changed.push(b' ');
    assert!(selection(&spec, &d, &changed, pin).is_err());
    for (pointer, replacement) in [
        ("/policy/membership", json!("open")),
        ("/sequence", json!(1)),
        ("/front_package", json!("solver")),
        ("/packages/ui/type", json!("example.org/other-client@3.0.2")),
        ("/packages/ui/type", json!(SERVICE)),
        ("/packages/ui/sha256", json!("dc".repeat(32))),
        ("/packages/ui/dependencies", json!({})),
        ("/packages/ui/dependencies", json!({"service":"ui"})),
        (
            "/packages/ui/dependencies",
            json!({"service":"solver","extra":"solver"}),
        ),
        ("/packages/ui/href", json!("file:///ui.actr")),
        ("/app/name", json!(format!("other@{TEST}"))),
        ("/app/status", json!("retired")),
        ("/provider/id", json!("unrelated.example")),
        ("/packages/solver/sha256", json!("dc".repeat(32))),
        ("/packages/solver/type", json!(CALLER)),
        (
            "/packages/solver/href",
            json!("https://test.example/other.actr"),
        ),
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
    d.generate_peer_acl = false;
    assert!(selection(&spec, &d, &raw, pin).is_err());
    d.generate_peer_acl = true;
    let front = d.package.front.take();
    assert!(selection(&spec, &d, &raw, pin).is_err());
    d.package.front = Some(d.package.service.clone());
    assert!(selection(&spec, &d, &raw, pin).is_err());
    d.package.front = front;
    let mut replaced = d.clone();
    replaced.package.front.as_mut().unwrap().sha256 = "ef".repeat(32);
    assert!(selection(&spec, &replaced, &raw, pin).is_err());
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

#[test]
fn reject_legacy_placement_and_unbounded_caller_types() {
    let v = json!(policy());
    for name in ["front_mode", "front", "front_entry", "dependency"] {
        let mut legacy = v.clone();
        legacy[name] = json!("legacy");
        assert!(serde_json::from_value::<Workload>(legacy).is_err());
    }
    for caller in ["", "*", SERVICE, "example.org/caller@*"] {
        let mut spec = policy();
        spec.caller_type = caller.into();
        assert!(spec.validate().is_err());
    }
}

fn entry(path: &str, role: &str, media: &str, payload: &[u8]) -> Value {
    json!({"path":path,"role":role,"media-type":media,"size":payload.len(),
      "sha256":hex::encode(hash_bytes(payload))})
}

#[test]
fn authenticated_detached_metadata() -> Result<()> {
    let (mut deployment, profile) = fixture();
    let spec = policy();
    let signer = SigningKey::from_bytes(&[3; 32]);
    let key = signer.verifying_key();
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
        hardware_profile: [8; 32],
        instance: uuid::Uuid::new_v4(),
        deployment_digest: [9; 32],
        publisher: &key,
        verifier: &verifier,
        manifest: manifest.as_bytes(),
        signature: &signature,
        proto: SOURCE.as_bytes(),
    };
    let values = launch.metadata()?;
    assert_eq!(values.len(), 8);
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
    assert!(!values.iter().any(|(name, _)| name.starts_with("front.")));
    let document: toml::Value = toml::from_str(std::str::from_utf8(lookup("actr.toml"))?)?;
    let rules = document["acl"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["type"].as_str(), Some(CALLER));
    assert_eq!(rules[0]["realm"].as_str(), Some("self"));
    let wire = signed_json::parse(lookup("deployment.json"))?;
    assert_eq!(lookup("contract.proto"), SOURCE.as_bytes());
    assert_eq!(wire["routes"], json!(spec.routes));
    assert!(wire.get("front_mode").is_none());
    assert!(wire["package"].get("front").is_none());
    assert_eq!(wire["format"], "nahwa.managed-service/3");
    assert!(wire.get("caller_type").is_none());
    assert_eq!(
        wire["hardware_profile"],
        hex::encode(launch.hardware_profile)
    );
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
    let mut different = spec.clone();
    different.entry = "/app/other".into();
    assert!(
        Launch {
            spec: &different,
            ..launch
        }
        .metadata()
        .is_err()
    );
    different = spec.clone();
    different.routes.push("sample.Tiny.NotInContract".into());
    assert!(
        Launch {
            spec: &different,
            ..launch
        }
        .metadata()
        .is_err()
    );
    let original = launch.proto;
    launch.proto = b"unapproved";
    assert!(launch.metadata().is_err());
    launch.proto = original;
    launch.signature = &[0; 64];
    assert!(launch.metadata().is_err());
    Ok(())
}
