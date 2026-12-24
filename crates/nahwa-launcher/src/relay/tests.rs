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
        "ice_urls":[], "service_href":service_href, "package_ref":"solver",
        "open_join":false, "profile_sequence":2, "generate_peer_acl":true,
        "cpu_millis":1000, "memory_bytes":1024, "storage_bytes":4096,
        "package":{
            "name":"runtime", "profile":"actr.container/1", "service":package(SERVICE,"ab".repeat(32))
        }
    })).unwrap();
    let profile = json!({
        "schema":"actr.app/v1", "sequence":2,
        "app":{"name":deployment.realm,"display_name":"Example","status":"active","application_template_id":"example"},
        "issuer":{"url":deployment.issuer,"keys":[{"id":"1","algorithm":"Ed25519","public_key":STANDARD.encode([1u8;32]),"status":"active"}]},
        "provider":{"id":TEST,"ice":[],"signaling":[{"url":deployment.signaling,"priority":1,"control_plane_id":"test","ticket_audience":"test"}]},
        "policy":{"membership":"invite-only"},
        "verifier":{"url":format!("https://{TEST}/verifier/v1"),
            "public_key":hex::encode(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes()),
            "policy_digest":hex::encode([6; 32])},
        "issued_at":"2026-12-01T00:00:00Z",
        "primary_package":"solver","front_package":"ui",
        "packages":{
            "solver":{"href":service_href,"sha256":"ab".repeat(32),"type":SERVICE,"measured_rpc":true},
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

#[cfg(target_os = "linux")]
#[test]
fn relay_has_no_fixed_lifetime_and_retains_workload_fencing() {
    let spec = policy();
    let (deployment, _) = fixture();
    let key = SigningKey::from_bytes(&[3; 32]).verifying_key();
    let launch = Launch {
        spec: &spec,
        root: Path::new("/data/nahwa-test"),
        run: Path::new("/data/nahwa-test/run"),
        credential: Some(Path::new("/data/nahwa-test/control/realm-client.json")),
        unit: "nahwa-test",
        uid: 1001,
        gid: 1001,
        guest_uid: 1002,
        guest_gid: 1002,
        guest_log: false,
        relay_sha256: [0; 32],
        deployment: &deployment,
        target_package: "solver",
        profile: b"",
        profile_sha256: [0; 32],
        hardware_profile: [0; 32],
        instance: uuid::Uuid::nil(),
        deployment_digest: [0; 32],
        publisher: &key,
        verifier: &key,
        manifest: b"",
        signature: b"",
        proto: b"",
        privacy: b"",
        lock: None,
        dep_contracts: &BTreeMap::new(),
    };
    let parent = "nahwa-test-parent.service";
    for owner in [Some(parent), None] {
        let command = linux::command(
            &launch,
            "nahwa-test-relay.service",
            "192.0.2.1".parse().unwrap(),
            owner,
        );
        let args: Vec<_> = command.as_std().get_args().collect();
        for required in [
            "--collect",
            "--service-type=exec",
            "--unit=nahwa-test-relay.service",
            "--uid=1001",
            "--gid=1001",
        ] {
            assert!(
                args.iter().any(|arg| *arg == required),
                "missing {required}"
            );
        }
        let properties: Vec<_> = args
            .windows(2)
            .filter(|pair| pair[0] == "-p")
            .map(|pair| pair[1].to_str().unwrap())
            .collect();
        assert!(!properties.iter().any(|p| p.starts_with("RuntimeMax")));
        assert_eq!(
            properties.iter().find(|p| p.starts_with("BindsTo=")),
            owner.map(|_| &"BindsTo=nahwa-test-parent.service")
        );
        for required in [
            "KillMode=control-group",
            "TimeoutStartSec=15",
            "TimeoutStopSec=12",
            "UMask=0027",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "PrivateDevices=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "ProtectProc=invisible",
            "LimitCORE=0",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "IPAddressAllow=192.0.2.1",
            "TemporaryFileSystem=/data:ro,nosuid,nodev,mode=0755",
            "BindReadOnlyPaths=/data/nahwa-test/tools/actr /data/nahwa-test/run/managed /data/nahwa-test/control/test.hosts:/etc/hosts",
            "BindPaths=/data/nahwa-test/run/hyper/state /data/nahwa-test/run/hyper/ipc /data/nahwa-test/actor-state",
            "ReadWritePaths=/data/nahwa-test/run/hyper/state /data/nahwa-test/run/hyper/ipc /data/nahwa-test/actor-state",
            "LoadCredential=realm-client.json:/data/nahwa-test/control/realm-client.json",
        ] {
            assert!(properties.contains(&required), "missing {required}");
        }
    }
}

#[test]
fn deployment_is_bound_to_current_profile_and_service() {
    let (mut d, p) = fixture();
    let raw = signed(p.clone());
    let spec = policy();
    let pin = hash_bytes(&raw);
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    assert_eq!(
        selection(&spec, &d, "solver", &raw, pin).unwrap().1,
        [CALLER]
    );
    let mut absent = p.clone();
    absent.as_object_mut().unwrap().remove("front_package");
    absent["packages"].as_object_mut().unwrap().remove("ui");
    let missing = signed(absent);
    d.realm_profile = Some(String::from_utf8(missing.clone()).unwrap());
    assert!(selection(&spec, &d, "solver", &missing, hash_bytes(&missing)).is_err());
    let mut extended = p.clone();
    extended["packages"]["extra"] = p["packages"]["ui"].clone();
    let extra = signed(extended);
    d.realm_profile = Some(String::from_utf8(extra.clone()).unwrap());
    assert_eq!(
        selection(&spec, &d, "solver", &extra, hash_bytes(&extra))
            .unwrap()
            .1,
        [CALLER]
    );
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    let mut changed = raw.clone();
    changed.push(b' ');
    assert!(selection(&spec, &d, "solver", &changed, pin).is_err());
    for (pointer, replacement) in [
        ("/policy/membership", json!("open")),
        ("/sequence", json!(1)),
        ("/front_package", json!("solver")),
        ("/packages/ui/type", json!(SERVICE)),
        ("/packages/ui/href", json!("file:///ui.actr")),
        ("/app/name", json!(format!("other@{TEST}"))),
        ("/app/status", json!("retired")),
        ("/provider/id", json!("unrelated.example")),
        ("/packages/solver/sha256", json!("dc".repeat(32))),
        ("/packages/solver/type", json!(CALLER)),
        ("/packages/solver/measured_rpc", json!(false)),
        ("/packages/solver/measured_rpc", json!("true")),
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
            selection(&spec, &d, "solver", &bad, hash_bytes(&bad)).is_err(),
            "{pointer}"
        );
    }
    for key in ["verifier", "measured_rpc"] {
        let mut bad = p.clone();
        if key == "verifier" {
            bad.as_object_mut().unwrap().remove(key);
        } else {
            bad["packages"]["solver"]
                .as_object_mut()
                .unwrap()
                .remove(key);
        }
        let bad = signed(bad);
        d.realm_profile = Some(String::from_utf8(bad.clone()).unwrap());
        assert!(selection(&spec, &d, "solver", &bad, hash_bytes(&bad)).is_err());
    }
    assert!(selection(&spec, &d, "solver", &raw, pin).is_err());
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    d.open_join = true;
    assert!(selection(&spec, &d, "solver", &raw, pin).is_err());
    let mut open_profile: Value = serde_json::from_slice(&raw).unwrap();
    open_profile["policy"]["membership"] = json!("open");
    let open_raw = signed(open_profile);
    let open_pin = hash_bytes(&open_raw);
    d.realm_profile = Some(String::from_utf8(open_raw.clone()).unwrap());
    d.open_join = false;
    assert!(selection(&spec, &d, "solver", &open_raw, open_pin).is_err());
    d.open_join = true;
    assert!(selection(&spec, &d, "solver", &open_raw, open_pin).is_ok());
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    d.open_join = false;
    d.generate_peer_acl = false;
    assert!(selection(&spec, &d, "solver", &raw, pin).is_err());
    d.generate_peer_acl = true;
    d.package.front = Some(d.package.service.clone());
    assert!(selection(&spec, &d, "solver", &raw, pin).is_err());
    d.package.front = None;
    for target in ["missing", "ui"] {
        assert!(selection(&spec, &d, target, &raw, pin).is_err());
    }
    d.streaming_https.insert(
        "remote".into(),
        serde_json::from_value(
            json!({"url":"https://example.org", "method":"GET", "data_classes":[]}),
        )
        .unwrap(),
    );
    assert!(selection(&spec, &d, "solver", &raw, pin).is_err());
    d.streaming_https.clear();
    d.profile_sequence = 3;
    assert!(selection(&spec, &d, "solver", &raw, pin).is_err());
}

#[test]
fn non_primary_target_only_allows_an_approved_direct_front() {
    let (mut d, mut p) = fixture();
    let backend = "example.org/orchestrator@1.0.0";
    p["primary_package"] = json!("main");
    p["packages"]["main"] = json!({
        "href":format!("https://{TEST}/packages/{}.actr", "de".repeat(32)),
        "sha256":"de".repeat(32),"type":backend,"dependencies":{"model":"solver"}
    });
    p["packages"]["ui"]["dependencies"] = json!({"service":"main"});
    let raw = signed(p.clone());
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    assert!(
        selection(&policy(), &d, "solver", &raw, hash_bytes(&raw))
            .unwrap()
            .1
            .is_empty()
    );

    // A transitive dependency does not authorize the Front. A direct edge
    // admits it, while unbound Service peers remain denied.
    p["packages"]["ui"]["dependencies"]["model"] = json!("solver");
    let raw = signed(p.clone());
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    assert_eq!(
        selection(&policy(), &d, "solver", &raw, hash_bytes(&raw))
            .unwrap()
            .1,
        [CALLER]
    );

    p["packages"]["main"]["dependencies"] = json!({});
    p["packages"]["ui"]["dependencies"] = json!({"service":"main"});
    let raw = signed(p.clone());
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    assert!(
        selection(&policy(), &d, "solver", &raw, hash_bytes(&raw))
            .unwrap()
            .1
            .is_empty()
    );

    // Type-only ACLs cannot represent mixed permissions for two references.
    p["packages"]["main"]["dependencies"] = json!({"model":"solver"});
    p["packages"]["alias"] = p["packages"]["main"].clone();
    p["packages"]["alias"]["dependencies"] = json!({});
    let raw = signed(p);
    d.realm_profile = Some(String::from_utf8(raw.clone()).unwrap());
    assert!(selection(&policy(), &d, "solver", &raw, hash_bytes(&raw)).is_err());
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
fn reject_legacy_placement_and_unbounded_service_types() {
    let v = json!(policy());
    for name in [
        "front_mode",
        "front",
        "front_entry",
        "dependency",
        "caller_type",
    ] {
        let mut legacy = v.clone();
        legacy[name] = json!("legacy");
        assert!(serde_json::from_value::<Workload>(legacy).is_err());
    }
    for service in ["", "*", "example.org/service@*"] {
        let mut spec = policy();
        spec.service = service.into();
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
        credential: Some(Path::new(
            "/data/test/control/test-operation/realm-client.json",
        )),
        unit: "nahwa-test",
        uid: 1001,
        gid: 1001,
        guest_uid: 1002,
        guest_gid: 1002,
        guest_log: false,
        relay_sha256: [4; 32],
        deployment: &deployment,
        target_package: "solver",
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
        privacy: b"privacy",
        lock: None,
        dep_contracts: &BTreeMap::new(),
    };
    let values = launch.metadata()?;
    assert_eq!(
        Launch {
            guest_log: true,
            ..launch
        }
        .metadata()
        .unwrap_err()
        .to_string(),
        "Guest log differs from signed authorization"
    );
    assert_eq!(values.len(), 9);
    let lookup = |name: &str| {
        values
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap()
            .1
            .as_slice()
    };
    assert_eq!(lookup("privacy.toml"), b"privacy");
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
    assert_eq!(wire["format"], "nahwa.managed-service/4");
    assert_eq!(wire["target_package"], "solver");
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
    different.oci = "bin/other.oci.tar".into();
    assert!(
        Launch {
            spec: &different,
            ..launch
        }
        .metadata()
        .is_err()
    );
    different = spec.clone();
    different.entry = "/app/other".into();
    Launch {
        spec: &different,
        ..launch
    }
    .metadata()?;
    different = spec.clone();
    different.routes.push("sample.Tiny.NotInContract".into());
    Launch {
        spec: &different,
        ..launch
    }
    .metadata()?;
    different.routes.clear();
    Launch {
        spec: &different,
        ..launch
    }
    .metadata()?;
    let original = launch.proto;
    launch.proto = b"unapproved";
    assert!(launch.metadata().is_err());
    launch.proto = original;
    launch.signature = &[0; 64];
    assert!(launch.metadata().is_err());
    launch.signature = &signature;

    let (mut no_peer_deployment, mut no_peer_profile) = fixture();
    no_peer_profile["packages"]["ui"]["dependencies"] = json!({});
    let no_peer_raw = signed(no_peer_profile);
    no_peer_deployment.realm_profile = Some(String::from_utf8(no_peer_raw.clone())?);
    let no_peer = Launch {
        deployment: &no_peer_deployment,
        profile: &no_peer_raw,
        profile_sha256: hash_bytes(&no_peer_raw),
        ..launch
    }
    .metadata()?;
    let config = no_peer
        .iter()
        .find(|(name, _)| *name == "actr.toml")
        .unwrap();
    let config: toml::Value = toml::from_str(std::str::from_utf8(&config.1)?)?;
    assert!(config["acl"]["rules"].as_array().unwrap().is_empty());

    let (mut open_deployment, mut open_profile) = fixture();
    open_deployment.open_join = true;
    open_profile["policy"]["membership"] = json!("open");
    let open_raw = signed(open_profile);
    open_deployment.realm_profile = Some(String::from_utf8(open_raw.clone())?);
    let open_meta = Launch {
        credential: None,
        deployment: &open_deployment,
        profile: &open_raw,
        profile_sha256: hash_bytes(&open_raw),
        ..launch
    }
    .metadata()?;
    let open_wire = signed_json::parse(
        open_meta
            .iter()
            .find(|(name, _)| *name == "deployment.json")
            .unwrap()
            .1
            .as_slice(),
    )?;
    assert_eq!(open_wire["open_join"], true);

    let (mut verifier_deployment, mut verifier_profile) = fixture();
    verifier_profile["verifier"] = json!({
        "url": format!("https://{TEST}/verifier/v1"),
        "public_key": hex::encode(verifier.as_bytes()),
        "policy_digest": hex::encode([6; 32])
    });
    let verifier_raw = signed(verifier_profile.clone());
    verifier_deployment.realm_profile = Some(String::from_utf8(verifier_raw.clone())?);
    let values = Launch {
        deployment: &verifier_deployment,
        profile: &verifier_raw,
        profile_sha256: hash_bytes(&verifier_raw),
        ..launch
    }
    .metadata()?;
    let (_, config) = values
        .iter()
        .find(|(name, _)| *name == "actr.toml")
        .unwrap();
    let config: toml::Value = toml::from_str(std::str::from_utf8(config)?)?;
    assert_eq!(
        config["verifier"]["url"].as_str(),
        Some(format!("https://{TEST}/verifier/v1").as_str())
    );
    assert_eq!(
        config["verifier"]["public_key"].as_str(),
        Some(hex::encode(verifier.as_bytes()).as_str())
    );
    assert_eq!(
        config["verifier"]["policy_digest"].as_str(),
        Some(hex::encode([6; 32]).as_str())
    );
    assert_eq!(config["verifier"]["profile_sequence"].as_integer(), Some(2));

    assert!(config.get("webrtc").is_none());

    let mut ice_deployment = verifier_deployment.clone();
    ice_deployment.ice_urls = vec![
        format!("stun:{TEST}:13478"),
        format!("turn:{TEST}:13478"),
        format!("turns:{TEST}:13479"),
    ];
    let ice_values = Launch {
        deployment: &ice_deployment,
        profile: &verifier_raw,
        profile_sha256: hash_bytes(&verifier_raw),
        ..launch
    }
    .metadata()?;
    let (_, ice_cfg) = ice_values
        .iter()
        .find(|(name, _)| *name == "actr.toml")
        .unwrap();
    let ice_cfg: toml::Value = toml::from_str(std::str::from_utf8(ice_cfg)?)?;
    assert_eq!(
        ice_cfg["webrtc"]["stun_urls"].as_array().unwrap(),
        &[toml::Value::String(format!("stun:{TEST}:13478"))]
    );
    assert_eq!(
        ice_cfg["webrtc"]["turn_urls"].as_array().unwrap(),
        &[
            toml::Value::String(format!("turn:{TEST}:13478")),
            toml::Value::String(format!("turns:{TEST}:13479")),
        ]
    );

    let wrong_verifier = SigningKey::from_bytes(&[8; 32]).verifying_key();
    verifier_profile["verifier"]["public_key"] = json!(hex::encode(wrong_verifier.as_bytes()));
    let wrong_raw = signed(verifier_profile);
    verifier_deployment.realm_profile = Some(String::from_utf8(wrong_raw.clone())?);
    assert!(
        Launch {
            deployment: &verifier_deployment,
            profile: &wrong_raw,
            profile_sha256: hash_bytes(&wrong_raw),
            ..launch
        }
        .metadata()
        .is_err()
    );
    Ok(())
}
