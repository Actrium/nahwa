//! Validate an independently administered OS release and its host inventory.
//!
//! The approval directory is a local trust input. Its release key and policy
//! are never selected from the attestation or from the workload being checked.
//! Callers must still authenticate the boot evidence and current deployment.
use actr_protocol::{app_profile::jcs, signed_json, verifier::hash_bytes};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// Chosen by independent verifier configuration, never by the release itself.
#[derive(Clone, Copy)]
pub(super) enum TrustBinding {
    Operator(VerifyingKey),
    FreshAsp { profile_sha256: [u8; 32] },
}

/// Values obtained from the authenticated deployment and independently
/// approved reference. The generation floor must survive verifier restarts.
pub(super) struct Expected {
    pub reference_sha256: [u8; 32],
    pub inventory_sha256: [u8; 32],
    pub trust: TrustBinding,
    /// UKI, kernel, load options, and initrd, in this order.
    pub boot_pins: [[u8; 48]; 4],
    pub minimum_generation: u64,
}

/// Current, locally approved release facts for the verifier's signed commitment.
pub(super) struct Snapshot {
    pub generation: u64,
    pub version: String,
    pub statement_sha256: [u8; 32],
    pub debug_enabled: Option<bool>,
    pub manifest_sha256: [u8; 32],
    pub manifest: Vec<u8>,
    pub inventory: Vec<u8>,
}

/// Root-owned policy files must remain protected by the verifier host.
pub(super) struct BaselinePolicy {
    directory: PathBuf,
    authority_directory: PathBuf,
    floor_directory: Option<PathBuf>,
    owner: u32,
}

/// Administrator-managed state, maintained independently of the deployment.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityRecord {
    generation: u64,
    sha256: String,
    state: ApprovalState,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    format: String,
    state: ApprovalState,
    generation: u64,
    issued_ms: u64,
    os_version: String,
    os_release_sha256: String,
    attestation_sha256: String,
    reference_sha256: String,
    inventory_sha256: String,
    release_key_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ApprovalState {
    Active,
    Revoked,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Boot {
    pe_sha384: String,
    kernel_pe_sha384: String,
    load_options_sha384: String,
    initrd_sha384: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    format: String,
    os_version: String,
    architecture: String,
    platform: String,
    profile: String,
    admission: String,
    debug_enabled: Option<bool>,
    os_release_sha256: String,
    image_sha256: String,
    rootfs_verity_sha256: String,
    runtime_version: String,
    runtime_manifest_sha256: String,
    runtime_binary_sha256: String,
    runtime_squashfs_sha256: String,
    runtime_verity_tree_sha256: String,
    runtime_verity_sha256: String,
    provision_trust_sha256: String,
    boot_reference: Boot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionTrust {
    format: String,
    operator: String,
    tools: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FreshAspProvisionTrust {
    format: String,
    asp_profile_sha256: String,
    tools: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryFile {
    inventory: Inventory,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    tools: BTreeMap<String, String>,
    drivers: BTreeMap<String, String>,
    policy: String,
    workload: String,
    smi: String,
    nvat: String,
    nvat_library: String,
    kernel: String,
    device: String,
    driver: String,
    driver_version: String,
    umoci: String,
}

fn digest<const N: usize>(value: &str) -> Result<[u8; N]> {
    ensure!(
        value.len() == N * 2
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid approved digest"
    );
    let mut output = [0; N];
    hex::decode_to_slice(value, &mut output)?;
    ensure!(output != [0; N], "empty approved digest");
    Ok(output)
}

fn version(value: &str) -> bool {
    if value.len() > 64 || !value.is_ascii() || value.contains('+') {
        return false;
    }
    let (main, pre) = match value.split_once('-') {
        Some((main, pre)) => (main, Some(pre)),
        None => (value, None),
    };
    let digits = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    };
    let parts: Vec<_> = main.split('.').collect();
    parts.len() == 3
        && parts.into_iter().all(digits)
        && pre.is_none_or(|part| {
            part.split('.').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    && (!segment.bytes().all(|byte| byte.is_ascii_digit()) || digits(segment))
            })
        })
}

fn canonical<T: for<'de> Deserialize<'de>>(raw: &[u8]) -> Result<T> {
    let body = raw
        .strip_suffix(b"\n")
        .context("missing canonical terminator")?;
    ensure!(body.is_ascii(), "non-ASCII authority document");
    let mut value = signed_json::parse(body)?;
    value.sort_all_objects();
    ensure!(
        serde_json::to_vec(&value)? == body,
        "noncanonical authority document"
    );
    Ok(serde_json::from_value(value)?)
}

fn identity(md: &fs::Metadata) -> (u64, u64, i64, i64, u64) {
    (md.dev(), md.ino(), md.ctime(), md.ctime_nsec(), md.len())
}

fn directory(path: &Path, owner: u32) -> Result<()> {
    ensure!(
        path.is_absolute() && path.canonicalize()? == path,
        "noncanonical authority path"
    );
    for ancestor in path.ancestors() {
        let metadata = ancestor.symlink_metadata()?;
        ensure!(
            metadata.is_dir()
                && (metadata.uid() == 0 || metadata.uid() == owner)
                && (metadata.mode() & 0o022 == 0
                    || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0)),
            "unprotected authority directory"
        );
    }
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.uid() == owner && metadata.mode() & 0o022 == 0,
        "untrusted authority owner"
    );
    Ok(())
}

fn read(root: &Path, name: &str, owner: u32, limit: u64) -> Result<Vec<u8>> {
    let path = root.join(name);
    let before = path.symlink_metadata()?;
    ensure!(
        before.is_file()
            && before.uid() == owner
            && before.nlink() == 1
            && before.mode() & 0o022 == 0
            && (1..=limit).contains(&before.len()),
        "untrusted authority file"
    );
    let file = File::open(&path)?;
    let opened = file.metadata()?;
    ensure!(
        identity(&before) == identity(&opened),
        "authority file changed"
    );
    let mut raw = Vec::new();
    (&file).take(limit + 1).read_to_end(&mut raw)?;
    let after = file.metadata()?;
    let current = path.symlink_metadata()?;
    ensure!(
        identity(&opened) == identity(&after)
            && identity(&opened) == identity(&current)
            && current.is_file()
            && current.uid() == owner
            && current.nlink() == 1
            && current.mode() & 0o022 == 0
            && raw.len() as u64 == opened.len(),
        "authority file changed during reading"
    );
    Ok(raw)
}

impl BaselinePolicy {
    /// Open a directory configured by the verifier administrator. Release
    /// public-key enrollment happens independently of attestation download.
    pub(super) fn open(path: &Path, service: uuid::Uuid) -> Result<Self> {
        ensure!(!service.is_nil(), "invalid authority service");
        let authority = Path::new("/var/lib/nahwa-verifier/authority").join(service.to_string());
        let mut policy = Self::open_owned(path, &authority, 0)?;
        policy.floor_directory =
            Some(Path::new("/var/lib/nahwa-verifier/floors").join(service.to_string()));
        Ok(policy)
    }

    fn open_owned(path: &Path, authority: &Path, owner: u32) -> Result<Self> {
        ensure!(
            path.is_absolute()
                && authority.is_absolute()
                && path.components().all(|part| matches!(
                    part,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                ))
                && authority.components().all(|part| matches!(
                    part,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                ))
                && !authority.starts_with(path)
                && !path.starts_with(authority),
            "invalid or overlapping authority paths"
        );
        Ok(Self {
            directory: path.to_owned(),
            authority_directory: authority.to_owned(),
            floor_directory: None,
            owner,
        })
    }

    fn check_floor(&self, authority: &[u8]) -> Result<()> {
        if let Some(floor) = &self.floor_directory {
            directory(floor, self.owner)?;
            ensure!(
                floor.metadata()?.dev() != self.authority_directory.metadata()?.dev()
                    && read(floor, "baseline.json", self.owner, 8192)? == authority,
                "baseline rollback or incomplete update"
            );
        }
        Ok(())
    }

    /// Re-read protected policy and independently verify every signed input.
    /// Caller also checks the TDX Quote, CCEL and live lease on every use.
    pub(super) fn check(&self, expected: &Expected, now_ms: u64) -> Result<Snapshot> {
        directory(&self.directory, self.owner)?;
        directory(&self.authority_directory, self.owner)?;
        ensure!(
            expected.minimum_generation > 0
                && expected.reference_sha256 != [0; 32]
                && expected.inventory_sha256 != [0; 32]
                && match expected.trust {
                    TrustBinding::Operator(operator) => !operator.is_weak(),
                    TrustBinding::FreshAsp { profile_sha256 } => profile_sha256 != [0; 32],
                }
                && expected.boot_pins.iter().all(|pin| *pin != [0; 48]),
            "missing independent approval"
        );
        let authority_raw = read(&self.authority_directory, "baseline.json", self.owner, 8192)?;
        self.check_floor(&authority_raw)?;
        let authority: AuthorityRecord =
            serde_json::from_slice(&authority_raw).context("invalid baseline authority state")?;
        let approval_raw = read(&self.directory, "approval.json", self.owner, 8192)?;
        let approval: Approval = canonical(&approval_raw)?;
        ensure!(
            approval.format == "nahwa.os-baseline-approval/2"
                && approval.generation >= expected.minimum_generation
                && approval.generation > 0
                && approval.issued_ms > 0
                && approval.issued_ms <= now_ms
                && version(&approval.os_version),
            "invalid local release approval"
        );
        ensure!(
            authority.generation == approval.generation
                && digest::<32>(&authority.sha256)? == hash_bytes(&approval_raw),
            "baseline approval differs from authority state"
        );
        ensure!(
            matches!(authority.state, ApprovalState::Active),
            "OS release revoked"
        );
        ensure!(
            matches!(approval.state, ApprovalState::Active),
            "OS release approval is not active"
        );
        ensure!(
            digest::<32>(&approval.reference_sha256)? == expected.reference_sha256
                && digest::<32>(&approval.inventory_sha256)? == expected.inventory_sha256,
            "deployment differs from independently approved baseline"
        );

        let key_raw = read(&self.directory, "release.pub", self.owner, 65)?;
        let encoded = std::str::from_utf8(&key_raw)?
            .strip_suffix('\n')
            .context("missing key terminator")?;
        let release_key = VerifyingKey::from_bytes(&digest::<32>(encoded)?)?;
        ensure!(
            !release_key.is_weak()
                && match expected.trust {
                    TrustBinding::Operator(operator) => release_key != operator,
                    TrustBinding::FreshAsp { .. } => true,
                }
                && hash_bytes(release_key.as_bytes())
                    == digest::<32>(&approval.release_key_sha256)?,
            "unapproved OS release key"
        );
        let statement = read(&self.directory, "attestation.json", self.owner, 65536)?;
        let signature = read(&self.directory, "attestation.sig", self.owner, 64)?;
        ensure!(
            hash_bytes(&statement) == digest::<32>(&approval.attestation_sha256)?,
            "unapproved release statement"
        );
        release_key.verify_strict(&statement, &Signature::from_slice(&signature)?)?;
        let att: Attestation = canonical(&statement)?;
        ensure!(
            att.format == "nahwa.os-attestation/1"
                && att.os_version == approval.os_version
                && att.architecture == "x86-64"
                && att.platform == "tdx"
                && att.profile == "oci_gpu"
                && att.admission == "none"
                && version(&att.runtime_version)
                && att.os_release_sha256 == approval.os_release_sha256,
            "inconsistent OS release statement"
        );
        for field in [
            &att.os_release_sha256,
            &att.image_sha256,
            &att.rootfs_verity_sha256,
            &att.runtime_manifest_sha256,
            &att.runtime_binary_sha256,
            &att.runtime_squashfs_sha256,
            &att.runtime_verity_tree_sha256,
            &att.runtime_verity_sha256,
        ] {
            digest::<32>(field)?;
        }
        let boots = [
            &att.boot_reference.pe_sha384,
            &att.boot_reference.kernel_pe_sha384,
            &att.boot_reference.load_options_sha384,
            &att.boot_reference.initrd_sha384,
        ];
        for (field, expected_pin) in boots.into_iter().zip(expected.boot_pins) {
            ensure!(
                digest::<48>(field)? == expected_pin,
                "unapproved boot reference"
            );
        }

        let manifest = read(&self.directory, "provision-trust.json", self.owner, 16384)?;
        let manifest_sha256 = digest::<32>(&att.provision_trust_sha256)?;
        ensure!(
            hash_bytes(&manifest) == manifest_sha256,
            "unapproved provision trust manifest"
        );
        let tools = match expected.trust {
            TrustBinding::Operator(expected_operator) => {
                let trust: ProvisionTrust = canonical(&manifest)?;
                let operator = VerifyingKey::from_bytes(&digest::<32>(&trust.operator)?)?;
                ensure!(
                    trust.format == "nahwa.provision-trust/1"
                        && !operator.is_weak()
                        && operator == expected_operator,
                    "unapproved deployment operator"
                );
                trust.tools
            }
            TrustBinding::FreshAsp { profile_sha256 } => {
                let trust: FreshAspProvisionTrust = canonical(&manifest)?;
                ensure!(
                    att.debug_enabled == Some(true)
                        && trust.format == "nahwa.provision-trust/2"
                        && digest::<32>(&trust.asp_profile_sha256)? == profile_sha256,
                    "unapproved fresh ASP profile or non-debug release"
                );
                trust.tools
            }
        };
        ensure!(
            tools.get("actr") == Some(&att.runtime_binary_sha256),
            "runtime executable differs from the signed OS release"
        );
        let inventory = read(&self.directory, "inventory.json", self.owner, 524288)?;
        let inventory_value = signed_json::parse(&inventory)?;
        let wrapper: InventoryFile = serde_json::from_value(inventory_value.clone())?;
        let inventory = jcs(&inventory_value["inventory"]).into_bytes();
        let calculated = hash_bytes(&inventory);
        ensure!(
            calculated == digest::<32>(&wrapper.sha256)? && calculated == expected.inventory_sha256,
            "inventory digest differs from deployment"
        );
        verify_inventory(&tools, &wrapper.inventory)?;

        ensure!(
            read(&self.directory, "approval.json", self.owner, 8192)? == approval_raw
                && read(&self.directory, "release.pub", self.owner, 65)? == key_raw
                && read(&self.authority_directory, "baseline.json", self.owner, 8192)?
                    == authority_raw,
            "release approval changed during verification"
        );
        directory(&self.directory, self.owner)?;
        directory(&self.authority_directory, self.owner)?;
        self.check_floor(&authority_raw)?;
        Ok(Snapshot {
            generation: approval.generation,
            version: approval.os_version,
            statement_sha256: hash_bytes(&statement),
            debug_enabled: att.debug_enabled,
            manifest_sha256,
            manifest,
            inventory,
        })
    }
}

fn verify_inventory(trusted_tools: &BTreeMap<String, String>, inventory: &Inventory) -> Result<()> {
    let roles = [
        "actr",
        "agent/actr",
        "launcher/actr",
        "actr-oci-supervisor",
        "bwrap",
        "syd-oci",
        "jit-guard",
        "nahwa-collector",
        "seccomp/lib/libseccomp.so.2",
        "nvat/usr/bin/nvattest",
        "nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2",
    ];
    ensure!(
        trusted_tools.len() == roles.len()
            && inventory.tools.len() == roles.len() + 1
            && inventory.tools.contains_key("cdi.json"),
        "incomplete or unexpected host tool inventory"
    );
    for name in roles {
        let pin = trusted_tools
            .get(name)
            .context("missing approved host tool")?;
        digest::<32>(pin)?;
        ensure!(
            inventory.tools.get(name) == Some(pin),
            "host tool differs from OS release"
        );
    }
    digest::<32>(&inventory.tools["cdi.json"])?;
    ensure!(
        !inventory.drivers.is_empty() && inventory.drivers.len() <= 64,
        "invalid driver inventory"
    );
    for (name, pin) in &inventory.drivers {
        ensure!(
            (1..=128).contains(&name.len())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-+".contains(&byte)),
            "invalid driver name"
        );
        digest::<32>(pin)?;
    }
    for pin in [
        &inventory.policy,
        &inventory.workload,
        &inventory.smi,
        &inventory.nvat,
        &inventory.nvat_library,
        &inventory.device,
        &inventory.driver,
        &inventory.umoci,
    ] {
        digest::<32>(pin)?;
    }
    for label in [&inventory.kernel, &inventory.driver_version] {
        ensure!(
            (1..=255).contains(&label.len()) && label.bytes().all(|byte| byte.is_ascii_graphic()),
            "invalid host version"
        );
    }
    ensure!(
        inventory.tools.get("nvat/usr/bin/nvattest") == Some(&inventory.nvat)
            && inventory
                .tools
                .get("nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2")
                == Some(&inventory.nvat_library)
            && inventory.drivers.get("nvidia-smi") == Some(&inventory.smi)
            && inventory.drivers.get("libcuda.so.1") == Some(&inventory.driver),
        "inconsistent host inventory"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        root: PathBuf,
        signer: SigningKey,
        expected: Expected,
        approval: Value,
        manifest: Value,
        inventory: Value,
        attestation: Value,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn encoded(value: &Value) -> Vec<u8> {
        let mut value = value.clone();
        value.sort_all_objects();
        let mut raw = serde_json::to_vec(&value).unwrap();
        raw.push(b'\n');
        raw
    }

    fn pin(input: &str) -> String {
        hex::encode(hash_bytes(input.as_bytes()))
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let parent = std::env::temp_dir().canonicalize()?;
            let root = parent.join(format!("nahwa-baseline-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&root)?;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
            for name in ["release", "authority"] {
                let directory = root.join(name);
                fs::create_dir(&directory)?;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
            }
            let signer = SigningKey::from_bytes(&[23; 32]);
            let operator = SigningKey::from_bytes(&[24; 32]);
            let tools = [
                "actr",
                "agent/actr",
                "launcher/actr",
                "actr-oci-supervisor",
                "bwrap",
                "syd-oci",
                "jit-guard",
                "nahwa-collector",
                "seccomp/lib/libseccomp.so.2",
                "nvat/usr/bin/nvattest",
                "nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2",
            ]
            .into_iter()
            .map(|name| (name.to_string(), pin(name)))
            .collect::<BTreeMap<_, _>>();
            let manifest = json!({
                "format":"nahwa.provision-trust/1",
                "operator":hex::encode(operator.verifying_key().as_bytes()),
                "tools":tools,
            });
            let mut actual_tools = tools.clone();
            actual_tools.insert("cdi.json".into(), pin("cdi"));
            let inventory = json!({
                "tools":actual_tools,
                "drivers":{"nvidia-smi":pin("smi"), "libcuda.so.1":pin("cuda")},
                "policy":pin("policy"), "workload":pin("workload"),
                "smi":pin("smi"), "nvat":tools["nvat/usr/bin/nvattest"],
                "nvat_library":tools["nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2"],
                "kernel":"6.8.0", "device":pin("device"), "driver":pin("cuda"),
                "driver_version":"580.1", "umoci":pin("umoci")
            });
            let inventory_sha256 = hash_bytes(jcs(&inventory).as_bytes());
            let boots: [[u8; 48]; 4] = [[31; 48], [32; 48], [33; 48], [34; 48]];
            let attestation = json!({
                "format":"nahwa.os-attestation/1", "os_version":"1.2.3-rc.1",
                "architecture":"x86-64", "platform":"tdx", "profile":"oci_gpu",
                "admission":"none", "os_release_sha256":pin("release"),
                "image_sha256":pin("image"), "rootfs_verity_sha256":pin("root"),
                "runtime_version":"1.2.3", "runtime_manifest_sha256":pin("runtime-manifest"),
                "runtime_binary_sha256":tools["actr"],
                "runtime_squashfs_sha256":pin("squash"),
                "runtime_verity_tree_sha256":pin("tree"),
                "runtime_verity_sha256":pin("verity"),
                "provision_trust_sha256":hex::encode(hash_bytes(&encoded(&manifest))),
                "boot_reference":{
                    "pe_sha384":hex::encode(boots[0]), "kernel_pe_sha384":hex::encode(boots[1]),
                    "load_options_sha384":hex::encode(boots[2]), "initrd_sha384":hex::encode(boots[3])
                }
            });
            let reference = [17; 32];
            let approval = json!({
                "format":"nahwa.os-baseline-approval/2", "state":"active", "generation":1,
                "issued_ms":10, "os_version":"1.2.3-rc.1",
                "os_release_sha256":pin("release"),
                "attestation_sha256":hex::encode(hash_bytes(&encoded(&attestation))),
                "reference_sha256":hex::encode(reference),
                "inventory_sha256":hex::encode(inventory_sha256),
                "release_key_sha256":hex::encode(hash_bytes(signer.verifying_key().as_bytes()))
            });
            let fixture = Self {
                root,
                expected: Expected {
                    reference_sha256: reference,
                    inventory_sha256,
                    trust: TrustBinding::Operator(operator.verifying_key()),
                    boot_pins: boots,
                    minimum_generation: 1,
                },
                signer,
                approval,
                manifest,
                inventory,
                attestation,
            };
            fixture.write("approval.json", &encoded(&fixture.approval))?;
            fixture.write_authority()?;
            fixture.write(
                "release.pub",
                format!(
                    "{}\n",
                    hex::encode(fixture.signer.verifying_key().as_bytes())
                )
                .as_bytes(),
            )?;
            fixture.write("provision-trust.json", &encoded(&fixture.manifest))?;
            fixture.write_inventory(&fixture.inventory)?;
            fixture.write_attestation(&fixture.attestation)?;
            Ok(fixture)
        }

        fn write(&self, name: &str, raw: &[u8]) -> Result<()> {
            let path = self.root.join("release").join(name);
            fs::write(&path, raw)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            Ok(())
        }

        fn write_authority(&self) -> Result<()> {
            let path = self.root.join("authority/baseline.json");
            let record = json!({
                "generation": self.approval["generation"],
                "sha256": hex::encode(hash_bytes(&encoded(&self.approval))),
                "state": self.approval["state"],
            });
            fs::write(&path, encoded(&record))?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            Ok(())
        }

        fn write_inventory(&self, inner: &Value) -> Result<()> {
            self.write(
                "inventory.json",
                &encoded(&json!({"inventory":inner,"sha256":hex::encode(hash_bytes(jcs(inner).as_bytes()))})),
            )
        }

        fn write_attestation(&self, value: &Value) -> Result<()> {
            let raw = encoded(value);
            self.write("attestation.json", &raw)?;
            self.write("attestation.sig", &self.signer.sign(&raw).to_bytes())
        }

        fn policy(&self) -> Result<BaselinePolicy> {
            BaselinePolicy::open_owned(
                &self.root.join("release"),
                &self.root.join("authority"),
                self.root.metadata()?.uid(),
            )
        }

        fn check(&self) -> Result<Snapshot> {
            self.policy()?.check(&self.expected, 100)
        }
    }

    #[test]
    fn verifies_signed_release_inventory_and_returns_canonical_material() -> Result<()> {
        let f = Fixture::new()?;
        let snapshot = f.check()?;
        assert_eq!(snapshot.generation, 1);
        assert_eq!(snapshot.version, "1.2.3-rc.1");
        assert_eq!(snapshot.manifest, encoded(&f.manifest));
        assert_eq!(snapshot.inventory, jcs(&f.inventory).into_bytes());
        assert_eq!(hash_bytes(&snapshot.inventory), f.expected.inventory_sha256);
        assert_eq!(
            snapshot.statement_sha256,
            hash_bytes(&encoded(&f.attestation))
        );
        assert_eq!(snapshot.manifest_sha256, hash_bytes(&snapshot.manifest));
        Ok(())
    }

    #[test]
    fn rejects_replaced_key_statement_signature_and_boot_reference() -> Result<()> {
        for change in 0..7 {
            let mut f = Fixture::new()?;
            match change {
                0 => f.write("attestation.sig", &[0; 64])?,
                1 => f.write("attestation.json", b"{}\n")?,
                2 => f.write(
                    "release.pub",
                    format!("{}\n", hex::encode([12; 32])).as_bytes(),
                )?,
                3 => f.expected.boot_pins[2][0] ^= 1,
                4 => f.expected.reference_sha256[0] ^= 1,
                5 => {
                    f.expected.trust =
                        TrustBinding::Operator(SigningKey::from_bytes(&[25; 32]).verifying_key())
                }
                6 => f.expected.inventory_sha256[0] ^= 1,
                _ => unreachable!(),
            }
            assert!(f.check().is_err(), "change {change}");
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_signed_documents_and_inventory_substitution() -> Result<()> {
        for change in 0..9 {
            let mut f = Fixture::new()?;
            match change {
                0 => f.write("provision-trust.json", b"{}\n")?,
                1 => f.write("inventory.json", b"{\"inventory\":{},\"sha256\":\"00\"}\n")?,
                2 => {
                    f.inventory["tools"]["actr"] = json!(pin("other"));
                    f.write_inventory(&f.inventory)?;
                }
                3 => {
                    f.manifest["tools"].as_object_mut().unwrap().remove("bwrap");
                    f.write("provision-trust.json", &encoded(&f.manifest))?;
                    f.attestation["provision_trust_sha256"] =
                        json!(hex::encode(hash_bytes(&encoded(&f.manifest))));
                    f.write_attestation(&f.attestation)?;
                    f.approval["attestation_sha256"] =
                        json!(hex::encode(hash_bytes(&encoded(&f.attestation))));
                    f.write("approval.json", &encoded(&f.approval))?;
                }
                4 => {
                    f.attestation["runtime_verity_sha256"] = json!("00".repeat(32));
                    f.write_attestation(&f.attestation)?;
                    f.approval["attestation_sha256"] =
                        json!(hex::encode(hash_bytes(&encoded(&f.attestation))));
                    f.write("approval.json", &encoded(&f.approval))?;
                }
                5 => {
                    let raw = b"{\"format\":\"one\",\"format\":\"two\"}\n";
                    f.write("provision-trust.json", raw)?;
                    f.attestation["provision_trust_sha256"] = json!(hex::encode(hash_bytes(raw)));
                    f.write_attestation(&f.attestation)?;
                    f.approval["attestation_sha256"] =
                        json!(hex::encode(hash_bytes(&encoded(&f.attestation))));
                    f.write("approval.json", &encoded(&f.approval))?;
                }
                6 => {
                    f.attestation["os_version"] = json!("1.2.4");
                    f.write_attestation(&f.attestation)?;
                    f.approval["attestation_sha256"] =
                        json!(hex::encode(hash_bytes(&encoded(&f.attestation))));
                    f.write("approval.json", &encoded(&f.approval))?;
                }
                7 => f.write("approval.json", b"{ }\n")?,
                8 => {
                    f.attestation["runtime_binary_sha256"] = json!(pin("other-runtime"));
                    f.write_attestation(&f.attestation)?;
                    f.approval["attestation_sha256"] =
                        json!(hex::encode(hash_bytes(&encoded(&f.attestation))));
                    f.write("approval.json", &encoded(&f.approval))?;
                }
                _ => unreachable!(),
            }
            // The authority approved these bytes, so malformed release
            // evidence must still be rejected by the independent checks.
            f.write_authority()?;
            assert!(f.check().is_err(), "change {change}");
        }
        Ok(())
    }

    #[test]
    fn rejects_revocation_and_older_approval_after_restart() -> Result<()> {
        let mut f = Fixture::new()?;
        let policy = f.policy()?;
        let first = policy.check(&f.expected, 100)?;
        // The static approval has no expiration time.
        assert_eq!(policy.check(&f.expected, 1_000_000)?.generation, 1);
        f.expected.minimum_generation = 2;
        assert!(policy.check(&f.expected, 100).is_err());
        f.expected.minimum_generation = 1;
        let original = encoded(&f.approval);
        f.approval["generation"] = json!(2);
        f.approval["state"] = json!("revoked");
        f.write("approval.json", &encoded(&f.approval))?;
        f.write_authority()?;
        assert!(policy.check(&f.expected, 100).is_err());
        // Restoring the old deployment cannot change the independent state,
        // including after the verifier itself is recreated.
        f.write("approval.json", &original)?;
        assert!(policy.check(&f.expected, 100).is_err());
        assert!(f.policy()?.check(&f.expected, 100).is_err());
        f.approval["generation"] = json!(3);
        f.approval["state"] = json!("active");
        f.write("approval.json", &encoded(&f.approval))?;
        f.write_authority()?;
        let replacement = policy.check(&f.expected, 100)?;
        assert!(replacement.generation > first.generation);
        // An independent durable floor rejects a restored old approval after restart.
        f.expected.minimum_generation = 4;
        assert!(f.policy()?.check(&f.expected, 100).is_err());
        Ok(())
    }

    #[test]
    fn independent_authority_revokes_without_replacing_the_approval() -> Result<()> {
        let f = Fixture::new()?;
        let policy = f.policy()?;
        assert!(policy.check(&f.expected, 100).is_ok());
        let approval = fs::read(f.root.join("release/approval.json"))?;
        let record = json!({
            "generation": 1,
            "sha256": hex::encode(hash_bytes(&approval)),
            "state": "revoked"
        });
        fs::write(f.root.join("authority/baseline.json"), encoded(&record))?;
        let error = policy.check(&f.expected, 100).err().unwrap();
        assert!(error.to_string().contains("revoked"));
        assert!(f.policy()?.check(&f.expected, 100).is_err());
        assert_eq!(fs::read(f.root.join("release/approval.json"))?, approval);
        Ok(())
    }

    #[test]
    fn rejects_equal_generation_equivocation_and_unprotected_files() -> Result<()> {
        let mut f = Fixture::new()?;
        let policy = f.policy()?;
        policy.check(&f.expected, 100)?;
        f.approval["issued_ms"] = json!(11);
        f.write("approval.json", &encoded(&f.approval))?;
        assert!(policy.check(&f.expected, 100).is_err());
        assert!(f.policy()?.check(&f.expected, 100).is_err());
        f.approval["issued_ms"] = json!(10);
        f.write("approval.json", &encoded(&f.approval))?;
        assert!(policy.check(&f.expected, 100).is_ok());

        let file = f.root.join("release/attestation.sig");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o622))?;
        assert!(f.check().is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
        let backup = f.root.join("old.sig");
        fs::rename(&file, &backup)?;
        std::os::unix::fs::symlink(&backup, &file)?;
        assert!(f.check().is_err());
        Ok(())
    }

    #[test]
    fn authority_must_exist_be_protected_and_match_every_field() -> Result<()> {
        let f = Fixture::new()?;
        let policy = f.policy()?;
        let authority = f.root.join("authority/baseline.json");
        let approved = fs::read(&authority)?;
        for invalid in [
            json!({"generation": 0, "state": "active", "sha256": "00".repeat(32)}),
            json!({"generation": 2, "state": "active", "sha256": hex::encode(hash_bytes(&encoded(&f.approval)))}),
            json!({"generation": 1, "state": "revoked", "sha256": hex::encode(hash_bytes(&encoded(&f.approval)))}),
            json!({"generation": 1, "state": "active", "sha256": "FF".repeat(32)}),
            json!({"generation": 1, "state": "active", "sha256": hex::encode(hash_bytes(&encoded(&f.approval))), "extra": true}),
        ] {
            fs::write(&authority, encoded(&invalid))?;
            assert!(policy.check(&f.expected, 100).is_err());
        }
        fs::write(&authority, &approved)?;
        assert!(policy.check(&f.expected, 100).is_ok());
        fs::set_permissions(&authority, fs::Permissions::from_mode(0o622))?;
        assert!(policy.check(&f.expected, 100).is_err());
        fs::set_permissions(&authority, fs::Permissions::from_mode(0o600))?;
        let hardlink = f.root.join("other-authority.json");
        fs::hard_link(&authority, &hardlink)?;
        assert!(policy.check(&f.expected, 100).is_err());
        fs::remove_file(&hardlink)?;
        let backup = f.root.join("authority-backup.json");
        fs::rename(&authority, &backup)?;
        std::os::unix::fs::symlink(&backup, &authority)?;
        assert!(policy.check(&f.expected, 100).is_err());
        fs::remove_file(&authority)?;
        assert!(policy.check(&f.expected, 100).is_err());
        assert!(
            !authority.exists(),
            "consumer must never create authority state"
        );
        fs::remove_dir(f.root.join("authority"))?;
        // A missing authority cannot prevent construction of the verifier.
        // It still denies each attempt to use the baseline.
        assert!(f.policy()?.check(&f.expected, 100).is_err());
        assert!(!f.root.join("authority").exists());
        Ok(())
    }

    #[test]
    fn approval_and_authority_must_use_separate_directories() -> Result<()> {
        let f = Fixture::new()?;
        let release = f.root.join("release");
        assert!(BaselinePolicy::open_owned(&release, &release, f.root.metadata()?.uid()).is_err());
        assert!(BaselinePolicy::open(&release, uuid::Uuid::nil()).is_err());
        let service = uuid::Uuid::from_u128(123);
        let policy = BaselinePolicy::open(&release, service)?;
        assert_eq!(
            policy.authority_directory,
            Path::new("/var/lib/nahwa-verifier/authority").join(service.to_string())
        );
        Ok(())
    }

    #[test]
    fn approval_issuance_must_not_be_in_the_future_or_use_the_old_format() -> Result<()> {
        let mut f = Fixture::new()?;
        assert!(f.check().is_ok());
        for (field, value) in [
            ("issued_ms", json!(101)),
            ("format", json!("nahwa.os-baseline-approval/1")),
            ("expires_ms", json!(1000)),
        ] {
            let original = f.approval.clone();
            f.approval[field] = value;
            f.write("approval.json", &encoded(&f.approval))?;
            f.write_authority()?;
            assert!(f.check().is_err());
            f.approval = original;
        }
        Ok(())
    }
}
