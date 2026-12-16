//! Normalize a pinned CTK description to three compute nodes. Never execute
//! hooks or copy mounts, environment, modes or groups into the OCI spec.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct DeviceNode {
    pub path: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    pub major: u32,
    pub minor: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Document {
    cdi_version: String,
    kind: String,
    container_edits: Edits,
    devices: Vec<Alias>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Alias {
    name: String,
    container_edits: Edits,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Edits {
    device_nodes: Vec<Node>,
    #[serde(default)]
    hooks: Vec<Hook>,
    #[serde(default)]
    mounts: Vec<Mount>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    additional_gids: Vec<u32>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Node {
    path: String,
    #[serde(default, deserialize_with = "present")]
    host_path: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "present")]
    kind: Option<String>,
    major: u32,
    #[serde(default)]
    minor: u32,
    #[serde(default, deserialize_with = "present")]
    file_mode: Option<u32>,
    permissions: String,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
}

// An omitted CTK field has a documented default. Explicit null is malformed.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Mount {
    host_path: String,
    container_path: String,
    options: Vec<String>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Hook {
    hook_name: String,
    path: String,
    args: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
}

fn valid_link(spec: &str) -> bool {
    let Some((source, dest)) = spec.split_once("::") else {
        return false;
    };
    let safe = |part: &str| {
        !part.is_empty()
            && !matches!(part, "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:+-".contains(&b))
    };
    let target = source.strip_prefix("../").unwrap_or(source);
    safe(target)
        && (target.starts_with("lib") || matches!(source, "../card0" | "../renderD128"))
        && (dest.starts_with("/usr/lib/") || dest.starts_with("/dev/dri/by-path/"))
        && dest[1..].split('/').all(safe)
}

impl Hook {
    fn check(&self, uuid: &str, driver: &str, shared: bool) -> Result<()> {
        let [program, action, params @ ..] = self.args.as_slice() else {
            bail!("incomplete CDI hook");
        };
        ensure!(
            self.path == "/usr/bin/nvidia-cdi-hook"
                && program == "nvidia-cdi-hook"
                && (self.env.is_empty() || self.env == ["NVIDIA_CTK_DEBUG=false"]),
            "unapproved CDI hook"
        );
        if action == "apply-cuda-memory-limits" {
            ensure!(
                !shared
                    && self.hook_name == "createRuntime"
                    && params == ["--driver-root", "", "--gpu-id", uuid],
                "unexpected CDI recipient or limit"
            );
            return Ok(());
        }
        ensure!(self.hook_name == "createContainer", "unapproved hook stage");
        let pairs = |flag: &str, valid: fn(&str) -> bool| {
            let (pairs, trailing) = params.as_chunks::<2>();
            !pairs.is_empty()
                && trailing.is_empty()
                && pairs.iter().all(|[key, value]| key == flag && valid(value))
        };
        let approved = match action.as_str() {
            "create-symlinks" => pairs("--link", valid_link),
            "update-ldcache" if shared => pairs("--folder", |dir| {
                matches!(
                    dir,
                    "/usr/lib/x86_64-linux-gnu" | "/usr/lib/x86_64-linux-gnu/vdpau"
                )
            }),
            "enable-cuda-compat" if shared => params == [format!("--host-driver-version={driver}")],
            "disable-device-node-modification" | "update-application-profile" if shared => {
                params.is_empty()
            }
            _ => false,
        };
        ensure!(approved, "unapproved CDI hook arguments");
        Ok(())
    }
}

impl Edits {
    fn check(&self, uuid: &str, driver: &str, shared: bool) -> Result<()> {
        ensure!(
            self.additional_gids
                .iter()
                .all(|gid| (1..u32::MAX).contains(gid))
                && self.env.iter().all(|item| shared
                    && matches!(
                        item.as_str(),
                        "NVIDIA_CTK_LIBCUDA_DIR=/usr/lib/x86_64-linux-gnu"
                            | "NVIDIA_VISIBLE_DEVICES=void"
                    )),
            "unexpected CDI environment or group"
        );
        for mount in &self.mounts {
            let path = &mount.host_path;
            let known = if path == "/run/nvidia-persistenced/socket" {
                mount.options == ["nosuid", "nodev", "rbind", "rprivate", "noexec"]
            } else {
                mount.options == ["ro", "nosuid", "nodev", "rbind", "rprivate"]
                    && [
                        "/usr/lib/",
                        "/usr/share/",
                        "/usr/bin/",
                        "/etc/OpenCL/vendors/",
                        "/etc/vulkan/",
                        "/lib/firmware/nvidia/",
                    ]
                    .iter()
                    .any(|dir| path.starts_with(dir))
            };
            ensure!(
                shared
                    && known
                    && path == &mount.container_path
                    && !path.chars().any(char::is_control)
                    && path
                        .split('/')
                        .skip(1)
                        .all(|p| !matches!(p, "" | "." | "..")),
                "unapproved CDI mount"
            );
        }
        for hook in &self.hooks {
            hook.check(uuid, driver, shared)?;
        }
        let mut names = BTreeSet::new();
        for node in &self.device_nodes {
            ensure!(
                names.insert(&node.path)
                    && node.kind.as_deref().is_none_or(|v| v == "c")
                    && node.host_path.as_ref().is_none_or(|v| v == &node.path)
                    && matches!(node.permissions.as_str(), "rw" | "rwm")
                    && node
                        .file_mode
                        .is_none_or(|m| matches!(m, 0o600 | 0o660 | 0o666))
                    && node.uid == 0
                    && (node.gid == 0
                        || (node.gid != u32::MAX && self.additional_gids.contains(&node.gid))),
                "unexpected CDI node metadata"
            );
            let approved = match (shared, node.path.as_str(), node.major, node.minor) {
                (true, "/dev/nvidiactl", 195, 255)
                | (true, "/dev/nvidia-modeset", 195, 254)
                | (false, "/dev/nvidia0", 195, 0)
                | (false, "/dev/dri/card0", 226, 0)
                | (false, "/dev/dri/renderD128", 226, 128) => true,
                (true, "/dev/nvidia-uvm", 1..=4095, 0)
                | (true, "/dev/nvidia-uvm-tools", 1..=4095, 1) => !matches!(node.major, 195 | 226),
                _ => false,
            };
            ensure!(approved, "unsupported CDI mapping");
        }
        Ok(())
    }

    fn require_node(&self, path: &'static str) -> Result<DeviceNode> {
        let n = self
            .device_nodes
            .iter()
            .find(|n| n.path == path)
            .context("missing H20 node")?;
        ensure!(n.gid == 0, "unexpected compute device group");
        Ok(DeviceNode {
            path,
            kind: "c",
            major: n.major,
            minor: n.minor,
        })
    }
}

pub(crate) fn normalize(
    raw: &[u8],
    expected_sha256: [u8; 32],
    uuid: &str,
    driver: &str,
) -> Result<[DeviceNode; 3]> {
    ensure!(
        raw.len() <= 1024 * 1024 && Sha256::digest(raw)[..] == expected_sha256,
        "CDI inventory changed"
    );
    let doc: Document =
        serde_json::from_slice(raw).map_err(|_| anyhow::anyhow!("invalid CDI document"))?;
    ensure!(
        doc.kind == "nvidia.com/gpu" && doc.cdi_version == "0.7.0",
        "wrong CDI profile"
    );
    let selected = &doc
        .devices
        .iter()
        .find(|d| d.name == uuid)
        .context("no approved GPU")?
        .container_edits;
    let mut aliases = BTreeSet::new();
    for d in &doc.devices {
        ensure!(
            aliases.insert(&d.name)
                && (d.name == uuid || matches!(d.name.as_str(), "0" | "all"))
                && &d.container_edits == selected,
            "inconsistent or ambiguous CDI device"
        );
    }
    let common = doc.container_edits;
    common.check(uuid, driver, true)?;
    selected.check(uuid, driver, false)?;
    let uvm = common.require_node("/dev/nvidia-uvm")?;
    ensure!(
        common
            .device_nodes
            .iter()
            .all(|n| n.path != "/dev/nvidia-uvm-tools" || n.major == uvm.major),
        "inconsistent UVM mapping"
    );
    Ok([
        common.require_node("/dev/nvidiactl")?,
        uvm,
        selected.require_node("/dev/nvidia0")?,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    const GPU: &str = "GPU-00000000-1111-2222-3333-444444444444";
    const DRIVER: &str = "580.178.04";

    fn fixture() -> Value {
        json!({"kind":"nvidia.com/gpu","cdiVersion":"0.7.0",
               "containerEdits":{"deviceNodes":[
                   {"path":"/dev/nvidiactl","major":195,"minor":255,"permissions":"rwm"},
                   {"path":"/dev/nvidia-uvm","major":235,"permissions":"rwm"},
                   {"path":"/dev/nvidia-uvm-tools","major":235,"minor":1,"permissions":"rwm"}
               ],"hooks":[{"hookName":"createContainer","path":"/usr/bin/nvidia-cdi-hook","args":["nvidia-cdi-hook","enable-cuda-compat","--host-driver-version=580.178.04"]}]},
               "devices":[{"name":GPU,"containerEdits":{"deviceNodes":[
                   {"path":"/dev/nvidia0","major":195,"permissions":"rwm"},
                   {"path":"/dev/dri/card0","major":226,"permissions":"rw","gid":44}
               ],"additionalGids":[44],"hooks":[{"hookName":"createRuntime","path":"/usr/bin/nvidia-cdi-hook","args":["nvidia-cdi-hook","apply-cuda-memory-limits","--driver-root","","--gpu-id",GPU]}]}}]})
    }

    fn check(raw: &[u8]) -> Result<[DeviceNode; 3]> {
        normalize(raw, Sha256::digest(raw).into(), GPU, DRIVER)
    }

    #[test]
    fn resolves_only_three_compute_nodes_and_rejects_conflicting_aliases() {
        let mut doc = fixture();
        let mut alias = doc["devices"][0].clone();
        alias["name"] = json!("all");
        doc["devices"].as_array_mut().unwrap().push(alias);
        let nodes = check(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert_eq!(
            nodes.map(|n| n.path),
            ["/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia0"]
        );
        doc["devices"][1]["containerEdits"]["deviceNodes"][0]["minor"] = json!(1);
        assert!(check(&serde_json::to_vec(&doc).unwrap()).is_err());
    }

    #[test]
    fn rejects_unapproved_nodes_versions_hooks_and_duplicate_fields() {
        let raw = fixture().to_string();
        assert!(normalize(raw.as_bytes(), [0; 32], GPU, DRIVER).is_err());
        let duplicate = raw.replace(r#""major":195"#, r#""major":195,"major":195"#);
        assert!(check(duplicate.as_bytes()).is_err());
        for (path, value) in [
            ("/cdiVersion", json!("0.3.0")),
            ("/devices/0/name", json!("0")),
            (
                "/devices/0/containerEdits/hooks/0/args/5",
                json!("GPU-other"),
            ),
            ("/containerEdits/hooks/0/path", json!("/tmp/hook")),
            (
                "/containerEdits/hooks/0/args/2",
                json!("--host-driver-version=580.178.05"),
            ),
            ("/containerEdits/deviceNodes/1/major", json!(false)),
            ("/containerEdits/deviceNodes/0/minor", json!(2)),
            ("/containerEdits/deviceNodes/1/permissions", json!("m")),
            ("/containerEdits/deviceNodes/2/path", json!("/dev/nvidia1")),
            ("/containerEdits/deviceNodes/2/major", json!(234)),
            (
                "/devices/0/containerEdits/deviceNodes/0/major",
                json!(195.0),
            ),
        ] {
            let mut doc = fixture();
            *doc.pointer_mut(path).unwrap() = value;
            assert!(check(&serde_json::to_vec(&doc).unwrap()).is_err(), "{path}");
        }
        for (key, value) in [("type", "b"), ("hostPath", "/dev/null"), ("gid", "44")] {
            let mut doc = fixture();
            doc["devices"][0]["containerEdits"]["deviceNodes"][0][key] = json!(value);
            assert!(check(&serde_json::to_vec(&doc).unwrap()).is_err());
        }
        for key in ["hostPath", "fileMode", "type"] {
            let mut doc = fixture();
            doc["devices"][0]["containerEdits"]["deviceNodes"][0][key] = Value::Null;
            assert!(check(&serde_json::to_vec(&doc).unwrap()).is_err());
        }
    }

    #[test]
    fn checks_symlink_metadata_without_executing_hooks() {
        assert!(valid_link(
            "../card0::/dev/dri/by-path/pci-0000:00:01.0-card"
        ));
        assert!(valid_link(
            "libcuda.so.1::/usr/lib/x86_64-linux-gnu/libcuda.so"
        ));
        for bad in [
            "../../bad::/usr/lib/good",
            "lib.so::/usr/lib/../bad",
            "lib.so::/etc/bad",
            "--arg",
        ] {
            assert!(!valid_link(bad));
        }
    }

    #[test]
    #[ignore = "requires a redacted local CTK sample with a synthetic UUID"]
    fn reviewed_ctk_sample() {
        let raw = std::fs::read(std::env::var_os("NAHWA_REDACTED_CDI").unwrap()).unwrap();
        check(&raw).unwrap();
    }
}
