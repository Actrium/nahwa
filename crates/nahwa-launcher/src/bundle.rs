//! Rootless Syd bundle. Userland comes from the authenticated read-only image.
//! The caller authenticates the OCI layer, SDK, tool and policy digests,
//! gates model publication and runs the supervisor under the JIT guard.

use anyhow::{Context, Result, ensure};
use nahwa_gpu::device::DevicePlan;
use serde_json::{Value, json};
use std::{
    fs::{self, Metadata, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

#[path = "driver_contract.rs"]
mod driver_contract;
#[path = "policy.rs"]
mod syd;
pub use syd::policy;
use syd::runtime_name;

const TOOLKIT: &str = "lib/python3.12/site-packages/nvidia/cu13";

fn executable(entry: &str) -> Result<&str> {
    entry
        .strip_prefix("/app/")
        .filter(|name| crate::spec::component(name))
        .context("invalid application executable")
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn engine_library(root: &Path, runtime_dir: &str) -> Result<PathBuf> {
    Ok(root
        .join("opt")
        .join(runtime_name(runtime_dir)?)
        .join("lib/python3.12/site-packages/torch/lib/libtorch_python.so"))
}

const BIND_OPTIONS: &[&str] = &["rbind", "ro", "nosuid", "nodev"];

/// Local, operator-selected launch inputs. Never deserialize mount paths or
/// process arguments from an ASP task, the model or the untrusted relay.
pub struct Layout<'a> {
    pub entry: &'a str,
    pub runtime_dir: &'a str,
    pub run: &'a Path,
    pub runtime: &'a Path,
    pub unit: &'a str,
    pub uid: u32,
    pub gid: u32,
    pub memory_bytes: u64,
}

impl Layout<'_> {
    fn validate(&self) -> Result<()> {
        executable(self.entry)?;
        runtime_name(self.runtime_dir)?;
        ensure!(
            self.unit.starts_with("nahwa-")
                && (7..=128).contains(&self.unit.len())
                && self
                    .unit
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "invalid sandbox unit"
        );
        ensure!(
            (1..u32::MAX).contains(&self.uid) && (1..u32::MAX).contains(&self.gid),
            "sandbox requires an unprivileged identity"
        );
        ensure!(
            (1..=(72_u64 << 30)).contains(&self.memory_bytes),
            "invalid sandbox memory budget"
        );
        for path in [self.run, self.runtime] {
            let raw = path.to_str().context("non-UTF8 host path")?;
            ensure!(
                raw.starts_with("/data/")
                    && raw[6..].split('/').all(|part| {
                        !matches!(part, "" | "." | "..")
                            && part
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                    }),
                "untrusted launch path"
            );
        }
        ensure!(
            self.runtime == self.run.join("runtime"),
            "expected a per-launch runtime"
        );
        Ok(())
    }

    fn check_directories(&self) -> Result<()> {
        for path in [
            self.run,
            self.runtime,
            &self.run.join("bundle"),
            &self.run.join("hyper"),
        ] {
            for component in path.ancestors() {
                trusted(component, true)?;
            }
        }
        for name in ["volume", "trusted"] {
            let md = trusted(&self.run.join(name), true)?;
            ensure!(
                md.gid() == self.gid && md.mode() & 0o7777 == 0o750,
                "unsafe protected directory"
            );
        }
        let ipc = self.run.join("hyper/ipc").symlink_metadata()?;
        ensure!(
            ipc.is_dir()
                && ipc.uid() != 0
                && ipc.uid() != self.uid
                && ipc.gid() == self.gid
                && ipc.mode() & 0o7777 == 0o2750,
            "unsafe relay directory"
        );
        Ok(())
    }

    /// Run once on an authenticated, freshly unpacked rootfs before handing
    /// the sandbox user its config.json. The relay never writes the mount plan.
    pub fn prepare(&self, plan: &DevicePlan) -> Result<Value> {
        self.validate()?;
        ensure!(
            cfg!(all(target_os = "linux", target_arch = "x86_64")),
            "requires Linux x86_64"
        );
        self.check_directories()?;
        let root = self.run.join("bundle/rootfs");
        check_rootfs(&root, self.entry)?;
        let mounts = self.mounts()?;
        prepare_targets(&root, &mounts)?;
        prepare_nvrtc_alias(&root, self.runtime, self.runtime_dir, 0)?;
        self.spec(&root, &mounts, &json!(plan.nodes()))
    }

    fn private_filesystems() -> Vec<Mount> {
        vec![
            Mount::special("proc", "/proc", &["nosuid", "noexec", "nodev"]),
            Mount::special("tmpfs", "/dev", &["nosuid", "mode=755", "size=16777216"]),
            Mount::special(
                "tmpfs",
                "/dev/shm",
                &["nosuid", "nodev", "mode=1777", "size=8589934592"],
            ),
            Mount::special(
                "tmpfs",
                "/tmp",
                &["nosuid", "nodev", "mode=1777", "size=12884901888"],
            ),
        ]
    }

    fn mounts(&self) -> Result<Vec<Mount>> {
        #[cfg(target_os = "linux")]
        crate::runtime::verify_mount(self.runtime)?;
        let mut mounts = Self::private_filesystems();
        for path in [
            "/sys/devices",
            "/sys/class",
            "/sys/bus/pci",
            "/sys/module/nvidia",
        ] {
            mounts.push(Mount::system(path, true)?);
        }
        ensure!(
            check_runtime(self.runtime)? == runtime_name(self.runtime_dir)?,
            "runtime does not match the approved directory"
        );
        for (name, path) in driver_files()? {
            mounts.push(Mount::bind(&format!("/run/driver/{name}"), path, false));
        }
        mounts.extend(self.application_mounts());
        Ok(mounts)
    }

    fn application_mounts(&self) -> [Mount; 7] {
        [
            Mount::bind("/usr", self.runtime.join("usr"), true),
            Mount::bind(LIB_DIR, self.run.join("driver-view"), true),
            Mount::bind("/opt", self.runtime.join("opt"), true),
            Mount::bind("/etc", self.runtime.join("etc"), true),
            Mount::bind("/data", self.run.join("volume"), true),
            Mount::bind("/run/actrium", self.run.join("trusted"), true),
            Mount::bind("/run/actr", self.run.join("hyper/ipc"), true),
        ]
    }

    fn spec(&self, root: &Path, mounts: &[Mount], devices: &Value) -> Result<Value> {
        executable(self.entry)?;
        let namespaces =
            ["pid", "network", "ipc", "uts", "mount", "user"].map(|kind| json!({"type":kind}));
        Ok(json!({
            "ociVersion":"1.0.2","hostname":"guest",
            "root":{"path":root,"readonly":true},
            "mounts":mounts,
            "process":{
                "terminal":false,"cwd":"/app","args":[self.entry],
                "env":environment(self.runtime_dir)?,
                "user":{"uid":0,"gid":0},
                "noNewPrivileges":true,
                "capabilities":{"bounding":[],"effective":[],"permitted":[],"inheritable":[],"ambient":[]}
            },
            "linux":{
                "namespaces":namespaces,
                "uidMappings":[{"containerID":0,"hostID":self.uid,"size":1}],
                "gidMappings":[{"containerID":0,"hostID":self.gid,"size":1}],
                "devices":devices,
                "cgroupsPath":format!("/system.slice/{}.service/guest",self.unit),
                "maskedPaths":["/proc/kcore","/proc/keys","/proc/timer_list","/proc/sched_debug"],
                "readonlyPaths":["/proc/sys","/proc/sysrq-trigger","/proc/irq","/proc/bus"],
                "resources":{"memory":{"limit":self.memory_bytes},"pids":{"limit":1024}}
            }
        }))
    }
}

pub(crate) fn environment(prefix: &str) -> Result<Vec<String>> {
    runtime_name(prefix)?;
    let cuda = format!("{prefix}/{TOOLKIT}");
    let mut env: Vec<String> = [
        "ACTR_OCI_SOCKET=/run/actr/guest.sock",
        "HOME=/tmp",
        "TMPDIR=/tmp",
        // JIT output can contain executable code or inference data. These
        // defaults use fresh, bounded tmpfs; mount and Syd rules enforce the
        // boundary even if a Guest process changes its own environment.
        "XDG_CACHE_HOME=/tmp/.cache",
        "CUDA_CACHE_PATH=/tmp/.nv/ComputeCache",
        "TRITON_CACHE_DIR=/tmp/.triton/cache",
        "TORCHINDUCTOR_CACHE_DIR=/tmp/torchinductor_guest",
        "VLLM_CACHE_ROOT=/tmp/.cache/vllm",
        "VLLM_NO_USAGE_STATS=1",
        "DO_NOT_TRACK=1",
        "HF_HUB_OFFLINE=1",
        "TRANSFORMERS_OFFLINE=1",
        "TRITON_LIBCUDA_PATH=/usr/lib/x86_64-linux-gnu",
        "VLLM_HOST_IP=127.0.0.1",
        "VLLM_USE_RUST_FRONTEND=1",
        "NCCL_SOCKET_IFNAME=lo",
        "GLOO_SOCKET_IFNAME=lo",
        "OMP_NUM_THREADS=4",
        "OPENBLAS_NUM_THREADS=1",
        "MAX_JOBS=4",
        "VLLM_LOGGING_LEVEL=WARNING",
        "PYTHONNOUSERSITE=1",
        "PYTHONDONTWRITEBYTECODE=1",
        "VLLM_ENGINE_READY_TIMEOUT_S=1200",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    env.extend([
        format!("PATH={prefix}/bin:{cuda}/bin:/usr/bin:/usr/sbin:/bin"),
        format!("LIBRARY_PATH=/opt/cuda-link:{cuda}/lib:/run/driver"),
        format!("CUDA_HOME={cuda}"),
    ]);
    Ok(env)
}

#[derive(serde::Serialize)]
struct Mount {
    #[serde(rename = "type")]
    kind: &'static str,
    source: PathBuf,
    destination: String,
    options: &'static [&'static str],
    #[serde(skip)]
    directory: bool,
}

impl Mount {
    fn special(kind: &'static str, destination: &str, options: &'static [&'static str]) -> Self {
        Self {
            kind,
            source: kind.into(),
            destination: destination.into(),
            options,
            directory: true,
        }
    }
    fn bind(destination: &str, source: PathBuf, directory: bool) -> Self {
        Self {
            kind: "bind",
            source,
            destination: destination.into(),
            options: BIND_OPTIONS,
            directory,
        }
    }
    fn system(destination: &str, directory: bool) -> Result<Self> {
        Ok(Self::bind(
            destination,
            system_source(destination, directory)?,
            directory,
        ))
    }
}

// The confidential driver discovers this cryptographic helper by its exact
// versioned soname through the approved driver path. Never copy a host SSL stack.
pub(crate) const CC_HELPER: &str = "libnvidia-pkcs11-openssl3.so.580.178.04";
const DRIVER_LIBS: [&str; 7] = [
    CC_HELPER,
    "libcuda.so.1",
    "libnvidia-ml.so.1",
    "libnvidia-ptxjitcompiler.so.1",
    "libnvidia-nvvm.so.4",
    "libnvidia-gpucomp.so.580.178.04",
    "libnvidia-allocator.so.1",
];
pub(crate) const LIB_DIR: &str = "/usr/lib/x86_64-linux-gnu";

fn driver_names() -> impl Iterator<Item = &'static str> {
    std::iter::once("nvidia-smi").chain(DRIVER_LIBS)
}

fn driver_dir(name: &str) -> &'static str {
    if name == "nvidia-smi" {
        "/usr/bin"
    } else {
        LIB_DIR
    }
}

/// These are the only host userland inputs. The launcher measures every
/// resolved file against its operator-approved inventory prior to launch.
pub fn driver_files() -> Result<Vec<(&'static str, PathBuf)>> {
    driver_names()
        .map(|name| {
            let base = Path::new(driver_dir(name));
            let source = base.join(name).canonicalize()?;
            ensure!(
                source == driver_contract::source(name)?,
                "unexpected driver source"
            );
            for ancestor in base.ancestors() {
                trusted(ancestor, true)?;
            }
            let md = trusted(&source, false)?;
            ensure!(
                md.nlink() == 1
                    && md.mode() & 0o6000 == 0
                    && (name != "nvidia-smi" || md.mode() & 0o111 != 0),
                "unsafe driver file"
            );
            driver_contract::check_elf(name, fs::File::open(&source)?)?;
            Ok((name, source))
        })
        .collect()
}

fn installed_runtime(opt: &Path) -> Result<String> {
    let mut env = None;
    for item in fs::read_dir(opt)? {
        let item = item?;
        ensure!(
            item.file_type()?.is_dir(),
            "runtime prefix must be a real directory"
        );
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid prefix name"))?;
        if name == "cuda-link" {
            continue;
        }
        ensure!(
            crate::spec::component(&name) && env.is_none(),
            "ambiguous runtime prefix"
        );
        env = Some(name);
    }
    env.context("missing runtime prefix")
}

pub(crate) fn check_runtime(root: &Path) -> Result<String> {
    ensure!(
        fs::read_dir(root)?.count() == 3,
        "unexpected runtime payload"
    );
    for name in ["usr", "opt", "etc"] {
        let md = trusted(&root.join(name), true)?;
        ensure!(md.mode() & 0o005 == 0o005, "unreadable runtime subtree");
    }
    let name = installed_runtime(&root.join("opt"))?;
    let prefix = root.join("opt").join(&name);
    trusted(&prefix, true)?;
    driver_contract::check_links(root)?;
    ensure!(
        fs::read_link(root.join("opt/cuda-link/libcudart.so"))?
            == Path::new("/opt")
                .join(&name)
                .join(TOOLKIT)
                .join("lib/libcudart.so.13"),
        "linker path and runtime disagree"
    );
    for src in [
        root.join("usr/bin/python3.12"),
        root.join("usr/lib/x86_64-linux-gnu/libffi.so.8.1.4"),
        prefix.join("bin/ninja"),
        prefix.join(TOOLKIT).join("bin/nvcc"),
    ] {
        ensure!(
            src.canonicalize()? == src && trusted(&src, false)?.mode() & 0o001 != 0,
            "invalid runtime executable"
        );
    }
    Ok(name)
}

fn system_source(path: &str, directory: bool) -> Result<PathBuf> {
    let real = Path::new(path)
        .canonicalize()
        .with_context(|| format!("missing kernel interface {path}"))?;
    ensure!(real.starts_with("/sys"), "unexpected kernel interface");
    trusted(&real, directory)?;
    Ok(real)
}

fn trusted(path: &Path, directory: bool) -> Result<Metadata> {
    let md = path
        .symlink_metadata()
        .with_context(|| format!("missing mount input {}", path.display()))?;
    ensure!(
        md.uid() == 0
            && md.mode() & 0o022 == 0
            && if directory { md.is_dir() } else { md.is_file() },
        "unexpected owner, type or permissions for {}",
        path.display()
    );
    Ok(md)
}

fn check_rootfs(root: &Path, executable_path: &str) -> Result<()> {
    trusted(root, true)?;
    let app = root.join("app");
    trusted(&app, true)?;
    let entry = trusted(&app.join(executable(executable_path)?), false)?;
    ensure!(
        entry.nlink() == 1 && entry.mode() & 0o111 != 0,
        "untrusted Guest executable"
    );
    ensure!(
        fs::read_dir(root)?.count() == 5 && fs::read_dir(app)?.count() == 1,
        "unexpected OCI payload"
    );
    for alias in ["lib", "lib64", "bin", "sbin"] {
        ensure!(
            fs::read_link(root.join(alias))? == Path::new("usr").join(alias),
            "changed usr-merge alias"
        );
    }
    Ok(())
}

fn prepare_targets(root: &Path, mounts: &[Mount]) -> Result<()> {
    // The sole writer is the root launcher. Never follow or overwrite a
    // pre-existing path from the OCI image, even an empty directory.
    let mut created = std::collections::BTreeSet::new();
    for mount in mounts {
        let mut target = root.to_owned();
        let relative = mount
            .destination
            .strip_prefix('/')
            .context("relative mount")?;
        for component in relative.split('/') {
            ensure!(
                !matches!(component, "" | "." | ".."),
                "invalid mount component"
            );
            target.push(component);
            if created.insert(target.clone()) {
                if !mount.directory && target == root.join(relative) {
                    let f = fs::File::create_new(&target)?;
                    f.set_permissions(Permissions::from_mode(0o644))?;
                } else {
                    fs::create_dir(&target)?;
                    fs::set_permissions(&target, Permissions::from_mode(0o755))?;
                }
            }
        }
    }
    Ok(())
}

/// Expose the signed application's CUDA JIT linker name inside the read-only
/// Guest root. The caller has already verified the Runtime's read-only mount.
fn prepare_nvrtc_alias(root: &Path, runtime: &Path, prefix: &str, owner: u32) -> Result<()> {
    let name = runtime_name(prefix)?;
    ensure!(runtime.canonicalize()? == runtime, "runtime path changed");
    let relative = Path::new("opt")
        .join(name)
        .join(TOOLKIT)
        .join("lib/libnvrtc.so.13");
    let mut source = runtime.to_path_buf();
    let components: Vec<_> = relative.components().collect();
    for (index, component) in components.iter().enumerate() {
        source.push(component.as_os_str());
        let md = match source.symlink_metadata() {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            md.uid() == owner && md.mode() & 0o022 == 0,
            "untrusted signed Runtime JIT path"
        );
        if index + 1 == components.len() {
            ensure!(
                md.is_file() && md.mode() & 0o6000 == 0 && md.mode() & 0o004 != 0,
                "invalid signed Runtime JIT library"
            );
        } else {
            ensure!(
                md.is_dir() && md.mode() & 0o001 != 0,
                "invalid signed Runtime JIT directory"
            );
        }
    }
    ensure!(source.canonicalize()? == source, "escaped Runtime JIT path");
    driver_contract::check_elf("libnvrtc.so.13", fs::File::open(&source)?)?;

    let dir = root.join("run/driver");
    let md = dir.symlink_metadata()?;
    ensure!(
        md.uid() == owner && md.is_dir() && md.mode() & 0o022 == 0 && dir.canonicalize()? == dir,
        "untrusted Guest driver directory"
    );
    let target = Path::new("/").join(relative);
    symlink(&target, dir.join("libnvrtc.so"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn layout() -> Layout<'static> {
        Layout {
            entry: "/app/example-service",
            runtime_dir: "/opt/engine",
            run: Path::new("/data/worker/run-one"),
            runtime: Path::new("/data/worker/run-one/runtime"),
            unit: "nahwa-vllm-1234",
            uid: 995,
            gid: 986,
            memory_bytes: 68 << 30,
        }
    }

    #[test]
    fn only_one_literal_application_rule_can_be_rendered() -> Result<()> {
        for valid in ["/app/engine", "/app/secondary_service-1.2"] {
            let rendered = policy(valid, layout().runtime_dir)?;
            assert_eq!(
                rendered
                    .lines()
                    .filter(|line| line.starts_with("allow/exec+/app/"))
                    .collect::<Vec<_>>(),
                [format!("allow/exec+{valid}")]
            );
        }
        for entry in [
            "",
            "/app/",
            "/app/..",
            "/app/.hidden",
            "/app/../sh",
            "//app/run",
            "/app/a/b",
            "/app/svc*",
            "/app/[svc]",
            "/app/$(sh)",
            "/app/hi;id",
            "/app/x\nlock:off",
            "/app/a\r",
            "/app/a\\x00",
            "/app/a\0",
            "/app/你好",
            "/other/bin",
        ] {
            assert!(policy(entry, layout().runtime_dir).is_err());
            assert!(Layout { entry, ..layout() }.validate().is_err());
        }
        assert!(policy(&format!("/app/{}", "a".repeat(161)), layout().runtime_dir).is_err());
        for invalid in [
            "",
            "/opt",
            "/opt/",
            "/opt/../etc",
            "/opt/.hidden",
            "/opt/a/**",
            "/opt/a:b",
            "/opt/a/b",
            "/opt/runtime\nlock:off",
            "/usr/bin",
            "/opt/cuda-link",
        ] {
            assert!(policy(layout().entry, invalid).is_err());
            assert!(environment(invalid).is_err());
            assert!(
                Layout {
                    runtime_dir: invalid,
                    ..layout()
                }
                .validate()
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn the_only_runtime_directory_must_be_real_and_unique() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let opt = dir.path();
        fs::create_dir(opt.join("cuda-link"))?;
        assert!(installed_runtime(opt).is_err());
        fs::create_dir(opt.join("serving"))?;
        assert_eq!(installed_runtime(opt)?, "serving");
        symlink("serving", opt.join("alias"))?;
        assert!(installed_runtime(opt).is_err());
        fs::remove_file(opt.join("alias"))?;
        fs::create_dir(opt.join("alternate"))?;
        assert!(installed_runtime(opt).is_err());
        let rendered = policy("/app/service", "/opt/serving")?;
        assert!(rendered.lines().any(|l| l == "allow/exec+/opt/serving/**"));
        assert_eq!(
            rendered
                .lines()
                .filter(|l| l.starts_with("allow/exec+/opt/"))
                .count(),
            1
        );
        Ok(())
    }

    #[test]
    fn shared_library_paths_belong_to_the_selected_runtime() -> Result<()> {
        let d = "/opt/selected";
        assert_eq!(
            engine_library(Path::new("/image"), d)?,
            Path::new(
                "/image/opt/selected/lib/python3.12/site-packages/torch/lib/libtorch_python.so"
            )
        );
        let env = environment(d)?;
        assert!(env.iter().all(|v| !v.starts_with("LD_")));
        let rules = policy("/app/run", d)?;
        assert!(!rules.contains("passenv+LD_"));
        assert!(!rules.contains("allow_unsafe_exec_libc"));
        for bad in [
            "",
            "relative",
            "../opt/env",
            "/opt/../run",
            "/opt/env:/tmp",
            "/opt/serving/",
            "/opt/env\nLD_PRELOAD=x",
        ] {
            assert!(engine_library(Path::new("/image"), bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn compilation_cache_defaults_use_private_volatile_scratch() -> Result<()> {
        let env = environment(layout().runtime_dir)?;
        let policy = policy(layout().entry, layout().runtime_dir)?;
        for (name, value) in [
            ("XDG_CACHE_HOME", "/tmp/.cache"),
            ("CUDA_CACHE_PATH", "/tmp/.nv/ComputeCache"),
            ("TRITON_CACHE_DIR", "/tmp/.triton/cache"),
            ("TORCHINDUCTOR_CACHE_DIR", "/tmp/torchinductor_guest"),
            ("VLLM_CACHE_ROOT", "/tmp/.cache/vllm"),
        ] {
            assert_eq!(
                env.iter()
                    .filter_map(|entry| entry.split_once('='))
                    .filter_map(|(key, value)| (key == name).then_some(value))
                    .collect::<Vec<_>>(),
                [value]
            );
            assert!(policy.lines().any(|line| line == format!("passenv+{name}")));
        }
        let scratch = Layout::private_filesystems();
        let tmp = scratch.iter().find(|m| m.destination == "/tmp").unwrap();
        assert_eq!(tmp.kind, "tmpfs");
        assert_eq!(tmp.source, Path::new("tmpfs"));
        assert!(tmp.options.contains(&"nodev"));
        assert!(tmp.options.contains(&"nosuid"));
        assert_eq!(
            scratch.iter().filter(|m| m.destination == "/tmp").count(),
            1
        );
        assert!(
            scratch
                .iter()
                .chain(layout().application_mounts().iter())
                .all(|m| !m.destination.starts_with("/tmp/"))
        );
        assert!(
            layout()
                .application_mounts()
                .iter()
                .all(|m| m.options.contains(&"ro") && m.options.contains(&"nodev"))
        );
        assert!(
            policy
                .lines()
                .any(|line| line == "default/read,write,exec,net:deny")
        );
        assert!(!policy.lines().any(|line| {
            (line.starts_with("allow/write+") || line.starts_with("allow/read,write+"))
                && (line.contains("+/data") || line.contains("+/run"))
        }));
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_paths_and_privileged_or_unbounded_inputs() {
        assert!(layout().validate().is_ok());
        for unit in [
            "",
            "-a",
            "other",
            "nahwa-",
            "nahwa-x.service",
            "nahwa-a/b",
            "nahwa-a\nDevicePolicy=auto",
            "nahwa-a@0",
            "nahwa-a_0",
        ] {
            assert!(Layout { unit, ..layout() }.validate().is_err());
        }
        for run in [
            "/",
            "/data",
            "/etc/run",
            "/data/foo//bar",
            "/data/foo/../bar",
            "/data/foo:bar",
        ] {
            assert!(
                Layout {
                    run: Path::new(run),
                    ..layout()
                }
                .validate()
                .is_err()
            );
        }
        for bad in [
            Layout {
                runtime: Path::new("/data"),
                ..layout()
            },
            Layout { uid: 0, ..layout() },
            Layout {
                gid: u32::MAX,
                ..layout()
            },
            Layout {
                memory_bytes: 0,
                ..layout()
            },
            Layout {
                memory_bytes: u64::MAX,
                ..layout()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn the_guest_only_sees_the_requested_rootless_view() -> Result<()> {
        let layout = layout();
        let mut mounts = Layout::private_filesystems();
        mounts.extend(layout.application_mounts());
        let plan = json!([{"type":"c","path":"/dev/example","major":42,"minor":0}]);
        let spec = layout.spec(&layout.run.join("bundle/rootfs"), &mounts, &plan)?;
        assert_eq!(spec["root"]["readonly"], true);
        assert_eq!(spec["process"]["args"], json!([layout.entry]));
        assert_eq!(spec["process"]["noNewPrivileges"], true);
        assert_eq!(spec["process"]["terminal"], false);
        assert!(
            spec["process"]["capabilities"]
                .as_object()
                .unwrap()
                .values()
                .all(|x| x == &json!([]))
        );
        assert_eq!(
            spec["linux"]["uidMappings"],
            json!([{"containerID":0,"hostID":layout.uid,"size":1}])
        );
        assert_eq!(
            spec["linux"]["gidMappings"],
            json!([{"containerID":0,"hostID":layout.gid,"size":1}])
        );
        assert_eq!(spec["linux"]["devices"], plan);
        assert_eq!(spec["linux"]["resources"]["memory"]["limit"], 68_u64 << 30);
        assert_eq!(
            spec["linux"]["cgroupsPath"],
            "/system.slice/nahwa-vllm-1234.service/guest"
        );
        assert!(spec.get("hooks").is_none() && spec.get("annotations").is_none());
        let ns = spec["linux"]["namespaces"].as_array().unwrap();
        assert_eq!(ns.len(), 6);
        for name in ["pid", "network", "ipc", "uts", "mount", "user"] {
            assert!(ns.contains(&json!({"type":name})));
        }
        let mount = |path: &str| {
            spec["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["destination"] == path)
                .unwrap()
        };
        assert_eq!(mount("/dev/shm")["options"][3], "size=8589934592");
        assert_eq!(mount("/tmp")["options"][3], "size=12884901888");
        for m in spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["type"] == "bind")
        {
            assert_eq!(m["options"], json!(["rbind", "ro", "nosuid", "nodev"]));
            assert!(m.get("directory").is_none());
        }
        for name in ["usr", "etc", "opt"] {
            let path = format!("/{name}");
            assert_eq!(mount(&path)["source"], json!(layout.runtime.join(name)));
        }
        for forbidden in [
            "/usr/bin/python3.12",
            "/usr/lib",
            "/usr/lib64",
            layout.runtime_dir,
            "/etc/passwd",
        ] {
            assert!(!mounts.iter().any(|m| m.destination == forbidden));
        }
        assert_eq!(
            mount(LIB_DIR)["source"],
            json!(layout.run.join("driver-view"))
        );
        assert_eq!(mount("/data")["source"], "/data/worker/run-one/volume");
        assert_eq!(
            mount("/run/actr")["source"],
            "/data/worker/run-one/hyper/ipc"
        );
        assert_eq!(
            mount("/run/actrium")["source"],
            "/data/worker/run-one/trusted"
        );
        Ok(())
    }

    #[test]
    fn signed_policy_and_environment_keep_inference_local() {
        let rendered = policy(layout().entry, layout().runtime_dir).unwrap();
        let env = environment(layout().runtime_dir).unwrap();
        let mut keys = BTreeSet::new();
        for entry in &env {
            let (name, value) = entry.split_once('=').unwrap();
            assert!(keys.insert(name) && !value.contains("://"));
        }
        for entry in [
            "VLLM_USE_RUST_FRONTEND=1",
            "HF_HUB_OFFLINE=1",
            "VLLM_HOST_IP=127.0.0.1",
            "PYTHONDONTWRITEBYTECODE=1",
            "VLLM_NO_USAGE_STATS=1",
            "TRANSFORMERS_OFFLINE=1",
            "TRITON_LIBCUDA_PATH=/usr/lib/x86_64-linux-gnu",
        ] {
            assert!(env.iter().any(|e| e == entry));
            let name = entry.split_once('=').unwrap().0;
            assert!(
                rendered
                    .lines()
                    .any(|line| line == format!("passenv+{name}"))
            );
        }
        assert_eq!(rendered.lines().last(), Some("lock:on"));
        for rule in [
            "default/read,write,exec,net:deny",
            "allow/exec+/app/example-service",
            "allow/net/connect+/run/actr/guest.sock",
            "allow/net/connect+/run/actrium/guest.sock",
            "allow/net/bind,net/connect+/tmp/**",
            "filter/chmod+/dev/nvidia*",
        ] {
            assert!(rendered.lines().any(|line| line == rule));
        }
        assert!(rendered.lines().any(|line| line == "allow/fs+squashfs"));
        assert!(rendered.lines().any(|line| line == "allow/fs+fuseblk"));
        let approved = driver_names()
            .map(|name| format!("allow/exec+/run/driver/{name}"))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            rendered
                .lines()
                .filter(|line| line.starts_with("allow/exec+/run/"))
                .map(str::to_owned)
                .collect::<BTreeSet<_>>(),
            approved
        );
        assert_eq!(
            rendered
                .lines()
                .filter(|l| l.starts_with("allow/net/"))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "allow/net/link+route",
                "allow/net/bind+127.0.0.1/32!0",
                "allow/net/bind+::1/128!0",
                "allow/net/bind,net/connect+127.0.0.1/32!32768-60999",
                "allow/net/bind,net/connect+::1/128!32768-60999",
                "allow/net/bind,net/connect+!unnamed",
                "allow/net/bind,net/connect+/tmp/**",
                "allow/net/connect+/run/actr/guest.sock",
                "allow/net/connect+/run/actrium/guest.sock",
                "allow/net/bind+@cuda-uvmfd-*"
            ])
        );
        assert!(!rendered.contains("passenv+LD_"));
        assert!(env.iter().all(|l| !l.starts_with("LD_")));
        assert_eq!(
            rendered
                .lines()
                .filter(|l| l.starts_with("allow/exec+/tmp"))
                .collect::<Vec<_>>(),
            ["allow/exec+/tmp/**/*.so"]
        );
        assert_eq!(
            rendered
                .lines()
                .filter(|l| l.starts_with("allow/ioctl+"))
                .count(),
            37
        );
    }

    #[test]
    fn mount_targets_never_follow_existing_links_or_replace_payloads() -> Result<()> {
        let base = tempfile::tempdir()?;
        let root = base.path().join("root");
        let sentinel = base.path().join("sentinel");
        fs::create_dir(&root)?;
        fs::create_dir(&sentinel)?;
        symlink(&sentinel, root.join("usr"))?;
        let mounts = [Mount::bind("/usr/bin/cc", "approved".into(), false)];
        assert!(prepare_targets(&root, &mounts).is_err());
        assert_eq!(fs::read_dir(&sentinel)?.count(), 0);
        fs::remove_file(root.join("usr"))?;
        prepare_targets(&root, &mounts)?;
        let target = root.join("usr/bin/cc");
        assert_eq!(target.metadata()?.mode() & 0o777, 0o644);
        fs::write(&target, b"preserve")?;
        assert!(prepare_targets(&root, &mounts).is_err());
        assert_eq!(fs::read(target)?, b"preserve");
        assert!(
            prepare_targets(&root, &[Mount::bind("/../injected", "bad".into(), true)]).is_err()
        );
        assert!(!base.path().join("injected").exists());
        Ok(())
    }

    #[test]
    fn jit_link_uses_only_the_signed_runtime_and_rejects_replacements() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let runtime = base.join("runtime");
        let root = base.join("rootfs");
        fs::create_dir(&runtime)?;
        fs::create_dir_all(root.join("run/driver"))?;
        fs::set_permissions(root.join("run/driver"), Permissions::from_mode(0o755))?;
        let uid = rustix::process::geteuid().as_raw();
        let alias = root.join("run/driver/libnvrtc.so");
        // No host fallback when this optional Runtime library is absent.
        prepare_nvrtc_alias(&root, &runtime, "/opt/engine", uid)?;
        assert_eq!(
            alias.symlink_metadata().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );

        let lib = runtime
            .join("opt/engine")
            .join(TOOLKIT)
            .join("lib/libnvrtc.so.13");
        fs::create_dir_all(lib.parent().unwrap())?;
        for dir in lib.parent().unwrap().ancestors() {
            if !dir.starts_with(&runtime) {
                break;
            }
            fs::set_permissions(dir, Permissions::from_mode(0o755))?;
        }
        let mut elf = [0_u8; 20];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 3;
        elf[18] = 62;
        fs::write(&lib, elf)?;
        fs::set_permissions(&lib, Permissions::from_mode(0o444))?;
        assert!(prepare_nvrtc_alias(&root, &runtime, "/opt/engine", uid ^ 1).is_err());
        prepare_nvrtc_alias(&root, &runtime, "/opt/engine", uid)?;
        assert_eq!(
            fs::read_link(&alias)?,
            Path::new("/opt/engine")
                .join(TOOLKIT)
                .join("lib/libnvrtc.so.13")
        );
        assert!(prepare_nvrtc_alias(&root, &runtime, "/opt/engine", uid).is_err());
        fs::remove_file(&alias)?;

        fs::set_permissions(&lib, Permissions::from_mode(0o666))?;
        assert!(prepare_nvrtc_alias(&root, &runtime, "/opt/engine", uid).is_err());
        fs::set_permissions(&lib, Permissions::from_mode(0o444))?;
        fs::remove_file(&lib)?;
        symlink("/etc/passwd", &lib)?;
        assert!(prepare_nvrtc_alias(&root, &runtime, "/opt/engine", uid).is_err());
        fs::remove_file(&lib)?;
        fs::write(&lib, b"not an ELF library")?;
        assert!(prepare_nvrtc_alias(&root, &runtime, "/opt/engine", uid).is_err());
        fs::remove_file(&lib)?;
        fs::write(&lib, elf)?;
        let parent = lib.parent().unwrap();
        let moved = base.join("moved-lib");
        fs::rename(parent, &moved)?;
        symlink(&moved, parent)?;
        assert!(prepare_nvrtc_alias(&root, &runtime, "/opt/engine", uid).is_err());
        assert_eq!(
            alias.symlink_metadata().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(prepare_nvrtc_alias(&root, &runtime, "/opt/../engine", uid).is_err());
        Ok(())
    }
}
