//! Compile the approved OCI launch inputs into a sealed Syd profile.
//! Rules are constructed from the same paths, drivers, and environment as
//! the OCI spec. No command, policy fragment or endpoint comes from an RPC.

use super::{driver_names, environment, executable};
use anyhow::{Context, Result};
use std::fmt::Write;

pub(super) fn runtime_name(directory: &str) -> Result<&str> {
    directory
        .strip_prefix("/opt/")
        .filter(|name| crate::spec::component(name) && *name != "cuda-link")
        .context("invalid runtime directory")
}

fn filesystem(out: &mut String, entry: &str, runtime: &str) -> std::fmt::Result {
    // The kernel lock covers the read-only root and the private tmpfs
    // workspaces. Restrict actual execution separately below.
    for kind in [
        "ext4",
        "squashfs",
        "overlayfs",
        "fuseblk",
        "sysfs",
        "proc",
        "tmpfs",
    ] {
        writeln!(out, "allow/fs+{kind}")?;
    }
    writeln!(out, "sandbox/lock:on")?;
    for dir in ["/data", "/etc", "/sys", "/run", "/opt"] {
        writeln!(out, "allow/lock/readdir,read+{dir}")?;
    }
    for dir in ["/usr", "/app", runtime, "/run/driver"] {
        writeln!(out, "allow/lock/readdir,read,exec+{dir}")?;
    }
    writeln!(out, "allow/lock/readdir,read,write,ioctl+/dev")?;
    writeln!(out, "allow/lock/truncate+/dev/null")?;
    writeln!(out, "allow/lock/readdir,read,write,truncate+/proc")?;
    for (dir, extra) in [("/dev/shm", ""), ("/tmp", ",exec")] {
        writeln!(
            out,
            "allow/lock/readdir,read,write,create,truncate,mkdir,delete,rename,symlink,rmdir,bind{extra}+{dir}"
        )?;
    }

    writeln!(out, "default/read,write,exec,net:deny")?;
    // Metadata checks stay inside the Guest's mount namespace and Landlock view.
    writeln!(out, "allow/stat+/**")?;
    writeln!(out, "allow/readdir+/**")?;
    for path in [
        "/app", "/usr", "/etc", "/opt", "/data", "/run", "/sys", "/proc",
    ] {
        writeln!(out, "allow/read+{path}/**")?;
    }

    writeln!(out, "allow/exec+{entry}")?;
    writeln!(out, "allow/exec+{runtime}/**")?;
    for path in [
        "/usr/bin/**",
        "/usr/lib/**",
        "/usr/lib64/ld-linux-x86-64.so.2",
        "/usr/libexec/gcc/**",
        "/usr/sbin/ldconfig",
        "/usr/sbin/ldconfig.real",
    ] {
        writeln!(out, "allow/exec+{path}")?;
    }
    for driver in driver_names() {
        writeln!(out, "allow/exec+/run/driver/{driver}")?;
    }
    // The only writable execution target is compiler output in private /tmp.
    writeln!(out, "allow/exec+/tmp/**/*.so")?;
    for path in ["/tmp", "/dev/shm"] {
        writeln!(out, "allow/read,write,mktemp,readdir+{path}")?;
        writeln!(out, "allow/read,write+{path}/**")?;
        writeln!(
            out,
            "allow/create,mkdir,delete,rename,symlink,rmdir,truncate,chmod,chattr,mktemp+{path}/**"
        )?;
    }
    for object in ["pipe", "eventfd", "eventpoll"] {
        writeln!(out, "allow/create+!{object}")?;
    }
    writeln!(
        out,
        "allow/write,truncate,chmod,chattr+/proc/self/task/*/comm"
    )?;
    // /dev is private. Only the three leased compute nodes are present.
    writeln!(out, "allow/read+/dev/**")?;
    for name in [
        "null",
        "zero",
        "stdout",
        "stderr",
        "nvidia0",
        "nvidiactl",
        "nvidia-uvm",
    ] {
        writeln!(out, "allow/write+/dev/{name}")?;
    }
    writeln!(out, "allow/truncate+/dev/null")?;
    writeln!(out, "filter/chmod+/dev/nvidia*")?;
    writeln!(out, "filter/mkdir+/dev/nvidia-caps")
}

fn local_transport(out: &mut String) -> std::fmt::Result {
    // The sandbox verifies its private network namespace contains only lo.
    // Port zero is bind-only. The client and engine use kernel-assigned ports.
    const PORTS: &str = "32768-60999";
    writeln!(out, "allow/net/link+route")?;
    writeln!(out, "allow/lock/bind+0,{PORTS}")?;
    writeln!(out, "allow/lock/connect+{PORTS}")?;
    for host in ["127.0.0.1/32", "::1/128"] {
        writeln!(out, "allow/net/bind+{host}!0")?;
        writeln!(out, "allow/net/bind,net/connect+{host}!{PORTS}")?;
    }
    for socket in ["/run/actrium/guest.sock", "/run/actr/guest.sock"] {
        writeln!(out, "allow/net/connect+{socket}")?;
    }
    for addr in ["!unnamed", "/tmp/**"] {
        writeln!(out, "allow/net/bind,net/connect+{addr}")?;
    }
    writeln!(out, "allow/net/bind+@cuda-uvmfd-*")
}

fn accelerator(out: &mut String) -> std::fmt::Result {
    for terminal in ["TCGETS", "TIOCGWINSZ"] {
        writeln!(out, "allow/ioctl+{terminal}")?;
    }
    // Exact x86-64 driver ABI. Build _IOWR('F', command, size) values
    // explicitly so a changed structure size requires a new review.
    for (command, size) in [
        (0x27, 56),
        (0x29, 16),
        (0x2a, 32),
        (0x2b, 48),
        (0x4e, 56),
        (0x4f, 32),
        (0x57, 64),
        (0x58, 48),
        (0x5e, 40),
        (0xc8, 2304),
        (0xc9, 4),
        (0xce, 16),
        (0xcf, 16),
        (0xd2, 72),
        (0xd6, 8),
        (0xd7, 560),
        (0xda, 8),
    ] {
        let code = 0xc000_4600_u32 | size << 16 | command;
        writeln!(out, "allow/ioctl+{code:#x}")?;
    }
    // Unified memory uses separate unencoded requests and two initialization
    // operations. Neither the full ioctl class nor an arbitrary range is open.
    for code in [
        0x3000_0001_u32,
        0x3000_0002,
        0x17,
        0x18,
        0x19,
        0x1b,
        0x21,
        0x22,
        0x25,
        0x26,
        0x27,
        0x2a,
        0x2d,
        0x33,
        0x41,
        0x48,
        0x49,
        0x4b,
    ] {
        writeln!(out, "allow/ioctl+{code:#x}")?;
    }
    Ok(())
}

/// Produce the same bytes for offline approval, measurement and the supervisor.
pub fn policy(entry: &str, runtime_dir: &str) -> Result<String> {
    executable(entry)?;
    runtime_name(runtime_dir)?;
    let mut text = String::from("sandbox/exec,net:on\n");
    filesystem(&mut text, entry, runtime_dir)?;
    local_transport(&mut text)?;
    accelerator(&mut text)?;
    // The supervisor verifies the complete OCI environment before launching.
    // Propagate only those names. Preserve AT_SECURE and never rely on
    // loader variables. The read-only driver view supplies the CC helper.
    for assignment in environment(runtime_dir)? {
        let (key, _) = assignment
            .split_once('=')
            .context("invalid Guest environment")?;
        writeln!(text, "passenv+{key}")?;
    }

    // get_mempolicy is required for unified memory. The parent unit blocks
    // migration and NUMA mutation. The CPU JIT guard rejects writable executable
    // memory. The offline toolkit also requires non-PIE compiler processes.
    for capability in ["numa", "nice", "exec_nopie", "exec_memory"] {
        writeln!(text, "trace/allow_unsafe_{capability}:1")?;
    }
    writeln!(text, "lock:on")?;
    Ok(text)
}
