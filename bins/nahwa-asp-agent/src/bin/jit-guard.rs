//! Apply a per-mapping W^X restriction to the supervisor and its descendants.
//! This complements the measured image, filesystem policy and device grants.
//! It does not prevent aliases of the same storage or validate generated code.

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
)))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("the JIT guard requires the native Linux x86-64 ABI")
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
fn main() -> anyhow::Result<()> {
    native::launch()
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]
mod native {
    use anyhow::{Context, Result, ensure};
    use libc::{seccomp_data, sock_filter};
    use std::{
        env,
        ffi::CString,
        fs, io,
        mem::offset_of,
        os::unix::{ffi::OsStrExt, fs::MetadataExt},
        path::Path,
        ptr,
    };

    const ARCH_X86_64: u32 = 0xc000_003e;
    const X32: u32 = 0x4000_0000;
    const NR: u32 = offset_of!(seccomp_data, nr) as u32;
    const ARG0: u32 = offset_of!(seccomp_data, args) as u32;
    const PROTECTION: u32 = ARG0 + 16;
    const MMAP_FLAGS: u32 = ARG0 + 24;

    const fn load(offset: u32) -> sock_filter {
        sock_filter {
            code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
            k: offset,
            jt: 0,
            jf: 0,
        }
    }
    const fn branch(op: u32, value: u32, jt: u8, jf: u8) -> sock_filter {
        sock_filter {
            code: (libc::BPF_JMP | op | libc::BPF_K) as u16,
            k: value,
            jt,
            jf,
        }
    }
    const fn action(value: u32) -> sock_filter {
        sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            k: value,
            jt: 0,
            jf: 0,
        }
    }

    const DENY: sock_filter = action(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    const ALLOW: sock_filter = action(libc::SECCOMP_RET_ALLOW);
    const PROGRAM: [sock_filter; 27] = [
        load(offset_of!(seccomp_data, arch) as u32),
        branch(libc::BPF_JEQ, ARCH_X86_64, 1, 0),
        action(libc::SECCOMP_RET_KILL_PROCESS),
        load(NR),
        // x32 has the same audit architecture. Also exclude the legacy
        // x32-only syscall numbers on kernels predating the ABI split.
        branch(libc::BPF_JGE, X32, 0, 1),
        DENY,
        branch(libc::BPF_JGE, 548, 2, 0),
        branch(libc::BPF_JGE, 512, 0, 1),
        DENY,
        // Do not let a descendant turn a readable page into an implicitly
        // executable one. A query (all bits set) leaves the flags unchanged.
        branch(libc::BPF_JEQ, libc::SYS_personality as u32, 0, 5),
        load(ARG0),
        branch(libc::BPF_JEQ, u32::MAX, 2, 0),
        branch(libc::BPF_JSET, libc::READ_IMPLIES_EXEC as u32, 0, 1),
        DENY,
        ALLOW,
        // All three native interfaces put PROT_* in argument 2. Only mmap
        // interprets argument 3 as mapping flags.
        branch(libc::BPF_JEQ, libc::SYS_mmap as u32, 2, 0),
        branch(libc::BPF_JEQ, libc::SYS_mprotect as u32, 1, 0),
        branch(libc::BPF_JEQ, libc::SYS_pkey_mprotect as u32, 0, 7),
        load(PROTECTION),
        branch(libc::BPF_JSET, libc::PROT_EXEC as u32, 0, 5),
        branch(libc::BPF_JSET, libc::PROT_WRITE as u32, 5, 0),
        load(NR),
        branch(libc::BPF_JEQ, libc::SYS_mmap as u32, 0, 2),
        load(MMAP_FLAGS),
        branch(libc::BPF_JSET, libc::MAP_ANONYMOUS as u32, 1, 0),
        ALLOW,
        DENY,
    ];

    fn install() -> bool {
        let mut rules = PROGRAM;
        let program = libc::sock_fprog {
            len: rules.len() as u16,
            filter: rules.as_mut_ptr(),
        };
        // SAFETY: the prctl arguments are integers. The personality query
        // has no side effects. The kernel copies the program synchronously.
        // TSYNC may return a positive TID on failure. Only zero is success.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1_u64, 0_u64, 0_u64, 0_u64) == 0
                && libc::personality(u32::MAX.into()) & libc::READ_IMPLIES_EXEC == 0
                && libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    libc::SECCOMP_FILTER_FLAG_TSYNC,
                    &program,
                ) == 0
        }
    }

    fn trusted_file(path: &Path, executable: bool) -> Result<()> {
        let md = path.symlink_metadata()?;
        ensure!(
            md.is_file()
                && md.uid() == 0
                && md.nlink() == 1
                && md.mode() & 0o7022 == 0
                && md.len() > 0
                && (!executable || md.mode() & 0o111 != 0),
            "untrusted launch file"
        );
        Ok(())
    }

    fn paths(run: &Path, guard: &Path, supervisor: &Path, config: &Path) -> Result<()> {
        let root = run.parent().context("missing deployment root")?;
        let id = run
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("run-"))
            .context("missing run identity")?;
        ensure!(
            root.parent() == Some(Path::new("/data"))
                && id.len() == 32
                && id
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                && guard == root.join("tools/jit-guard")
                && supervisor.as_os_str() == root.join("tools/actr-oci-supervisor").as_os_str()
                && config.as_os_str() == run.join("bundle/launch.json").as_os_str(),
            "unexpected supervisor or deployment path"
        );
        Ok(())
    }

    pub(super) fn launch() -> Result<()> {
        let mut args = env::args_os().skip(1);
        let supervisor = args.next().context("missing supervisor")?;
        let config = args.next().context("missing launch specification")?;
        ensure!(args.next().is_none(), "unexpected arguments");
        let supervisor = Path::new(&supervisor);
        let config = Path::new(&config);
        let run = env::current_dir()?;
        let guard = env::current_exe()?;
        paths(&run, &guard, supervisor, config)?;
        let tools = guard.parent().context("missing tool directory")?;
        for dir in run.ancestors().chain([tools]) {
            let md = dir.symlink_metadata()?;
            ensure!(
                md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
                "untrusted launch directory"
            );
        }
        // The delegated supervisor can create its outputs but cannot replace
        // the root-owned input in this sticky directory.
        let bundle = run.join("bundle").symlink_metadata()?;
        ensure!(
            bundle.is_dir() && bundle.uid() == 0 && bundle.mode() & 0o7777 == 0o1770,
            "untrusted launch bundle"
        );
        trusted_file(&guard, true)?;
        trusted_file(supervisor, true)?;
        trusted_file(config, false)?;
        let exe = CString::new(supervisor.as_os_str().as_bytes())?;
        let spec = CString::new(config.as_os_str().as_bytes())?;
        let argv = [exe.as_ptr(), spec.as_ptr(), ptr::null()];
        ensure!(
            fs::read_dir("/proc/self/task")?.count() == 1,
            "guard must be single-threaded"
        );
        ensure!(install(), "could not enforce the JIT policy");
        // SAFETY: argv holds two live C strings followed by NULL. execv
        // preserves the calling environment and inherited non-CLOEXEC FDs.
        unsafe { libc::execv(exe.as_ptr(), argv.as_ptr()) };
        Err(io::Error::last_os_error()).context("execute supervisor")
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_accept_the_sibling_supervisor_and_current_bundle() {
            let run = Path::new("/data/example/run-1234567890abcdef1234567890abcdef");
            let guard = Path::new("/data/example/tools/jit-guard");
            let exe = Path::new("/data/example/tools/actr-oci-supervisor");
            let spec = run.join("bundle/launch.json");
            assert!(paths(run, guard, exe, &spec).is_ok());
            for path in [
                "actr-oci-supervisor",
                "/bin/sh",
                "/data/example/tools/./actr-oci-supervisor",
                "/data/other/tools/actr-oci-supervisor",
            ] {
                assert!(paths(run, guard, Path::new(path), &spec).is_err());
            }
            assert!(paths(run, guard, exe, &run.join("launch.json")).is_err());
            assert!(paths(run, guard, exe, &run.join("bundle/../bundle/launch.json")).is_err());
        }

        // After a fork in the test harness use only stack data, syscalls and
        // _exit. This leaves the parent entirely outside the extra filter.
        fn probe() -> libc::c_int {
            const N: usize = 4096;
            const RW: i32 = libc::PROT_READ | libc::PROT_WRITE;
            const RX: i32 = libc::PROT_READ | libc::PROT_EXEC;
            const RWX: i32 = RW | RX;
            const ANON: i32 = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            if !install() {
                return 1;
            }
            // SAFETY: all protection changes below refer to the single fresh
            // mapping. No generated code is executed and the process exits
            // immediately after the probe.
            unsafe {
                if libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0_u64, 0_u64, 0_u64, 0_u64) != 1 {
                    return 2;
                }
                if libc::syscall(libc::SYS_getpid | i64::from(X32)) != -1
                    || *libc::__errno_location() != libc::EPERM
                {
                    return 3;
                }
                if libc::mmap(ptr::null_mut(), N, RX, ANON, -1, 0) != libc::MAP_FAILED
                    || *libc::__errno_location() != libc::EPERM
                {
                    return 4;
                }
                if libc::mmap(ptr::null_mut(), N, RWX, libc::MAP_PRIVATE, -1, 0) != libc::MAP_FAILED
                    || *libc::__errno_location() != libc::EPERM
                {
                    return 5;
                }
                // A file-backed RX request reaches the kernel's descriptor check.
                if libc::mmap(ptr::null_mut(), N, RX, libc::MAP_PRIVATE, -1, 0) != libc::MAP_FAILED
                    || *libc::__errno_location() != libc::EBADF
                {
                    return 6;
                }
                let page = libc::mmap(ptr::null_mut(), N, RW, ANON, -1, 0);
                if page == libc::MAP_FAILED {
                    return 7;
                }
                if libc::mprotect(page, N, RWX) != -1 || *libc::__errno_location() != libc::EPERM {
                    return 8;
                }
                if libc::syscall(libc::SYS_pkey_mprotect, page, N, RWX, -1_i32) != -1
                    || *libc::__errno_location() != libc::EPERM
                {
                    return 9;
                }
                if libc::mprotect(page, N, RX) != 0 {
                    return 10;
                }
                if libc::munmap(page, N) != 0 {
                    return 11;
                }
                0
            }
        }

        #[test]
        fn child_enforces_wx_and_allows_jit_transition() {
            // SAFETY: the child runs the isolated syscall probe without
            // acquiring runtime locks or running any parent destructors.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe { libc::_exit(probe()) };
            }
            assert!(pid > 0, "fork failed");
            let mut status = 0;
            // SAFETY: wait for this exact child, writing one integer.
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(waited, pid);
            assert!(libc::WIFEXITED(status), "child terminated by signal");
            assert_eq!(libc::WEXITSTATUS(status), 0, "JIT guard probe failed");
        }
    }
}
