use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static SANDBOX_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct SandboxWorkdir {
    path: PathBuf,
    owned: bool,
}

impl SandboxWorkdir {
    pub fn create_read_only() -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let pid = std::process::id();
            let seq = SANDBOX_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = std::env::temp_dir().join(format!("nexus-miner-sandbox-{pid}-{seq}"));
            if fs::create_dir(&candidate).is_ok() {
                if fs::set_permissions(&candidate, fs::Permissions::from_mode(0o555)).is_ok() {
                    return Self {
                        path: candidate,
                        owned: true,
                    };
                }
                let _ = fs::remove_dir(&candidate);
            }
            Self {
                path: PathBuf::from("/"),
                owned: false,
            }
        }
        #[cfg(not(unix))]
        {
            let pid = std::process::id();
            let seq = SANDBOX_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = std::env::temp_dir().join(format!("nexus-miner-sandbox-{pid}-{seq}"));
            if fs::create_dir(&candidate).is_ok() {
                return Self {
                    path: candidate,
                    owned: true,
                };
            }
            Self {
                path: std::env::temp_dir(),
                owned: false,
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SandboxWorkdir {
    fn drop(&mut self) {
        if !self.owned {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir(&self.path);
    }
}

pub fn apply_worker_sandbox(max_memory_bytes: u64) -> Result<(), String> {
    apply_resource_limits(max_memory_bytes);
    // Warm up thread-count detection before locking down filesystem access.
    let _ = std::thread::available_parallelism();

    #[cfg(target_os = "linux")]
    {
        linux::apply_linux_sandbox()?;
    }

    Ok(())
}

#[cfg(unix)]
fn apply_resource_limits(max_memory_bytes: u64) {
    if max_memory_bytes > 0 {
        let limit = libc::rlimit {
            rlim_cur: max_memory_bytes as libc::rlim_t,
            rlim_max: max_memory_bytes as libc::rlim_t,
        };
        unsafe {
            let _ = libc::setrlimit(libc::RLIMIT_AS, &limit);
        }
    }
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let nofile = libc::rlimit {
        rlim_cur: 64,
        rlim_max: 64,
    };
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
        let _ = libc::setrlimit(libc::RLIMIT_FSIZE, &zero);
        let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile);
    }
}

#[cfg(not(unix))]
fn apply_resource_limits(_max_memory_bytes: u64) {}

#[cfg(target_os = "linux")]
mod linux {
    use std::{ffi::CString, fs, io, mem::size_of, ptr};

    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_ulong = 1;
    const LANDLOCK_ACCESS_FS_V1_MASK: u64 = (1_u64 << 13) - 1;
    const LANDLOCK_ACCESS_FS_REFER: u64 = 1_u64 << 13;
    const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1_u64 << 14;
    const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1_u64 << 0;
    const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1_u64 << 1;

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const PR_CAP_AMBIENT: libc::c_int = 47;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: libc::c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    pub fn apply_linux_sandbox() -> Result<(), String> {
        unsafe {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                return Err(format!(
                    "PR_SET_DUMPABLE failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(format!(
                    "PR_SET_NO_NEW_PRIVS failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        drop_capabilities()?;
        isolate_namespaces_best_effort();
        apply_landlock()?;
        apply_seccomp()?;
        Ok(())
    }

    fn drop_capabilities() -> Result<(), String> {
        unsafe {
            let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
            let mut hdr = CapUserHeader {
                version: LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let data = [CapUserData::default(); 2];
            if libc::syscall(
                libc::SYS_capset,
                &mut hdr as *mut CapUserHeader,
                data.as_ptr(),
            ) != 0
            {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EPERM) {
                    return Err(format!("capset failed: {err}"));
                }
            }
        }
        Ok(())
    }

    fn isolate_namespaces_best_effort() {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let rc =
            unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
        if rc != 0 {
            let _ = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            return;
        }
        let _ = fs::write("/proc/self/setgroups", "deny\n");
        let _ = fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"));
        let _ = fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"));

        if let (Ok(none), Ok(root)) = (CString::new("none"), CString::new("/")) {
            unsafe {
                let _ = libc::mount(
                    none.as_ptr(),
                    root.as_ptr(),
                    ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    ptr::null(),
                );
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            if let (Ok(fstype), Ok(target), Ok(opts)) = (
                CString::new("tmpfs"),
                CString::new(cwd.as_os_str().as_encoded_bytes()),
                CString::new("size=4k,mode=0555"),
            ) {
                let mounted = unsafe {
                    libc::mount(
                        fstype.as_ptr(),
                        target.as_ptr(),
                        fstype.as_ptr(),
                        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                        opts.as_ptr().cast(),
                    )
                };
                if mounted == 0 {
                    unsafe {
                        if libc::chroot(target.as_ptr()) == 0 {
                            if let Ok(slash) = CString::new("/") {
                                let _ = libc::chdir(slash.as_ptr());
                            }
                        }
                    }
                }
            }
        }
    }

    fn apply_landlock() -> Result<(), String> {
        let abi = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                ptr::null::<LandlockRulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if abi < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
            ) {
                return Ok(());
            }
            return Err(format!("landlock version query failed: {err}"));
        }

        let mut handled_access_fs = LANDLOCK_ACCESS_FS_V1_MASK;
        if abi >= 2 {
            handled_access_fs |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi >= 3 {
            handled_access_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        let handled_access_net = if abi >= 4 {
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs,
            handled_access_net,
        };
        let attr_size = if abi >= 4 {
            size_of::<LandlockRulesetAttr>()
        } else {
            size_of::<u64>()
        };
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                attr_size,
                0usize,
            )
        };
        if ruleset_fd < 0 {
            return Err(format!(
                "landlock_create_ruleset failed: {}",
                io::Error::last_os_error()
            ));
        }
        let restrict_rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0usize) };
        let restrict_err = io::Error::last_os_error();
        unsafe {
            libc::close(ruleset_fd as libc::c_int);
        }
        if restrict_rc != 0 {
            return Err(format!("landlock_restrict_self failed: {restrict_err}"));
        }
        Ok(())
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn apply_seccomp() -> Result<(), String> {
        #[cfg(target_arch = "x86_64")]
        const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E;
        #[cfg(target_arch = "aarch64")]
        const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7;

        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_JSET: u16 = 0x40;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;

        const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
        const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

        const DATA_NR_OFFSET: u32 = 0;
        const DATA_ARCH_OFFSET: u32 = 4;
        const DATA_ARG0_LOW_OFFSET: u32 = 16;

        const fn stmt(code: u16, k: u32) -> libc::sock_filter {
            libc::sock_filter {
                code,
                jt: 0,
                jf: 0,
                k,
            }
        }

        const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
            libc::sock_filter { code, jt, jf, k }
        }

        const fn allow_nr(nr: libc::c_long) -> [libc::sock_filter; 2] {
            [
                jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1),
                stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            ]
        }

        let errno_eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        let errno_enosys = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
        let thread_flags = (libc::CLONE_VM | libc::CLONE_THREAD) as u32;

        let mut filter = Vec::with_capacity(128);
        // 1. Validate architecture.
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, DATA_ARCH_OFFSET));
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_CURRENT, 1, 0));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

        // 2. Load syscall number.
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, DATA_NR_OFFSET));

        // Return ENOSYS for clone3 so glibc falls back to clone(CLONE_VM|CLONE_THREAD).
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_clone3 as u32,
            0,
            1,
        ));
        filter.push(stmt(BPF_RET | BPF_K, errno_enosys));

        // Allow clone ONLY for intra-process threads (both CLONE_VM and CLONE_THREAD set).
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_clone as u32,
            0,
            5,
        ));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, DATA_ARG0_LOW_OFFSET));
        filter.push(jump(
            BPF_JMP | BPF_JSET | BPF_K,
            libc::CLONE_THREAD as u32,
            0,
            2,
        ));
        filter.push(jump(
            BPF_JMP | BPF_JSET | BPF_K,
            libc::CLONE_VM as u32,
            0,
            1,
        ));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        filter.push(stmt(BPF_RET | BPF_K, errno_eperm));
        let _ = thread_flags;

        // Allow prctl only for thread naming (PR_SET_NAME / PR_GET_NAME).
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_prctl as u32,
            0,
            5,
        ));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, DATA_ARG0_LOW_OFFSET));
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::PR_SET_NAME as u32,
            1,
            0,
        ));
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::PR_GET_NAME as u32,
            0,
            1,
        ));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        filter.push(stmt(BPF_RET | BPF_K, errno_eperm));

        // Allow tgkill only when targeting this worker's own PID so it cannot signal other processes.
        let self_pid = std::process::id();
        filter.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_tgkill as u32,
            0,
            4,
        ));
        filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, DATA_ARG0_LOW_OFFSET));
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, self_pid, 0, 1));
        filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        filter.push(stmt(BPF_RET | BPF_K, errno_eperm));

        let allowed_syscalls: &[libc::c_long] = &[
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_close,
            libc::SYS_fstat,
            libc::SYS_lseek,
            libc::SYS_mmap,
            libc::SYS_munmap,
            libc::SYS_mprotect,
            libc::SYS_mremap,
            libc::SYS_brk,
            libc::SYS_madvise,
            libc::SYS_futex,
            libc::SYS_set_robust_list,
            libc::SYS_get_robust_list,
            libc::SYS_rseq,
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_sigaltstack,
            libc::SYS_sched_yield,
            libc::SYS_sched_getaffinity,
            libc::SYS_sched_setaffinity,
            libc::SYS_getrandom,
            libc::SYS_clock_gettime,
            libc::SYS_gettimeofday,
            libc::SYS_nanosleep,
            libc::SYS_clock_nanosleep,
            libc::SYS_getpid,
            libc::SYS_gettid,
            libc::SYS_getuid,
            libc::SYS_geteuid,
            libc::SYS_getgid,
            libc::SYS_getegid,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_restart_syscall,
        ];
        for &nr in allowed_syscalls {
            filter.extend_from_slice(&allow_nr(nr));
        }
        filter.push(stmt(BPF_RET | BPF_K, errno_eperm));

        let prog = libc::sock_fprog {
            len: u16::try_from(filter.len())
                .map_err(|_| "seccomp filter exceeded BPF instruction limit".to_string())?,
            filter: filter.as_mut_ptr(),
        };
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const libc::sock_fprog,
                0usize,
                0usize,
            )
        };
        if rc != 0 {
            return Err(format!(
                "PR_SET_SECCOMP failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn apply_seccomp() -> Result<(), String> {
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn worker_sandbox_blocks_secret_reads_writes_network_and_exec() {
        let secret_dir = tempfile::tempdir().unwrap();
        let wallet_file = secret_dir.path().join("miner-wallet-v2.json");
        let token_file = secret_dir.path().join("admin-token");
        fs::write(&wallet_file, b"{\"secret\":\"do-not-leak\"}").unwrap();
        fs::write(&token_file, b"super-secret-admin-token-0123456789").unwrap();

        let workdir = SandboxWorkdir::create_read_only();
        let write_target = secret_dir.path().join("escape.txt");
        let parent_pid = std::process::id() as libc::pid_t;

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let _ = std::env::set_current_dir(workdir.path());
            if apply_worker_sandbox(2 * 1024 * 1024 * 1024).is_err() {
                unsafe { libc::_exit(10) };
            }
            // 0. Signaling the parent PID via tgkill must be denied, while self tgkill succeeds.
            if unsafe { libc::syscall(libc::SYS_tgkill, parent_pid, parent_pid, 0) } == 0 {
                unsafe { libc::_exit(19) };
            }
            let own_pid = unsafe { libc::getpid() };
            let own_tid = unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t;
            if unsafe { libc::syscall(libc::SYS_tgkill, own_pid, own_tid, 0) } != 0 {
                unsafe { libc::_exit(20) };
            }
            // 1. Secret files must be unreadable.
            if let Err(err) = fs::read(&wallet_file) {
                if !matches!(err.kind(), ErrorKind::PermissionDenied) {
                    unsafe { libc::_exit(11) };
                }
            } else {
                unsafe { libc::_exit(12) };
            }
            if fs::read(&token_file).is_ok() {
                unsafe { libc::_exit(13) };
            }
            // 2. Arbitrary file creation must be denied.
            if fs::write(&write_target, b"pwned").is_ok() {
                unsafe { libc::_exit(14) };
            }
            // 3. Network socket creation must be denied.
            if std::net::TcpListener::bind("127.0.0.1:0").is_ok() {
                unsafe { libc::_exit(15) };
            }
            let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            if sock >= 0 {
                unsafe { libc::_exit(16) };
            }
            // 4. Child process fork and execve must be denied.
            if unsafe { libc::fork() } >= 0 {
                unsafe { libc::_exit(17) };
            }
            if std::process::Command::new("/bin/true").status().is_ok() {
                unsafe { libc::_exit(18) };
            }
            unsafe { libc::_exit(0) };
        }

        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "sandboxed child failed with raw status {status}"
        );
    }
}
