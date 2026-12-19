//! Check the running kernel and session prerequisites.

use super::{Level, Report};
use std::ffi::CStr;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// `major.minor` of a kernel release such as `6.12.38+deb13-amd64`.
fn version(release: &str) -> Option<(u32, u32)> {
    let mut numbers = release
        .split(|c: char| !c.is_ascii_digit())
        .map(str::parse::<u32>);
    Some((numbers.next()?.ok()?, numbers.next()?.ok()?))
}

pub(super) fn kernel(report: &mut Report) {
    // SAFETY: a zeroed utsname is a valid one to have filled in.
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: uname fills the structure it is given, which outlives the
    // call. Zeroed, every field already ends in a zero byte if it fails.
    unsafe { libc::uname(&mut name) };
    // SAFETY: the kernel ends the field with a zero byte.
    let release = unsafe { CStr::from_ptr(name.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    // What the core itself goes by: whether a pidfd says which process it
    // is. The version only explains a no.
    // SAFETY: pidfd_open returns a new descriptor or -1.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
    let apart = pidfd >= 0 && {
        // SAFETY: the descriptor was just returned to us and is owned here.
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as i32) };
        // SAFETY: a zeroed statfs is a valid one to have filled in.
        let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: fstatfs fills the structure it is given, for a
        // descriptor that is open.
        unsafe { libc::fstatfs(pidfd.as_raw_fd(), &mut fs) == 0 && fs.f_type == 0x5049_4446 }
    };
    if apart {
        report.ok(format!("Linux {release} supports pidfds"));
    } else {
        let old = version(&release).is_some_and(|version| version < (6, 9));
        report.problem(
            if old {
                format!("Linux {release} is too old")
            } else {
                format!("Linux {release} has no pidfd filesystem (pidfs)")
            },
            "vaultd identifies programs through pidfds and needs Linux 6.9 or later. \
             It does not start on this kernel.",
        );
    }

    // SAFETY: memfd_secret returns a new descriptor or -1.
    let secret = unsafe { libc::syscall(libc::SYS_memfd_secret, 0) };
    if secret >= 0 {
        // SAFETY: the descriptor was just returned to us.
        drop(unsafe { OwnedFd::from_raw_fd(secret as i32) });
        report.ok("keys in memory hidden from other processes (memfd_secret)");
    } else {
        report.note(
            "memfd_secret is not available",
            "Keys are kept in ordinary locked memory instead. memfd_secret is off by \
             default before Linux 6.5 and when hibernation is set up. Booting with \
             secretmem.enable=1 turns it on.",
        );
    }

    let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").ok();
    let (level, text, detail) = ptrace(scope.as_deref().map(str::trim));
    report.add(level, text, detail, None);
}

/// What the kernel's ptrace rule, Yama's `ptrace_scope`, means for the
/// programs vaultd hands secrets to. The core itself is closed to tracing
/// either way: by its file capability, or in system mode by being another
/// user's.
fn ptrace(scope: Option<&str>) -> (Level, String, &'static str) {
    const OPEN: &str = "Any program of yours can attach to another one, read its memory and \
                        make it run code of its choosing. A program that vaultd gave a \
                        secret to holds that secret in its memory, and a program it trusts \
                        can be made to ask for more. Setting kernel.yama.ptrace_scope to 1 \
                        lets a program trace only what it started itself.";
    const CHILDREN: &str = "A program can trace only the programs it started itself, so it \
                            cannot read the memory of a browser that is already running. It can \
                            still start one and trace that. Level 2 leaves tracing to root, at \
                            the cost that debuggers such as gdb and strace need sudo.";
    const ROOT: &str = "Only root can trace a program, so no program of yours can read the \
                        memory of another.";
    match scope {
        Some("1") => (
            Level::Ok,
            "tracing is limited to a program's own children (ptrace_scope 1)".into(),
            CHILDREN,
        ),
        Some(level @ ("2" | "3")) => (
            Level::Ok,
            format!("only root can trace programs (ptrace_scope {level})"),
            ROOT,
        ),
        Some(level) => (
            Level::Note,
            format!("any program can trace any other of yours (ptrace_scope {level})"),
            OPEN,
        ),
        None => (
            Level::Note,
            "any program can trace any other of yours (no Yama ptrace_scope)".into(),
            OPEN,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ptrace_scope_says_who_can_read_a_programs_memory() {
        assert_eq!(ptrace(Some("0")).0, Level::Note);
        assert_eq!(ptrace(None).0, Level::Note);
        assert_eq!(ptrace(Some("1")).0, Level::Ok);
        assert!(ptrace(Some("1")).1.contains("own children"));
        assert_eq!(ptrace(Some("2")).0, Level::Ok);
        assert!(ptrace(Some("3")).1.contains("only root"));
        // A value the kernel does not have is not taken for a safe one.
        assert_eq!(ptrace(Some("7")).0, Level::Note);
    }

    #[test]
    fn a_kernel_release_gives_its_version() {
        assert_eq!(version("6.12.38+deb13-amd64"), Some((6, 12)));
        assert_eq!(version("7.3.7-2-cachyos"), Some((7, 3)));
        assert_eq!(version("6.8.0-45-generic"), Some((6, 8)));
        assert!(version("6.8.0-45-generic").unwrap() < (6, 9));
        assert_eq!(version("unknown"), None);
    }
}
