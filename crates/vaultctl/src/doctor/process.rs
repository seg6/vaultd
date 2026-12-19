//! Read process identity, startup time and installation metadata.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

/// The process a pidfd stands for, as this process's own `/proc` has it.
pub(super) fn pid_of(pidfd: &OwnedFd) -> Option<u32> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
    pid_in(&info)
}

fn pid_in(fdinfo: &str) -> Option<u32> {
    let pid: i64 = fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))?
        .trim()
        .parse()
        .ok()?;
    // Nought and below stand for a process that is gone or out of sight.
    u32::try_from(pid).ok().filter(|pid| *pid > 0)
}

/// Tries what a program of the same user would try on the core, and says
/// what worked. Nothing is read: each attempt stops at being let in.
pub(super) fn reachable(pid: u32) -> Vec<&'static str> {
    let mut ways = Vec::new();
    // A process started with a file capability is not dumpable, and the
    // kernel then hides this link from everyone but root. This is the one
    // attempt a ptrace restriction such as Yama's does not also refuse.
    if fs::read_link(format!("/proc/{pid}/exe")).is_ok() {
        ways.push("its files in /proc are readable");
    }
    if fs::File::open(format!("/proc/{pid}/mem")).is_ok() {
        ways.push("its memory can be opened");
    }
    let mut byte = 0u8;
    let local = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let remote = libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 1,
    };
    // SAFETY: one byte of ours to read into. Whether we may is decided
    // before the address is looked at, and there is nothing at address 0.
    let read = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
    if read >= 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EFAULT) {
        ways.push("its memory can be read with process_vm_readv");
    }
    // Attaching, from a child that exits at once: a tracer that goes away
    // lets its tracee go, and the core is never stopped.
    // SAFETY: the child calls ptrace and _exit and nothing else.
    match unsafe { libc::fork() } {
        // SAFETY: two system calls, in a child that has this thread alone.
        // The last two arguments are an address and a word of options.
        0 => unsafe {
            let nothing = std::ptr::null_mut::<libc::c_void>();
            let seized = libc::ptrace(libc::PTRACE_SEIZE, pid as libc::pid_t, nothing, nothing);
            libc::_exit(if seized == 0 { 0 } else { 1 });
        },
        child if child > 0 => {
            let mut status = 0;
            // SAFETY: waits for the child made above, again when a signal
            // cut the wait short.
            let waited = unsafe {
                loop {
                    let waited = libc::waitpid(child, &mut status, 0);
                    if waited >= 0 || *libc::__errno_location() != libc::EINTR {
                        break waited;
                    }
                }
            };
            if waited == child && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                ways.push("a debugger can attach to it");
            }
        }
        _ => {}
    }
    ways
}

/// Whether a file carries a capability, which is what makes the kernel
/// start it closed to other programs of the same user.
pub(super) fn has_capability(file: &Path) -> bool {
    let Ok(path) = std::ffi::CString::new(file.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: a path ending in a zero byte, a constant name, and no buffer:
    // the call only says how large the value is.
    let size = unsafe {
        libc::getxattr(
            path.as_ptr(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    size > 0
}

/// When a process started, in seconds since the epoch. `/proc/<pid>/stat`
/// can be read for any process, including one closed to its own user, so
/// this works for the core in either mode.
fn started_at(pid: u32) -> Option<f64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let boot = fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    // SAFETY: sysconf has no preconditions.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    started_in(&stat, boot, u64::try_from(ticks).ok().filter(|t| *t > 0)?)
}

/// The start time in a line of `/proc/<pid>/stat`, given when the machine
/// booted and how many clock ticks make a second.
fn started_in(stat: &str, boot: u64, ticks: u64) -> Option<f64> {
    // The program's name comes second, in parentheses, and can itself hold
    // spaces and parentheses. The start time is the 22nd field, the 20th
    // after the name.
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    let start: u64 = rest.split_whitespace().nth(19)?.parse().ok()?;
    Some(boot as f64 + start as f64 / ticks as f64)
}

/// When a file was last put in place: its inode change time, which an
/// install sets and no archive can carry over, unlike the change time of
/// its contents. Setting its capabilities counts too.
fn installed_at(file: &Path) -> Option<f64> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(file).ok()?;
    Some(meta.ctime() as f64 + meta.ctime_nsec() as f64 / 1e9)
}

/// Whether `file` was installed after the process `pid` started, so that
/// the process still runs what was there before. The boot time is known
/// to the second, which the margin allows for.
pub(super) fn runs_older(pid: u32, file: &Path) -> bool {
    match (started_at(pid), installed_at(file)) {
        (Some(started), Some(installed)) => newer(installed, started),
        _ => false,
    }
}

fn newer(installed: f64, started: f64) -> bool {
    installed > started + 2.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::process::Command;
    #[test]
    fn a_processs_start_is_read_past_a_name_with_spaces_and_parentheses() {
        // pid, name, state, then fields 4 to 21, then the start time.
        let stat = "4242 (a (b) c) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 \
                    250 12345678 300 18446744073709551615";
        assert_eq!(started_in(stat, 1_000_000, 100), Some(1_000_002.5));
        assert_eq!(started_in("4242 (cut short) S 1", 1_000_000, 100), None);
        assert_eq!(started_in("no name at all", 1_000_000, 100), None);
    }

    #[test]
    fn this_process_started_before_now_and_after_boot() {
        let started = started_at(std::process::id()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        assert!(started <= now + 1.0, "{started} {now}");
        assert!(started > now - 24.0 * 3600.0 * 365.0, "{started} {now}");
    }

    #[test]
    fn a_file_counts_as_newer_only_past_the_margin() {
        assert!(newer(1003.0, 1000.0));
        assert!(!newer(1001.5, 1000.0));
        assert!(!newer(900.0, 1000.0));
    }

    #[test]
    fn a_file_without_a_capability_is_seen_as_such() {
        assert!(!has_capability(&std::env::current_exe().unwrap()));
        assert!(!has_capability(Path::new("/nonexistent")));
    }

    #[test]
    fn a_process_of_ones_own_that_was_started_plainly_is_open() {
        // This test binary has no file capability, so everything works on
        // it from a child of its own.
        let mut child = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
        let ways = reachable(child.id());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            ways.contains(&"its files in /proc are readable"),
            "{ways:?}"
        );
        assert!(ways.contains(&"its memory can be opened"), "{ways:?}");
    }

    #[test]
    fn the_process_behind_a_pidfd_is_read_from_its_description() {
        assert_eq!(
            pid_in("pos:\t0\nflags:\t02000002\nPid:\t4711\nNSpid:\t4711\n"),
            Some(4711)
        );
        // A process that has gone, and one that cannot be seen from here.
        assert_eq!(pid_in("pos:\t0\nPid:\t-1\n"), None);
        assert_eq!(pid_in("pos:\t0\nPid:\t0\n"), None);
        assert_eq!(pid_in("pos:\t0\n"), None);
        // SAFETY: pidfd_open returns a new descriptor or -1.
        let own = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0) };
        assert!(own >= 0);
        // SAFETY: a descriptor nobody else has.
        let own = unsafe { OwnedFd::from_raw_fd(own as i32) };
        assert_eq!(pid_of(&own), Some(std::process::id()));
    }
}
