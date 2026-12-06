//! `doctor`: looks over an install and says what is wrong with it.
//!
//! Every check reads and nothing is changed. The one thing it starts is
//! the core, if the socket is there and nobody is behind it yet, because
//! that is what the first use would do as well.

use std::ffi::CStr;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use vault_session::bus::{KWALLET_NAMES, NAME};
use vault_session::import::Provider;
use vaultd_proto::{
    Call, Channel, Hello, Mode, Outcome, PROTOCOL_VERSION, Reply, Request, Response, StoreState,
    frame,
};

use crate::output::{self, Paint, count};
use crate::session::{Failure, Result};

const GUIDE: &str =
    "/usr/share/doc/vaultd/switching.md explains how to switch from another keyring.";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Level {
    Ok,
    Note,
    Problem,
}

/// A command that fixes a finding, and who runs it.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Fix {
    Run(String),
    AsRoot(String),
}

struct Finding {
    /// The heading it is printed under.
    section: &'static str,
    level: Level,
    /// One line that says what was found.
    text: String,
    /// What it means and what to do, in sentences.
    detail: String,
    fix: Option<Fix>,
}

#[derive(Default)]
struct Report {
    section: &'static str,
    findings: Vec<Finding>,
}

impl Report {
    /// Starts a group of findings.
    fn section(&mut self, name: &'static str) {
        self.section = name;
    }

    fn add(&mut self, level: Level, text: String, detail: &str, fix: Option<Fix>) {
        self.findings.push(Finding {
            section: self.section,
            level,
            text,
            detail: detail.to_owned(),
            fix,
        });
    }

    fn ok(&mut self, text: impl Into<String>) {
        self.add(Level::Ok, text.into(), "", None);
    }

    fn note(&mut self, text: impl Into<String>, detail: &str) {
        self.add(Level::Note, text.into(), detail, None);
    }

    fn note_fix(&mut self, text: impl Into<String>, detail: &str, fix: Fix) {
        self.add(Level::Note, text.into(), detail, Some(fix));
    }

    fn problem(&mut self, text: impl Into<String>, detail: &str) {
        self.add(Level::Problem, text.into(), detail, None);
    }

    fn problem_fix(&mut self, text: impl Into<String>, detail: &str, fix: Fix) {
        self.add(Level::Problem, text.into(), detail, Some(fix));
    }

    /// Prints the report. Without `verbose` only what needs attention is
    /// listed, problems first; with it, every check in the order it ran,
    /// each with its explanation.
    fn print(&self, verbose: bool) {
        let shown: Vec<&Finding> = if verbose {
            self.findings.iter().collect()
        } else {
            let of = |level| self.findings.iter().filter(move |f| f.level == level);
            of(Level::Problem).chain(of(Level::Note)).collect()
        };
        let width = shown
            .iter()
            .map(|finding| finding.section.len())
            .max()
            .unwrap_or(0);
        // Under the third column.
        let indent = " ".repeat(9 + width + 2);
        for finding in &shown {
            // The word is padded before it is coloured.
            let level = match finding.level {
                Level::Ok => output::paint(Paint::Green, "ok     "),
                Level::Note => output::paint(Paint::Yellow, "note   "),
                Level::Problem => output::paint(Paint::Red, "problem"),
            };
            println!(
                "{level}  {:<width$}  {}",
                finding.section,
                output::plain(&finding.text)
            );
            if verbose {
                for line in wrap(
                    &finding.detail,
                    78usize.saturating_sub(indent.len()).max(40),
                ) {
                    println!(
                        "{indent}{}",
                        output::paint(Paint::Dim, &output::plain(&line))
                    );
                }
            }
            let fix = match &finding.fix {
                Some(Fix::Run(command)) => command.clone(),
                Some(Fix::AsRoot(command)) => format!("sudo {command}"),
                None => continue,
            };
            println!("{indent}fix: {}", output::paint(Paint::Cyan, &fix));
        }
        if !shown.is_empty() {
            println!();
        }
        let (problems, notes) = (self.count(Level::Problem), self.count(Level::Note));
        let mut summary = count(problems, "problem");
        if notes > 0 {
            summary.push_str(&format!(", {}", count(notes, "note")));
        }
        let passed = format!(", {} ok.", self.count(Level::Ok));
        let colour = if problems == 0 {
            Paint::Green
        } else {
            Paint::Red
        };
        print!("{}{passed}", output::paint(colour, &summary));
        if verbose {
            println!();
        } else {
            println!(" All checks: vaultctl doctor -v");
        }
    }

    fn count(&self, level: Level) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.level == level)
            .count()
    }

    fn problems(&self) -> usize {
        self.count(Level::Problem)
    }
}

/// Breaks sentences into lines of at most `width` characters.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// `major.minor` of a kernel release such as `6.12.38+deb13-amd64`.
fn version(release: &str) -> Option<(u32, u32)> {
    let mut numbers = release
        .split(|c: char| !c.is_ascii_digit())
        .map(str::parse::<u32>);
    Some((numbers.next()?.ok()?, numbers.next()?.ok()?))
}

fn kernel(report: &mut Report) {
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

/// Says hello to whatever answers on the core's socket. Gives the state
/// and the mode it reports and the process that wrote the answer.
///
/// The kernel notes the writer of each message. What a socket says about
/// its other end is something else: the process that made the listening
/// socket, and for a core that the service manager starts on demand that
/// is the service manager.
fn answer(socket: &Path) -> io::Result<(StoreState, Mode, Option<u32>)> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let told = frame::tell_senders(stream.as_fd()).is_ok();
    let hello = frame::encode(&Request {
        id: 1,
        call: Call::Hello(Hello {
            version: PROTOCOL_VERSION,
            channel: Channel::Direct,
            client: "vaultctl".into(),
        }),
    })?;
    frame::send(stream.as_fd(), &hello, None)?;
    let other = |what: &str| io::Error::other(what.to_owned());
    let reply = frame::recv_reply(stream.as_fd())?.ok_or_else(|| other("connection closed"))?;
    let writer = reply.sender.as_ref().filter(|_| told).and_then(pid_of);
    let response: Response = frame::decode(&reply.payload)?;
    match response.outcome {
        Outcome::Ok(Reply::Hello(hello)) => Ok((hello.state, hello.mode, writer)),
        Outcome::Ok(_) => Err(other("unexpected reply to the greeting")),
        Outcome::Err(body) => Err(io::Error::other(body.msg)),
    }
}

/// The process a pidfd stands for, as this process's own `/proc` has it.
fn pid_of(pidfd: &OwnedFd) -> Option<u32> {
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
fn reachable(pid: u32) -> Vec<&'static str> {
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
fn has_capability(file: &Path) -> bool {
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

/// A program of this install, which is installed next to this program.
pub(crate) fn installed(name: &str) -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(name)))
        .filter(|path| path.is_file())
}

/// The vaultd binary, which is installed next to this program.
fn installed_vaultd() -> Option<PathBuf> {
    installed("vaultd")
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
fn runs_older(pid: u32, file: &Path) -> bool {
    match (started_at(pid), installed_at(file)) {
        (Some(started), Some(installed)) => newer(installed, started),
        _ => false,
    }
}

fn newer(installed: f64, started: f64) -> bool {
    installed > started + 2.0
}

/// The command that gives the binary its file capabilities.
fn setcap(vaultd: &Path) -> String {
    format!(
        "setcap 'cap_ipc_lock=ep cap_setuid,cap_setgid=ei' {}",
        vaultd.display()
    )
}

/// Whether the binary has its file capabilities. The running vaultd's
/// own link in `/proc` cannot be read when everything is in order.
fn capability(report: &mut Report) {
    let Some(vaultd) = installed_vaultd() else {
        return;
    };
    // Already reported as the reason vaultd does not start.
    if report
        .findings
        .iter()
        .any(|finding| finding.text.starts_with("exits at startup"))
    {
        return;
    }
    if has_capability(&vaultd) {
        report.ok(format!("{} has its file capabilities", vaultd.display()));
    } else {
        report.problem_fix(
            format!("{} has no file capabilities", vaultd.display()),
            &format!(
                "Without them, other processes of uid {} can attach a debugger to \
                 vaultd while it starts.",
                uid()
            ),
            Fix::AsRoot(setcap(&vaultd)),
        );
    }
}

pub(crate) fn uid() -> u32 {
    // SAFETY: getuid cannot fail and has no preconditions.
    unsafe { libc::getuid() }
}

/// The unit root enables to have the system keep a user's store.
fn system_unit(uid: u32) -> String {
    format!("vaultd@{uid}.socket")
}

/// Checks the running vaultd. Returns whether it is in system mode: that
/// is what vaultd itself reports, or what the disk shows when nothing
/// answers.
fn core(report: &mut Report, socket: &Path) -> bool {
    let kept = vaultd_proto::kept_by_system(uid());
    let start = if kept {
        Fix::AsRoot(format!("systemctl enable --now {}", system_unit(uid())))
    } else {
        Fix::Run(
            "systemctl --user reset-failed vaultd.service; \
             systemctl --user enable --now vaultd.socket"
                .to_owned(),
        )
    };
    let answered = UnixStream::connect(socket)
        .map_err(|err| format!("Cannot connect to {}: {err}.", socket.display()))
        .and_then(|_| {
            answer(socket).map_err(|err| {
                format!(
                    "The socket {} accepts connections, but: {err}.",
                    socket.display()
                )
            })
        });
    let (state, mode, pid) = match answered {
        Ok(answer) => answer,
        Err(why) => {
            // The user's unit starts vaultd with --require-secure-exec, so
            // a binary without its capability exits at once. Installing a
            // new binary removes the capability.
            match installed_vaultd().filter(|path| !kept && !has_capability(path)) {
                Some(path) => report.problem_fix(
                    format!(
                        "exits at startup: {} has no file capabilities",
                        path.display()
                    ),
                    &format!(
                        "{why} vaultd refuses to start without its file capabilities, \
                         and installing a new binary removes them."
                    ),
                    Fix::Run(format!(
                        "sudo {} && systemctl --user reset-failed vaultd.service && \
                         systemctl --user restart vaultd.socket",
                        setcap(&path)
                    )),
                ),
                None => report.problem_fix(
                    "not running",
                    &format!("{why} The journal of the unit shows why it stopped."),
                    start,
                ),
            }
            return kept;
        }
    };
    let system = mode == Mode::System;
    let who = pid.map_or(String::new(), |pid| format!(" (pid {pid})"));
    match state {
        StoreState::Uninitialised => report.note_fix(
            format!("running{who}, no store yet"),
            "",
            Fix::Run("vaultctl init".to_owned()),
        ),
        StoreState::Locked => report.ok(format!("running{who}, store locked")),
        _ => report.ok(format!("running{who}, store unlocked")),
    }
    if system {
        report.ok(format!("system mode, vaultd runs as vaultd-{}", uid()));
        files(report);
    } else {
        report.ok(format!("user mode, vaultd runs as uid {}", uid()));
    }
    if let (Some(pid), Some(vaultd)) = (pid, installed_vaultd())
        && runs_older(pid, &vaultd)
    {
        report.problem_fix(
            format!("started before {} was installed", vaultd.display()),
            "vaultd keeps running the program it was started from, so an upgrade takes \
             effect only once it is restarted. Until then, programs of the new install \
             may refuse to talk to it. Restarting locks the store.",
            if system {
                Fix::AsRoot(format!("systemctl restart vaultd@{}.service", uid()))
            } else {
                Fix::Run("systemctl --user restart vaultd.service".to_owned())
            },
        );
    }
    let Some(pid) = pid else {
        report.note(
            "could not check whether other programs can read vaultd's memory",
            "The kernel did not report which process answered. Linux 6.5 and later do.",
        );
        return system;
    };
    let ways = reachable(pid);
    if ways.is_empty() {
        report.ok(format!(
            "memory and debugging closed to other processes of uid {}",
            uid()
        ));
        return system;
    }
    let found = format!("Found: {}.", ways.join(", "));
    if system {
        report.problem_fix(
            format!(
                "vaultd memory readable or debuggable by other processes of uid {}",
                uid()
            ),
            &format!(
                "{found} In system mode vaultd runs as the user vaultd-{}, so this \
                 process is not the one the system started.",
                uid()
            ),
            Fix::Run(format!("systemctl status vaultd@{}.service", uid())),
        );
    } else {
        report.problem(
            format!(
                "vaultd memory readable or debuggable by other processes of uid {}",
                uid()
            ),
            &format!(
                "{found} vaultd protects itself when it starts, so this process is \
                 not the vaultd of this installation."
            ),
        );
    }
    system
}

/// The store's files in system mode: no program of the user may read
/// them.
fn files(report: &mut Report) {
    let store = vaultd_proto::system_store_path(uid());
    match fs::read_dir(&store) {
        Ok(_) => report.problem(
            format!(
                "store files in {} readable by uid {}",
                store.display(),
                uid()
            ),
            "The directory must belong to the user vaultd runs as, with mode 0700. \
             `vaultd-system on` sets that up.",
        ),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => report.ok(format!(
            "store files closed to other processes of uid {} ({})",
            uid(),
            store.display()
        )),
        // Kept somewhere else, by a vaultd somebody started by hand.
        Err(_) => {}
    }
}

/// One file that tells the bus whom to start for a name.
#[derive(Debug, PartialEq)]
pub(crate) struct Activation {
    pub(crate) file: PathBuf,
    pub(crate) exec: String,
}

/// The file the bus goes by for `name`: the first directory that has one
/// wins, and within a directory the file named after the name.
pub(crate) fn activation(dirs: &[PathBuf], name: &str) -> Option<Activation> {
    let read = |file: &Path| -> Option<Activation> {
        let text = fs::read_to_string(file).ok()?;
        let key = |key: &str| {
            text.lines()
                .filter_map(|line| line.split_once('='))
                .find(|(found, _)| found.trim() == key)
                .map(|(_, value)| value.trim().to_owned())
        };
        (key("Name")? == name).then(|| Activation {
            file: file.to_owned(),
            exec: key("Exec").unwrap_or_default(),
        })
    };
    dirs.iter().find_map(|dir| {
        read(&dir.join(format!("{name}.service"))).or_else(|| {
            let mut files: Vec<PathBuf> = fs::read_dir(dir)
                .ok()?
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "service"))
                .collect();
            files.sort_unstable();
            files.iter().find_map(|file| read(file))
        })
    })
}

pub(crate) fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn env_paths(name: &str, default: &str) -> Vec<PathBuf> {
    let value = std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_owned());
    value.split(':').map(PathBuf::from).collect()
}

pub(crate) fn home() -> PathBuf {
    env_path("HOME").unwrap_or_else(|| PathBuf::from("/"))
}

/// The directories the session bus reads its service files from, in the
/// order it goes by.
pub(crate) fn service_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    dirs.extend(env_path("XDG_RUNTIME_DIR"));
    dirs.push(env_path("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local/share")));
    dirs.extend(env_paths("XDG_DATA_DIRS", "/usr/local/share:/usr/share"));
    dirs.iter().map(|dir| dir.join("dbus-1/services")).collect()
}

fn bus(report: &mut Report, address: Option<&str>) {
    let bus = match vault_session::bus::connect(address) {
        Ok(bus) => bus,
        Err(err) => {
            report.problem(
                "cannot connect to the session bus",
                &format!(
                    "{err}. Apps find their keyring on the session bus. Run this \
                     command inside the desktop session."
                ),
            );
            return;
        }
    };
    match vault_session::bus::names_processes(&bus) {
        Ok(()) => report.ok("the session bus identifies the process behind each caller"),
        Err(why) => report.problem(
            "the session bus does not identify the process behind each caller",
            &format!("{why}. vault-session does not run on a bus like this."),
        ),
    }
    match vault_session::import::holder(&bus) {
        Some(holder) if holder.ours() => {
            let replaced = holder
                .program
                .as_deref()
                .is_some_and(|program| program.ends_with(" (deleted)"));
            let older = holder.pid.is_some_and(|pid| {
                installed("vault-session").is_some_and(|file| runs_older(pid, &file))
            });
            if replaced || older {
                report.problem_fix(
                    format!(
                        "{NAME} is provided by a vault-session started before the \
                         installed one"
                    ),
                    "It keeps running the program it was started from, so an upgrade \
                     takes effect only once it is restarted.",
                    Fix::Run(format!("systemctl --user restart {FRONT}")),
                );
            } else {
                report.ok(format!("{NAME} is provided by {}", holder.name()));
            }
        }
        Some(holder) => report.problem(
            format!("{NAME} is provided by {}", holder.name()),
            &format!("Apps store their secrets there and not in vaultd. {GUIDE}"),
        ),
        None => report.problem_fix(
            format!("no program provides {NAME}"),
            "vault-session is not running. Apps that store passwords will fail or \
             start another keyring.",
            // Only the session's own manager is known to have the unit.
            Fix::Run(match unit_states(Manager::User, &[FRONT]).as_deref() {
                Some([state]) if state == "enabled" => format!("systemctl --user start {FRONT}"),
                _ => format!("systemctl --user enable --now {FRONT}"),
            }),
        ),
    }
    // What the bus would start is only known for the session's own bus:
    // another bus reads other files.
    let dirs = match address {
        Some(_) => Vec::new(),
        None => service_dirs(),
    };
    let names: Vec<KWalletName> = KWALLET_NAMES
        .into_iter()
        .map(|name| KWalletName {
            name,
            holder: vault_session::import::holder_of(&bus, name),
            started: activation(&dirs, name),
        })
        .collect();
    kwallet(report, &names);
    if address.is_some() {
        return;
    }
    match activation(&service_dirs(), NAME) {
        Some(found) if is_vault_session(&found.exec) => report.ok(format!(
            "the session bus starts vault-session on demand ({})",
            found.file.display()
        )),
        Some(found) => report.problem_fix(
            format!(
                "the session bus starts `{}` on demand ({})",
                found.exec,
                found.file.display()
            ),
            &format!(
                "Whenever vault-session is not running, the next app that asks for \
                 {NAME} starts that keyring instead. A service file in the home \
                 directory takes priority over this one."
            ),
            Fix::Run(
                "install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
                 -t ~/.local/share/dbus-1/services"
                    .to_owned(),
            ),
        ),
        None => report.ok("the session bus starts no other keyring on demand"),
    }
}

/// One of the names KWallet's daemon goes by: who has it, and whom the
/// bus would start for it.
struct KWalletName {
    name: &'static str,
    holder: Option<Provider>,
    started: Option<Activation>,
}

const KWALLET_HINT: &str = "KWallet API from vaultd: \
                            /usr/share/vaultd/vault-session-kwallet.conf";

/// Who serves apps that use the KWallet API and not the Secret Service.
/// Nobody has to: this reports where such an app's secrets go.
fn kwallet(report: &mut Report, names: &[KWalletName]) {
    let listed = |names: &[&KWalletName]| {
        let names: Vec<&str> = names.iter().map(|name| name.name).collect();
        names.join(" and ")
    };
    let are = |names: &[&KWalletName]| match names.len() {
        1 => "is",
        _ => "are",
    };
    let (held, free): (Vec<&KWalletName>, Vec<&KWalletName>) =
        names.iter().partition(|name| name.holder.is_some());
    let theirs: Vec<&KWalletName> = held
        .iter()
        .copied()
        .filter(|name| name.holder.as_ref().is_some_and(|holder| !holder.ours()))
        .collect();
    if let Some(first) = theirs.first() {
        let holder = first
            .holder
            .as_ref()
            .map(Provider::name)
            .unwrap_or_default();
        report.note(
            format!("{} {} provided by {holder}", listed(&theirs), are(&theirs)),
            "Apps that use the KWallet API store their secrets there. From KDE \
             Frameworks 6.14, KWallet keeps them in the Secret Service, which is \
             vaultd when vault-session provides org.freedesktop.secrets.",
        );
        return;
    }
    if let Some(first) = held.first() {
        let holder = first
            .holder
            .as_ref()
            .map(Provider::name)
            .unwrap_or_default();
        report.ok(format!(
            "{} {} provided by {holder}, so vaultd serves apps that use the KWallet API",
            listed(&held),
            are(&held)
        ));
        return;
    }
    // No program provides them now. What matters is what the bus would
    // start.
    let other = free.iter().find_map(|name| {
        let started = name.started.as_ref()?;
        (!is_vault_session(&started.exec)).then_some((name.name, started))
    });
    let known = free.iter().any(|name| name.started.is_some());
    match other {
        Some((name, started)) => report.note(
            format!(
                "the session bus starts `{}` on demand for {name} ({})",
                started.exec,
                started.file.display()
            ),
            &format!("No program provides the name right now. {KWALLET_HINT}"),
        ),
        None if known => report.note_fix(
            "vault-session is running without KWallet support",
            &format!(
                "The bus would start vault-session for {}, but the running service \
                 was started without --kwallet. Put vault-session-kwallet.conf in \
                 place, then restart it.",
                listed(&free)
            ),
            Fix::Run(format!(
                "systemctl --user daemon-reload && systemctl --user restart {FRONT}"
            )),
        ),
        None => report.note(
            "no program provides the KWallet API",
            &format!(
                "Nobody owns {}, so apps that only support KWallet have nowhere to \
                 store secrets. {KWALLET_HINT}",
                listed(&free)
            ),
        ),
    }
}

pub(crate) fn is_vault_session(exec: &str) -> bool {
    exec.split_whitespace()
        .next()
        .and_then(|program| Path::new(program).file_name())
        .is_some_and(|file| file == "vault-session")
}

/// Whose service manager a unit belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Manager {
    User,
    System,
}

/// What `systemctl is-enabled` says about each unit, or nothing where
/// there is no systemctl or no manager to ask.
fn unit_states(manager: Manager, units: &[&str]) -> Option<Vec<String>> {
    let mut systemctl = Command::new("systemctl");
    if manager == Manager::User {
        systemctl.arg("--user");
    }
    let out = systemctl.arg("is-enabled").args(units).output().ok()?;
    let states: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|line| line.trim().to_owned())
        .collect();
    (states.len() == units.len()).then_some(states)
}

const CORE: &str = "vaultd.socket";
const FRONT: &str = "vault-session.service";
const THEIRS: [&str; 3] = [
    "gnome-keyring-daemon.socket",
    "gnome-keyring-daemon.service",
    "oo7-daemon.service",
];

fn units(report: &mut Report, system: bool) {
    // The user's own vaultd does not start in system mode, enabled or
    // not, so its unit is not looked at then.
    let ours: &[&str] = if system { &[FRONT] } else { &[CORE, FRONT] };
    let all: Vec<&str> = ours.iter().chain(&THEIRS).copied().collect();
    match unit_states(Manager::User, &all) {
        Some(states) => judge_units(report, Manager::User, ours, &all, &states),
        None => report.note(
            "no answer from the systemd user manager",
            "`systemctl --user is-enabled` gave no answer.",
        ),
    }
    if !system {
        return;
    }
    let unit = system_unit(uid());
    match unit_states(Manager::System, &[&unit]) {
        Some(states) => judge_units(report, Manager::System, &[&unit], &[&unit], &states),
        None => report.note(
            "no answer from systemd",
            "`systemctl is-enabled` gave no answer.",
        ),
    }
}

fn judge_units(
    report: &mut Report,
    manager: Manager,
    ours: &[&str],
    units: &[&str],
    states: &[String],
) {
    for (unit, state) in units.iter().zip(states) {
        let ours = ours.contains(unit);
        match (ours, state.as_str()) {
            (true, "enabled" | "enabled-runtime" | "static" | "linked" | "alias") => {
                report.ok(format!("{unit} is enabled"));
            }
            (true, "not-found" | "") => report.problem(
                format!("{unit} is not installed"),
                match manager {
                    Manager::User => {
                        "The user units belong in /usr/lib/systemd/user. dist/install.sh \
                         installs them."
                    }
                    Manager::System => {
                        "vaultd@.socket and vaultd@.service belong in \
                         /usr/lib/systemd/system. dist/install.sh installs them."
                    }
                },
            ),
            (true, state) => report.problem_fix(
                format!("{unit} is {state}"),
                "",
                match manager {
                    Manager::User => Fix::Run(format!("systemctl --user enable --now {unit}")),
                    Manager::System => Fix::AsRoot(format!("systemctl enable --now {unit}")),
                },
            ),
            (false, "not-found" | "") => {}
            (false, "masked" | "masked-runtime") => {
                report.ok(format!("{unit} is masked (another keyring)"));
            }
            (false, "enabled" | "enabled-runtime") => report.problem(
                format!("{unit} is enabled (another keyring)"),
                &format!(
                    "It starts another keyring, which can claim {NAME} before \
                     vault-session does. {GUIDE}"
                ),
            ),
            (false, state) => report.note(
                format!("{unit} is {state} (another keyring)"),
                &format!("It is not masked, so the desktop can still start it. {GUIDE}"),
            ),
        }
    }
}

/// The PAM services, by file name, whose configuration uses the module.
fn pam_services(dirs: &[PathBuf]) -> Vec<String> {
    let mut services = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(text) = fs::read_to_string(entry.path()) else {
                continue;
            };
            let used = text
                .lines()
                .map(|line| line.split('#').next().unwrap_or(""))
                .any(|line| line.contains("pam_vaultd.so"));
            if let (true, Ok(name)) = (used, entry.file_name().into_string())
                && !services.contains(&name)
            {
                services.push(name);
            }
        }
    }
    services.sort_unstable();
    services
}

fn pam(report: &mut Report, system: bool) {
    let mut places = vec![
        PathBuf::from("/usr/lib/security"),
        PathBuf::from("/usr/lib64/security"),
        PathBuf::from("/lib/security"),
    ];
    // Debian keeps modules under the name of the architecture.
    if let Ok(entries) = fs::read_dir("/usr/lib") {
        places.extend(entries.flatten().map(|entry| entry.path().join("security")));
    }
    let installed = places.iter().any(|dir| dir.join("pam_vaultd.so").is_file());
    let services = pam_services(&[PathBuf::from("/etc/pam.d"), PathBuf::from("/usr/lib/pam.d")]);
    let hint = "/usr/share/vaultd/vaultd.example has the lines to add to the PAM file of \
                the login manager. Without them the store is unlocked at the first \
                prompt or with `vaultctl unlock`.";
    match (installed, services.is_empty()) {
        (true, false) => {
            report.ok(format!(
                "login through {} unlocks the store",
                services.join(", ")
            ));
            if !system {
                report.note(
                    "login hands your login password to a core that runs as you",
                    "In user mode the core's socket is in a directory of yours, so any \
                     program of yours could listen there first and be given the password \
                     when you log in or unlock the screen. That is usually your sudo \
                     password too. vaultctl cannot tell the real core from such a program, \
                     because the kernel keeps the real one closed to your programs. In \
                     system mode the socket is in a directory of root's: \
                     `sudo vaultd-system on \"$USER\"`.",
                );
            }
        }
        (true, true) => report.note(
            "login does not unlock the store",
            &format!("pam_vaultd.so is installed, but no PAM service uses it. {hint}"),
        ),
        (false, false) => report.problem(
            format!(
                "PAM is set up to use pam_vaultd.so ({}), but the module is not installed",
                services.join(", ")
            ),
            "Install it as pam_vaultd.so in the directory of the other PAM modules.",
        ),
        (false, true) => report.note(
            "login does not unlock the store",
            &format!("pam_vaultd.so is not installed. {hint}"),
        ),
    }
}

fn prompter(report: &mut Report) {
    let next_to = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("vault-prompt")));
    match next_to {
        Some(path) if path.is_file() => {
            report.ok(format!("vault-prompt is installed ({})", path.display()));
        }
        Some(path) => report.note(
            format!("vault-prompt is not installed ({})", path.display()),
            "Without it there is no prompt window. Consent requests can only be \
             answered with `vaultctl consent`.",
        ),
        None => {}
    }
    if env_path("WAYLAND_DISPLAY").is_none() && env_path("DISPLAY").is_none() {
        report.note(
            "no display in this shell (WAYLAND_DISPLAY and DISPLAY unset)",
            "Inside a graphical session the prompt gets its display from the \
             systemd user manager, so this only matters outside one.",
        );
    }
}

/// Which portal backends a configuration names for the Secret portal, and
/// the file that says so: the first file found, as the portal reads one
/// file and no other.
pub(crate) fn secret_portal(
    dirs: &[PathBuf],
    desktops: &[String],
) -> Option<(PathBuf, Vec<String>)> {
    let file = dirs.iter().find_map(|dir| {
        desktops
            .iter()
            .map(|desktop| format!("{}-portals.conf", desktop.to_lowercase()))
            .chain(["portals.conf".to_owned()])
            .map(|name| dir.join(name))
            .find(|file| file.is_file())
    })?;
    let text = fs::read_to_string(&file).ok()?;
    let mut preferred = false;
    let mut default = None;
    let mut secret = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            preferred = line == "[preferred]";
        } else if preferred && let Some((key, value)) = line.split_once('=') {
            let value = value
                .split(';')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect();
            match key.trim() {
                "org.freedesktop.impl.portal.Secret" => secret = Some(value),
                "default" => default = Some(value),
                _ => {}
            }
        }
    }
    Some((file, secret.or(default).unwrap_or_default()))
}

fn portal(report: &mut Report) {
    let data = {
        let mut dirs =
            vec![env_path("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local/share"))];
        dirs.extend(env_paths("XDG_DATA_DIRS", "/usr/local/share:/usr/share"));
        dirs
    };
    let hint = "To use vaultd, add the line from /usr/share/vaultd/vaultd-portals.conf. \
                The file says where it goes.";
    if !data.iter().any(|dir| {
        dir.join("xdg-desktop-portal/portals/vaultd.portal")
            .is_file()
    }) {
        report.note(
            "vaultd.portal is not installed",
            "Sandboxed apps (Flatpak) cannot get their keys from vaultd. The file \
             belongs in /usr/share/xdg-desktop-portal/portals.",
        );
        return;
    }
    let mut dirs = vec![env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home().join(".config"))];
    dirs.extend(env_paths("XDG_CONFIG_DIRS", "/etc/xdg"));
    dirs.push(PathBuf::from("/etc"));
    dirs.extend(data);
    let dirs: Vec<PathBuf> = dirs
        .iter()
        .map(|dir| dir.join("xdg-desktop-portal"))
        .collect();
    let desktops: Vec<String> = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .split(':')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    match secret_portal(&dirs, &desktops) {
        Some((file, names)) if names.first().is_some_and(|name| name == "vaultd") => {
            report.ok(format!(
                "Flatpak apps get their keys from vaultd ({})",
                file.display()
            ));
        }
        Some((file, names)) => report.note(
            format!(
                "Flatpak apps get their keys from {}, not vaultd",
                match names.first() {
                    Some(name) => name.clone(),
                    None => "the portal backend the desktop picks".to_owned(),
                }
            ),
            &format!("{} selects it. {hint}", file.display()),
        ),
        None => report.note(
            "no portals.conf selects a secret portal for Flatpak apps",
            hint,
        ),
    }
}

/// `doctor`.
pub fn run(socket: &Path, address: Option<&str>, verbose: bool) -> Result<()> {
    let mut report = Report::default();
    report.section("kernel");
    kernel(&mut report);
    report.section("vaultd");
    // Before anything that starts a thread: one check forks.
    let system = core(&mut report, socket);
    // What protects vaultd in system mode is that it is another user's.
    if !system {
        capability(&mut report);
    }
    report.section("bus");
    bus(&mut report, address);
    report.section("services");
    units(&mut report, system);
    report.section("login");
    pam(&mut report, system);
    report.section("prompt");
    prompter(&mut report);
    report.section("flatpak");
    portal(&mut report);
    report.print(verbose);
    match report.problems() {
        0 => Ok(()),
        // The report has said how many.
        _ => Err(Failure::new("")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir =
                std::env::temp_dir().join(format!("vaultctl-doctor-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        fn file(&self, path: &str, text: &str) -> PathBuf {
            let file = self.0.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, text).unwrap();
            file
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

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

    #[test]
    fn the_bus_goes_by_the_first_directory_that_has_a_file_for_the_name() {
        let dir = Dir::new("bus");
        let ours = "[D-BUS Service]\nName=org.freedesktop.secrets\n\
                    Exec=/usr/bin/vault-session\nSystemdService=vault-session.service\n";
        let theirs = "[D-BUS Service]\nName=org.freedesktop.secrets\n\
                      Exec=/usr/bin/gnome-keyring-daemon --start --foreground --components=secrets\n";
        let system = dir.file("system/org.freedesktop.secrets.service", theirs);
        dir.file(
            "system/org.gnome.keyring.service",
            &theirs.replace("freedesktop.secrets", "gnome.keyring"),
        );
        let dirs = [dir.0.join("user"), dir.0.join("system")];

        // Only the system's: that is who would be started.
        let found = activation(&dirs, NAME).unwrap();
        assert_eq!(found.file, system);
        assert!(found.exec.starts_with("/usr/bin/gnome-keyring-daemon "));
        assert!(!is_vault_session(&found.exec));

        // The user's is used instead, whatever its file is called.
        let user = dir.file("user/vaultd.service", ours);
        let found = activation(&dirs, NAME).unwrap();
        assert_eq!(found.file, user);
        assert!(is_vault_session(&found.exec));

        // A file for another name is not one for this.
        assert_eq!(activation(&dirs[1..], "org.kde.kwalletd6"), None);
        assert_eq!(activation(&[dir.0.join("nowhere")], NAME), None);
    }

    #[test]
    fn kwallets_names_are_judged_by_who_has_them_and_who_would_be_started() {
        let program = |path: &str| {
            Some(Provider {
                pid: Some(7),
                program: Some(path.to_owned()),
            })
        };
        let started = |exec: &str| {
            Some(Activation {
                file: PathBuf::from("/usr/share/dbus-1/services/org.kde.kwalletd6.service"),
                exec: exec.to_owned(),
            })
        };
        let judge = |holders: [Option<Provider>; 2], starts: [Option<Activation>; 2]| {
            let names: Vec<KWalletName> = KWALLET_NAMES
                .into_iter()
                .zip(holders.into_iter().zip(starts))
                .map(|(name, (holder, started))| KWalletName {
                    name,
                    holder,
                    started,
                })
                .collect();
            let mut report = Report::default();
            kwallet(&mut report, &names);
            assert_eq!(report.findings.len(), 1, "one line for the two names");
            let finding = report.findings.remove(0);
            (finding.level, finding.text)
        };
        let ours = || program("/usr/bin/vault-session");
        let kde = || program("/usr/bin/kwalletd6");

        // The front end has both: said, and nothing to do.
        let (level, text) = judge([ours(), ours()], [None, None]);
        assert_eq!(level, Level::Ok);
        assert_eq!(
            text,
            "org.kde.kwalletd6 and org.kde.kwalletd5 are provided by vault-session \
             (pid 7), so vaultd serves apps that use the KWallet API"
        );

        // KDE's own daemon has them, which is how its desktop is meant
        // to be: worth knowing, and no problem.
        let (level, text) = judge([kde(), kde()], [started("/usr/bin/kwalletd6"), None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with(
                "org.kde.kwalletd6 and org.kde.kwalletd5 are provided by kwalletd6 (pid 7)"
            ),
            "{text}"
        );
        // One name each: the one that is not served from here is named.
        let (level, text) = judge([kde(), ours()], [None, None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with("org.kde.kwalletd6 is provided by kwalletd6"),
            "{text}"
        );

        // Nobody has them: who the bus would start is what counts.
        let (level, text) = judge([None, None], [started("/usr/bin/kwalletd6"), None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with(
                "the session bus starts `/usr/bin/kwalletd6` on demand for org.kde.kwalletd6"
            ),
            "{text}"
        );
        let ours_file = || started("/usr/bin/vault-session --kwallet");
        let (level, text) = judge([None, None], [ours_file(), ours_file()]);
        assert_eq!(level, Level::Note);
        assert!(text.contains("without KWallet support"), "{text}");
        let (level, text) = judge([None, None], [None, None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with("no program provides the KWallet API"),
            "{text}"
        );
        assert_eq!(Report::default().problems(), 0);
    }

    #[test]
    fn the_portal_reads_one_file_and_the_secret_line_goes_before_the_default() {
        let dir = Dir::new("portal");
        let dirs = [dir.0.join("home"), dir.0.join("system")];
        let desktops = ["GNOME".to_owned()];
        assert_eq!(secret_portal(&dirs, &desktops), None);

        // The desktop's own file: its default is who answers.
        let system = dir.file(
            "system/gnome-portals.conf",
            "[preferred]\ndefault=gnome;gtk;\n",
        );
        assert_eq!(
            secret_portal(&dirs, &desktops),
            Some((system, vec!["gnome".to_owned(), "gtk".to_owned()]))
        );

        // A file of the user's replaces it whole.
        let user = dir.file(
            "home/portals.conf",
            "[other]\norg.freedesktop.impl.portal.Secret=nobody\n\
             [preferred]\ndefault=gnome\norg.freedesktop.impl.portal.Secret = vaultd\n",
        );
        assert_eq!(
            secret_portal(&dirs, &desktops),
            Some((user, vec!["vaultd".to_owned()]))
        );

        // One named after the desktop goes before the general one.
        let named = dir.file("home/gnome-portals.conf", "[preferred]\n");
        assert_eq!(secret_portal(&dirs, &desktops), Some((named, Vec::new())));
        assert!(
            secret_portal(&dirs, &[])
                .unwrap()
                .0
                .ends_with("home/portals.conf")
        );
    }

    #[test]
    fn a_pam_service_counts_when_a_line_that_is_not_a_comment_names_the_module() {
        let dir = Dir::new("pam");
        dir.file(
            "etc/ly",
            "auth optional pam_vaultd.so\nsession optional pam_vaultd.so\n",
        );
        dir.file(
            "etc/sshd",
            "# auth optional pam_vaultd.so\nauth include system-auth\n",
        );
        dir.file(
            "etc/swaylock",
            "auth include login\nauth optional pam_vaultd.so # opens the store\n",
        );
        dir.file("lib/ly", "auth optional pam_vaultd.so\n");
        assert_eq!(
            pam_services(&[dir.0.join("etc"), dir.0.join("lib"), dir.0.join("nowhere")]),
            ["ly", "swaylock"]
        );
    }

    #[test]
    fn units_are_judged_by_whose_they_are() {
        let units = [
            "vaultd.socket",
            "vault-session.service",
            "gnome-keyring-daemon.socket",
            "gnome-keyring-daemon.service",
            "oo7-daemon.service",
        ];
        let judge = |states: [&str; 5]| {
            let mut report = Report::default();
            judge_units(
                &mut report,
                Manager::User,
                &[CORE, FRONT],
                &units,
                &states.map(str::to_owned),
            );
            report
                .findings
                .iter()
                .map(|finding| (finding.level, finding.text.clone()))
                .collect::<Vec<_>>()
        };
        // As it should be, with no other keyring installed.
        let fine = judge(["enabled", "enabled", "not-found", "not-found", "not-found"]);
        assert_eq!(fine.len(), 2);
        assert!(fine.iter().all(|(level, _)| *level == Level::Ok));

        // Ours off and another keyring's on are problems; one that is
        // merely not masked is worth a word.
        let mixed = judge(["disabled", "not-found", "enabled", "masked", "disabled"]);
        let levels: Vec<Level> = mixed.iter().map(|(level, _)| *level).collect();
        assert_eq!(
            levels,
            [
                Level::Problem,
                Level::Problem,
                Level::Problem,
                Level::Ok,
                Level::Note
            ]
        );
        assert_eq!(mixed[0].1, "vaultd.socket is disabled");
        assert_eq!(mixed[1].1, "vault-session.service is not installed");
    }

    #[test]
    fn the_systems_unit_is_roots_to_enable() {
        let unit = system_unit(1000);
        assert_eq!(unit, "vaultd@1000.socket");
        let mut report = Report::default();
        let states = ["disabled".to_owned()];
        judge_units(&mut report, Manager::System, &[&unit], &[&unit], &states);
        let finding = &report.findings[0];
        assert_eq!(finding.level, Level::Problem);
        assert_eq!(
            finding.fix,
            Some(Fix::AsRoot(
                "systemctl enable --now vaultd@1000.socket".to_owned()
            ))
        );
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
