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

use crate::output::count;
use crate::session::{Failure, Result};

const GUIDE: &str = "/usr/share/doc/vaultd/switching.md says how to move over from another keyring";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Level {
    Ok,
    Note,
    Problem,
}

struct Finding {
    level: Level,
    text: String,
    /// What to do about it.
    hint: Option<String>,
}

#[derive(Default)]
struct Report(Vec<Finding>);

impl Report {
    fn ok(&mut self, text: impl Into<String>) {
        self.0.push(Finding {
            level: Level::Ok,
            text: text.into(),
            hint: None,
        });
    }

    fn note(&mut self, text: impl Into<String>, hint: &str) {
        self.0.push(Finding {
            level: Level::Note,
            text: text.into(),
            hint: Some(hint.to_owned()),
        });
    }

    fn problem(&mut self, text: impl Into<String>, hint: &str) {
        self.0.push(Finding {
            level: Level::Problem,
            text: text.into(),
            hint: Some(hint.to_owned()),
        });
    }

    fn print(&self) {
        for finding in &self.0 {
            let level = match finding.level {
                Level::Ok => "ok",
                Level::Note => "note",
                Level::Problem => "problem",
            };
            println!("{level:<8} {}", finding.text);
            if let Some(hint) = finding.hint.as_deref().filter(|hint| !hint.is_empty()) {
                println!("{:<8} {hint}", "");
            }
        }
    }

    fn problems(&self) -> usize {
        self.0
            .iter()
            .filter(|finding| finding.level == Level::Problem)
            .count()
    }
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
        report.ok(format!(
            "Linux {release} tells one process from the next by its descriptor"
        ));
    } else {
        let old = version(&release).is_some_and(|version| version < (6, 9));
        report.problem(
            format!(
                "Linux {release} does not tell one process from the next by its descriptor{}",
                if old { "" } else { " (no pidfs)" }
            ),
            "the core needs Linux 6.9 or later and does not start without it",
        );
    }

    // SAFETY: memfd_secret returns a new descriptor or -1.
    let secret = unsafe { libc::syscall(libc::SYS_memfd_secret, 0) };
    if secret >= 0 {
        // SAFETY: the descriptor was just returned to us.
        drop(unsafe { OwnedFd::from_raw_fd(secret as i32) });
        report.ok("keys can be kept in memory the kernel itself cannot read (memfd_secret)");
    } else {
        report.note(
            "memfd_secret is not available: keys are kept in locked ordinary memory",
            "it is off by default before Linux 6.5 and with hibernation set up; \
             secretmem.enable=1 on the kernel command line turns it on",
        );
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
    let reply = frame::recv_reply(stream.as_fd())?.ok_or_else(|| other("it hung up"))?;
    let writer = reply.sender.as_ref().filter(|_| told).and_then(pid_of);
    let response: Response = frame::decode(&reply.payload)?;
    match response.outcome {
        Outcome::Ok(Reply::Hello(hello)) => Ok((hello.state, hello.mode, writer)),
        Outcome::Ok(_) => Err(other("it answered something else than a greeting")),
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
        ways.push("its files in /proc can be read");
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

/// The core's executable, which is installed next to this one. The core's
/// own link in `/proc` is closed when things are as they should be.
fn capability(report: &mut Report) {
    let Some(vaultd) = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("vaultd")))
        .filter(|path| path.is_file())
    else {
        return;
    };
    if has_capability(&vaultd) {
        report.ok(format!(
            "{} has its file capability: the core is closed from the moment it starts",
            vaultd.display()
        ));
    } else {
        report.problem(
            format!(
                "{} has no file capability: until the core has closed itself, a moment \
                 after it starts, a program of yours can attach to it",
                vaultd.display()
            ),
            &format!(
                "setcap 'cap_ipc_lock=ep cap_setuid,cap_setgid=ei' {} (as root)",
                vaultd.display()
            ),
        );
    }
}

fn uid() -> u32 {
    // SAFETY: getuid cannot fail and has no preconditions.
    unsafe { libc::getuid() }
}

/// The unit root enables to have the system keep a user's store.
fn system_unit(uid: u32) -> String {
    format!("vaultd@{uid}.socket")
}

/// Looks at the core. Says whether it is the system's, which it is asked
/// itself; where nothing answers, what is on the disk has to do.
fn core(report: &mut Report, socket: &Path) -> bool {
    let kept = vaultd_proto::kept_by_system(uid());
    let start = if kept {
        format!("systemctl enable --now {} (as root)", system_unit(uid()))
    } else {
        "systemctl --user enable --now vaultd.socket".to_owned()
    };
    if let Err(err) = UnixStream::connect(socket) {
        report.problem(
            format!("the core does not answer at {}: {err}", socket.display()),
            &start,
        );
        return kept;
    }
    let (state, mode, pid) = match answer(socket) {
        Ok(answer) => answer,
        Err(err) => {
            report.problem(format!("the core does not answer properly: {err}"), &start);
            return kept;
        }
    };
    let system = mode == Mode::System;
    let who = pid.map_or(String::new(), |pid| format!(" (process {pid})"));
    match state {
        StoreState::Uninitialised => report.note(
            format!("the core answers{who}; there is no store yet"),
            "vaultctl init",
        ),
        StoreState::Locked => report.ok(format!("the core answers{who}; the store is locked")),
        _ => report.ok(format!("the core answers{who}; the store is open")),
    }
    if system {
        report.ok("the system keeps the store: the core runs as a user of its own (system mode)");
        files(report);
    } else {
        report.ok("the core is one of your own programs (user mode)");
    }
    let Some(pid) = pid else {
        report.note(
            "the kernel did not say which process answered: whether the core is \
             closed to other programs was not tried",
            "Linux 6.5 and later say it",
        );
        return system;
    };
    let ways = reachable(pid);
    match (ways.is_empty(), system) {
        (true, true) => report.ok(
            "the core is closed to your programs: its memory cannot be opened or \
             read, and nothing can attach to it",
        ),
        (true, false) => report.ok(
            "the core is closed to other programs of yours: its memory cannot be \
             opened or read, and nothing can attach to it",
        ),
        (false, true) => report.problem(
            format!(
                "the core is open to every program of yours: {}",
                ways.join(", ")
            ),
            &format!(
                "the system's core runs as the user vaultd-{0}; systemctl status \
                 vaultd@{0}.service says what this one is",
                uid()
            ),
        ),
        (false, false) => report.problem(
            format!(
                "the core is open to every program of yours: {}",
                ways.join(", ")
            ),
            "a core closes itself when it starts; this one is not the vaultd of this install",
        ),
    }
    system
}

/// The store's files, where the system keeps them: no program of the
/// user's is to get at them.
fn files(report: &mut Report) {
    let store = vaultd_proto::system_store_path(uid());
    match fs::read_dir(&store) {
        Ok(_) => report.problem(
            format!(
                "the store's files in {} can be read by you",
                store.display()
            ),
            "the directory belongs to the user the core runs as, with mode \
             0700; vaultd-system on sets it up (as root)",
        ),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => report.ok(format!(
            "the store's files are out of your programs' reach ({})",
            store.display()
        )),
        // Kept somewhere else, by a core somebody started by hand.
        Err(_) => {}
    }
}

/// One file that tells the bus whom to start for a name.
#[derive(Debug, PartialEq)]
struct Activation {
    file: PathBuf,
    exec: String,
}

/// The file the bus goes by for `name`: the first directory that has one
/// wins, and within a directory the file named after the name.
fn activation(dirs: &[PathBuf], name: &str) -> Option<Activation> {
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

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn env_paths(name: &str, default: &str) -> Vec<PathBuf> {
    let value = std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_owned());
    value.split(':').map(PathBuf::from).collect()
}

fn home() -> PathBuf {
    env_path("HOME").unwrap_or_else(|| PathBuf::from("/"))
}

/// The directories the session bus reads its service files from, in the
/// order it goes by.
fn service_dirs() -> Vec<PathBuf> {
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
                format!("there is no session bus to reach: {err}"),
                "programs find their keyring on the session bus; run this inside your session",
            );
            return;
        }
    };
    match vault_session::bus::names_processes(&bus) {
        Ok(()) => report.ok("the message bus says which process a caller is"),
        Err(why) => report.problem(why, "vault-session does not take the name on such a bus"),
    }
    match vault_session::import::holder(&bus) {
        Some(holder) if holder.ours() => {
            report.ok(format!("{NAME} belongs to {}", holder.name()));
        }
        Some(holder) => report.problem(
            format!(
                "{NAME} belongs to {}: programs keep their secrets there, not in vaultd",
                holder.name()
            ),
            GUIDE,
        ),
        None => report.problem(
            format!("nothing has {NAME}: programs that keep secrets fail or start another keyring"),
            "systemctl --user enable --now vault-session.service",
        ),
    }
    // Whom the bus would start is only known for the session's own bus:
    // another bus has other files.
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
            "when nobody has the name the bus starts vault-session ({})",
            found.file.display()
        )),
        Some(found) => report.problem(
            format!(
                "when nobody has the name the bus starts `{}` ({})",
                found.exec,
                found.file.display()
            ),
            "install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
             -t ~/.local/share/dbus-1/services, where the bus goes by it instead",
        ),
        None => report.ok("the bus starts nobody for the name when nobody has it"),
    }
}

/// One of the names KWallet's daemon goes by: who has it, and whom the
/// bus would start for it.
struct KWalletName {
    name: &'static str,
    holder: Option<Provider>,
    started: Option<Activation>,
}

const KWALLET_HINT: &str = "to have vaultd answer them, /usr/share/vaultd/vault-session-kwallet.conf \
                            says which files go where";

/// Who answers programs that speak to KWallet and not to the Secret
/// Service. Nobody has to: this says where such a program's secrets go.
fn kwallet(report: &mut Report, names: &[KWalletName]) {
    let listed = |names: &[&KWalletName]| {
        let names: Vec<&str> = names.iter().map(|name| name.name).collect();
        names.join(" and ")
    };
    let belong = |names: &[&KWalletName]| match names.len() {
        1 => "belongs",
        _ => "belong",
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
            format!(
                "{} {} to {holder}: programs that speak to KWallet keep their \
                 secrets where it keeps them",
                listed(&theirs),
                belong(&theirs)
            ),
            "from KDE Frameworks 6.14 that is the Secret Service, and so vaultd when \
             vault-session has org.freedesktop.secrets",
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
            "{} {} to {holder}: programs that speak to KWallet are served by vaultd",
            listed(&held),
            belong(&held)
        ));
        return;
    }
    // Nobody has them now. What matters is who the bus would start.
    let other = free.iter().find_map(|name| {
        let started = name.started.as_ref()?;
        (!is_vault_session(&started.exec)).then_some((name.name, started))
    });
    let known = free.iter().any(|name| name.started.is_some());
    match other {
        Some((name, started)) => report.note(
            format!(
                "nothing has {name} now, and the bus starts `{}` for it ({})",
                started.exec,
                started.file.display()
            ),
            KWALLET_HINT,
        ),
        None if known => report.note(
            format!(
                "nothing has {} though the bus would start vault-session for them: \
                 the service that is running was not told to answer",
                listed(&free)
            ),
            "systemctl --user daemon-reload && systemctl --user restart \
             vault-session.service, once vault-session-kwallet.conf is in place",
        ),
        None => report.note(
            format!(
                "nothing has {}: programs that only speak to KWallet have nowhere \
                 to keep secrets",
                listed(&free)
            ),
            KWALLET_HINT,
        ),
    }
}

fn is_vault_session(exec: &str) -> bool {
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
    // The user's own core does not start while the system keeps the
    // store, enabled or not, so its unit says nothing then.
    let ours: &[&str] = if system { &[FRONT] } else { &[CORE, FRONT] };
    let all: Vec<&str> = ours.iter().chain(&THEIRS).copied().collect();
    match unit_states(Manager::User, &all) {
        Some(states) => judge_units(report, Manager::User, ours, &all, &states),
        None => report.note(
            "the user's service manager could not be asked about the units",
            "",
        ),
    }
    if !system {
        return;
    }
    let unit = system_unit(uid());
    match unit_states(Manager::System, &[&unit]) {
        Some(states) => judge_units(report, Manager::System, &[&unit], &[&unit], &states),
        None => report.note(
            "the system's service manager could not be asked about the units",
            "",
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
                        "the units go into /usr/lib/systemd/user; the README has the list"
                    }
                    Manager::System => {
                        "vaultd@.socket and vaultd@.service go into /usr/lib/systemd/system"
                    }
                },
            ),
            (true, state) => report.problem(
                format!("{unit} is {state}"),
                &match manager {
                    Manager::User => format!("systemctl --user enable --now {unit}"),
                    Manager::System => format!("systemctl enable --now {unit} (as root)"),
                },
            ),
            (false, "not-found" | "") => {}
            (false, "masked" | "masked-runtime") => {
                report.ok(format!("{unit} of another keyring is masked"));
            }
            (false, "enabled" | "enabled-runtime") => report.problem(
                format!("{unit} is enabled: it starts another keyring, which takes the name when it is first"),
                GUIDE,
            ),
            (false, state) => report.note(
                format!("{unit} of another keyring is {state}: a desktop can still start it"),
                GUIDE,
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

fn pam(report: &mut Report) {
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
    let hint =
        "/usr/share/vaultd/vaultd.example has the lines for the PAM file of your login manager";
    match (installed, services.is_empty()) {
        (true, false) => report.ok(format!(
            "logging in through {} opens the store",
            services.join(", ")
        )),
        (true, true) => report.note(
            "pam_vaultd.so is installed and no PAM service uses it: logging in does not open the store",
            hint,
        ),
        (false, false) => report.problem(
            format!(
                "{} use pam_vaultd.so, which is not installed",
                services.join(", ")
            ),
            "the module goes where the other PAM modules are, as pam_vaultd.so",
        ),
        (false, true) => report.note(
            "pam_vaultd.so is not installed: logging in does not open the store",
            hint,
        ),
    }
}

fn prompter(report: &mut Report) {
    let next_to = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("vault-prompt")));
    match next_to {
        Some(path) if path.is_file() => {
            report.ok(format!("the prompt is installed ({})", path.display()));
        }
        Some(path) => report.note(
            format!(
                "there is no {}: programs can only be answered with `vaultctl consent`",
                path.display()
            ),
            "vault-prompt is installed next to vaultd",
        ),
        None => {}
    }
    if env_path("WAYLAND_DISPLAY").is_none() && env_path("DISPLAY").is_none() {
        report.note(
            "nothing here says where windows are shown (no WAYLAND_DISPLAY or DISPLAY)",
            "inside a graphical session the prompt finds its display through the service manager",
        );
    }
}

/// Which portal backends a configuration names for the Secret portal, and
/// the file that says so: the first file found, as the portal reads one
/// file and no other.
fn secret_portal(dirs: &[PathBuf], desktops: &[String]) -> Option<(PathBuf, Vec<String>)> {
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
    let hint = "the line to add is in /usr/share/vaultd/vaultd-portals.conf, with where it goes";
    if !data.iter().any(|dir| {
        dir.join("xdg-desktop-portal/portals/vaultd.portal")
            .is_file()
    }) {
        report.note(
            "vaultd.portal is not installed: sandboxed programs cannot get their keys from vaultd",
            "it goes into /usr/share/xdg-desktop-portal/portals",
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
                "sandboxed programs get their keys from vaultd ({})",
                file.display()
            ));
        }
        Some((file, names)) => report.note(
            format!(
                "sandboxed programs get their keys from {} ({})",
                match names.first() {
                    Some(name) => format!("the portal backend `{name}`"),
                    None => "whichever portal backend the desktop picks".to_owned(),
                },
                file.display()
            ),
            hint,
        ),
        None => report.note(
            "no portals.conf says where sandboxed programs get their keys from",
            hint,
        ),
    }
}

/// `doctor`.
pub fn run(socket: &Path, address: Option<&str>) -> Result<()> {
    let mut report = Report::default();
    kernel(&mut report);
    // Before anything that starts a thread: one check forks.
    let system = core(&mut report, socket);
    // What closes the system's core is that it is another user's.
    if !system {
        capability(&mut report);
    }
    bus(&mut report, address);
    units(&mut report, system);
    pam(&mut report);
    prompter(&mut report);
    portal(&mut report);
    report.print();
    match report.problems() {
        0 => Ok(()),
        problems => Err(Failure::new(count(problems, "problem"))),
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
            assert_eq!(report.0.len(), 1, "one line for the two names");
            let finding = report.0.remove(0);
            (finding.level, finding.text)
        };
        let ours = || program("/usr/bin/vault-session");
        let kde = || program("/usr/bin/kwalletd6");

        // The front end has both: said, and nothing to do.
        let (level, text) = judge([ours(), ours()], [None, None]);
        assert_eq!(level, Level::Ok);
        assert_eq!(
            text,
            "org.kde.kwalletd6 and org.kde.kwalletd5 belong to vault-session (process 7): \
             programs that speak to KWallet are served by vaultd"
        );

        // KDE's own daemon has them, which is how its desktop is meant
        // to be: worth knowing, and no problem.
        let (level, text) = judge([kde(), kde()], [started("/usr/bin/kwalletd6"), None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with(
                "org.kde.kwalletd6 and org.kde.kwalletd5 belong to kwalletd6 (process 7)"
            ),
            "{text}"
        );
        // One name each: the one that is not served from here is named.
        let (level, text) = judge([kde(), ours()], [None, None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with("org.kde.kwalletd6 belongs to kwalletd6"),
            "{text}"
        );

        // Nobody has them: who the bus would start is what counts.
        let (level, text) = judge([None, None], [started("/usr/bin/kwalletd6"), None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with(
                "nothing has org.kde.kwalletd6 now, and the bus starts `/usr/bin/kwalletd6`"
            ),
            "{text}"
        );
        let ours_file = || started("/usr/bin/vault-session --kwallet");
        let (level, text) = judge([None, None], [ours_file(), ours_file()]);
        assert_eq!(level, Level::Note);
        assert!(text.contains("was not told to answer"), "{text}");
        let (level, text) = judge([None, None], [None, None]);
        assert_eq!(level, Level::Note);
        assert!(
            text.starts_with("nothing has org.kde.kwalletd6 and org.kde.kwalletd5: "),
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
                .0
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
        let finding = &report.0[0];
        assert_eq!(finding.level, Level::Problem);
        assert_eq!(
            finding.hint.as_deref(),
            Some("systemctl enable --now vaultd@1000.socket (as root)")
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
        assert!(ways.contains(&"its files in /proc can be read"), "{ways:?}");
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
