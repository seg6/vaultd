//! The vaultd daemon.

use std::ffi::CStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use vaultd::consent::{Prompter, Settings};
use vaultd::core::{Config, Core};
use vaultd::owner::{self, Readers};
use vaultd::subject::Inspector;
use vaultd::token::Tokens;
use vaultd::{agent, secmem, server};

/// Threads that look at callers, in a core that is not the store's owner.
const READERS: usize = 4;
/// How long a prompt started by the front end has to connect.
const PROMPT_WAIT: Duration = Duration::from_secs(10);
/// The file in the data directory that a running core holds locked.
const LOCK_FILE: &str = "vaultd.lock";

const USAGE: &str = "\
Usage: vaultd [OPTIONS]

Run the vaultd secret store daemon.

Options:
      --socket PATH            Listen on this socket
                               [default: /run/user/<uid>/vaultd/core.sock, or
                               /run/vaultd/<uid>.sock with --owner]
      --ssh-agent-socket PATH  Serve the SSH agent on this socket
                               [default: ssh-agent.sock next to core.sock, or
                               /run/vaultd/<uid>.ssh-agent.sock with --owner]
      --no-ssh-agent           Disable the SSH agent
      --data-dir DIR           Keep the store in this directory
                               [default: ~/.local/share/vaultd]
      --owner UID              Run in system mode: serve the store of this
                               user while running as a different user, and
                               accept only that user's programs. Requires
                               --data-dir, and CAP_SETUID and CAP_SETGID at
                               startup
      --owner-group GID        With --owner, the group that the user's
                               programs run as
                               [default: the user's group in the user database]
      --prompter PROGRAM       Show consent prompts with this program
                               [default: the vault-prompt installed next to
                               vaultd]
      --no-prompter            Never open a prompt. Consent requests wait
                               until they are answered with `vaultctl consent`
      --front-end-prompts      Do not start the prompt. Notify the front end
                               instead, and accept the prompt it starts if it
                               is the --prompter program. Always on with
                               --owner, where vaultd cannot reach the display
      --front-end PROGRAM      Accept relayed requests only from this program
                               [default: the vault-session installed next to
                               vaultd]
      --audit-keep-days N      Delete audit records older than N days, or keep
                               them forever with 0 [default: 365]
      --journal-socket PATH    Copy audit records to the journal at this socket
                               [default: /run/systemd/journal/socket when
                               systemd started vaultd, otherwise none]
      --require-secure-exec    Exit unless started in secure-execution mode
  -h, --help                   Print help
  -V, --version                Print version
";

struct Options {
    /// `None` is the place that goes with the mode.
    socket: Option<PathBuf>,
    /// `None` is the place beside the socket.
    agent_socket: Option<PathBuf>,
    agent: bool,
    owner: Option<u32>,
    owner_group: Option<u32>,
    front_end_prompts: bool,
    data_dir: Option<PathBuf>,
    /// `None` looks for the prompter next to this program.
    prompter: Option<Prompter>,
    /// `None` looks for the front end next to this program.
    front_end: Option<PathBuf>,
    audit_keep_days: u64,
    /// `None` is the journal's own socket for a core that systemd started,
    /// and no copy for any other.
    journal: Option<PathBuf>,
    require_secure_exec: bool,
}

fn parse_args() -> Result<Option<Options>, String> {
    let mut options = Options {
        socket: None,
        agent_socket: None,
        agent: true,
        owner: None,
        owner_group: None,
        front_end_prompts: false,
        data_dir: None,
        prompter: None,
        front_end: None,
        audit_keep_days: 365,
        journal: None,
        require_secure_exec: false,
    };
    let mut no_prompter = false;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .map(PathBuf::from)
                .ok_or_else(|| format!("option '{name}' requires a value"))
        };
        let id = |name: &str, text: PathBuf| {
            text.to_str()
                .and_then(|text| text.parse::<u32>().ok())
                .ok_or_else(|| {
                    format!(
                        "invalid value '{}' for '{name}': expected a numeric user or group ID",
                        text.display()
                    )
                })
        };
        match arg.to_str() {
            Some("--socket") => options.socket = Some(value("--socket")?),
            Some("--ssh-agent-socket") => {
                options.agent_socket = Some(value("--ssh-agent-socket")?);
            }
            Some("--no-ssh-agent") => options.agent = false,
            Some("--owner") => options.owner = Some(id("--owner", value("--owner")?)?),
            Some("--owner-group") => {
                options.owner_group = Some(id("--owner-group", value("--owner-group")?)?);
            }
            Some("--data-dir") => options.data_dir = Some(value("--data-dir")?),
            Some("--prompter") => {
                options.prompter = Some(Prompter::Program(value("--prompter")?));
            }
            Some("--no-prompter") => no_prompter = true,
            Some("--front-end-prompts") => options.front_end_prompts = true,
            Some("--front-end") => options.front_end = Some(value("--front-end")?),
            Some("--audit-keep-days") => {
                let days = value("--audit-keep-days")?;
                options.audit_keep_days = days
                    .to_str()
                    .and_then(|days| days.parse().ok())
                    .ok_or_else(|| {
                        format!(
                            "invalid value '{}' for '--audit-keep-days': expected a number of days",
                            days.display()
                        )
                    })?;
            }
            Some("--journal-socket") => options.journal = Some(value("--journal-socket")?),
            Some("--require-secure-exec") => options.require_secure_exec = true,
            Some("-h" | "--help") => {
                print!("{USAGE}");
                return Ok(None);
            }
            Some("-V" | "--version") => {
                println!("vaultd {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ => return Err(format!("unexpected argument '{}'", arg.to_string_lossy())),
        }
    }
    match (&options.prompter, no_prompter) {
        (Some(_), true) => {
            return Err("--no-prompter and --prompter cannot be used together".into());
        }
        (Some(Prompter::Program(program)), false) => check_prompter(program)?,
        (_, true) => options.prompter = Some(Prompter::None),
        _ => {}
    }
    if options.owner_group.is_some() && options.owner.is_none() {
        return Err("--owner-group requires --owner".into());
    }
    Ok(Some(options))
}

/// A prompter named on the command line has to be a program, or the
/// first request that needs one would be the first to find out.
fn check_prompter(program: &Path) -> Result<(), String> {
    let shown = program.display();
    match fs::metadata(program) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            Err(format!("--prompter {shown} does not exist"))
        }
        Err(err) => Err(format!("--prompter {shown} cannot be read: {err}")),
        Ok(meta) if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 => {
            Err(format!("--prompter {shown} is not an executable file"))
        }
        Ok(_) => Ok(()),
    }
}

/// Whether systemd started this process as a service: its standard error
/// or output is the stream systemd connected to the journal. Only then
/// are its audit records copied there by default.
///
/// `JOURNAL_STREAM` alone does not say so. It is passed on to everything
/// a service starts, which is every program of a desktop session that
/// runs as a service, so the device and inode it names are compared with
/// those of the descriptors this process has.
fn run_by_systemd() -> bool {
    std::env::var_os("JOURNAL_STREAM").is_some_and(|stream| {
        [libc::STDERR_FILENO, libc::STDOUT_FILENO]
            .iter()
            .any(|&fd| is_journal_stream(&stream, fd))
    })
}

/// Whether descriptor `fd` is the stream that `JOURNAL_STREAM`, given as
/// `stream`, names by device and inode.
fn is_journal_stream(stream: &std::ffi::OsStr, fd: i32) -> bool {
    let Some((dev, ino)) = stream.to_str().and_then(|stream| {
        let (dev, ino) = stream.split_once(':')?;
        Some((dev.parse::<u64>().ok()?, ino.parse::<u64>().ok()?))
    }) else {
        return false;
    };
    // SAFETY: a zeroed stat is a valid one to have filled in.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat on a number; it fails if nothing is open there.
    let open = unsafe { libc::fstat(fd, &mut stat) } == 0;
    #[allow(clippy::unnecessary_cast)]
    let same = stat.st_dev as u64 == dev && stat.st_ino as u64 == ino;
    open && same
}

/// The lock that keeps a second core off the store in `dir`, held for as
/// long as the returned file is open. Two cores on one store would each
/// have a lock state and an audit chain of their own.
fn lock_store(dir: &Path) -> Result<fs::File, String> {
    let cannot = |err: io::Error| {
        format!(
            "cannot lock the store in {}: {}",
            dir.display(),
            vaultd_proto::os_error(&err)
        )
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(cannot)?;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join(LOCK_FILE))
        .map_err(cannot)?;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(cannot(err));
        }
        // The holder wrote its number into the file once it had the lock.
        let mut text = String::new();
        let _ = file.read_to_string(&mut text);
        let holder = match text.trim().parse::<u32>() {
            Ok(pid) => format!("another vaultd (pid {pid})"),
            Err(_) => "another vaultd".to_owned(),
        };
        return Err(format!(
            "the store in {} is already open by {holder}. Stop that vaultd first, \
             or give this one another --data-dir.",
            dir.display()
        ));
    }
    let written = file
        .set_len(0)
        .and_then(|()| file.write_all(format!("{}\n", std::process::id()).as_bytes()));
    written.map_err(cannot)?;
    Ok(file)
}

/// Shuts the usual same-user windows into the process. Returns whether the
/// process was started in secure-execution mode, where the kernel made it
/// non-dumpable before its first instruction ran.
fn harden() -> bool {
    // SAFETY: plain process-wide settings without pointer arguments beyond
    // the rlimit structs, which live on this stack.
    unsafe {
        libc::umask(0o077);
        let no: libc::c_ulong = 0;
        libc::prctl(libc::PR_SET_DUMPABLE, no, no, no, no);
        // Everything after this assumes it took.
        assert_eq!(
            libc::prctl(libc::PR_GET_DUMPABLE, no, no, no, no),
            0,
            "cannot make the process non-dumpable"
        );
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &none);

        // One descriptor per connection and per process holding a grant.
        let mut files = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut files) == 0 {
            files.rlim_cur = files.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &files);
        }
        libc::getauxval(libc::AT_SECURE) != 0
    }
}

/// The home directory and the group of `uid` from the user database. The
/// environment is not consulted: in secure-execution mode it is not to be
/// trusted, and the answer should not depend on how the core was started.
fn user(uid: u32) -> io::Result<(PathBuf, u32)> {
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: passwd is plain data, filled in by getpwuid_r.
    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer refers to live storage of the stated size.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut passwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() || passwd.pw_dir.is_null() {
        return Err(io::Error::other(format!(
            "user {uid} is not in the user database"
        )));
    }
    // SAFETY: pw_dir points at a NUL-terminated string inside `buf`.
    let dir = unsafe { CStr::from_ptr(passwd.pw_dir) };
    Ok((
        PathBuf::from(dir.to_string_lossy().into_owned()),
        passwd.pw_gid,
    ))
}

/// What a core that keeps the store of `owner` needs before anything
/// else: the threads that read as the owner does, and then nothing that
/// sets it apart from any other process of its user.
///
/// Called while this thread is the only one. The threads started later
/// take after it.
fn serve_owner(owner: u32, group: Option<u32>) -> Result<Inspector, String> {
    // SAFETY: getuid has no preconditions.
    let own = unsafe { libc::getuid() };
    if owner == 0 {
        return Err(
            "--owner 0 is not supported because root's programs can read everything anyway".into(),
        );
    }
    if owner == own {
        return Err(format!(
            "--owner {owner} is the user vaultd is running as. For user mode, omit --owner."
        ));
    }
    if own == 0 {
        return Err(
            "--owner requires vaultd to run as a dedicated non-root user, but it is running as root"
                .into(),
        );
    }
    let group = match group {
        Some(group) => group,
        None => {
            user(owner)
                .map_err(|err| format!("{err}. Pass --owner-group."))?
                .1
        }
    };
    let readers = Readers::start(owner, group, READERS).map_err(|err| err.to_string())?;
    owner::give_up().map_err(|err| format!("cannot drop capabilities: {err}"))?;
    Ok(Inspector::for_owner(owner, readers))
}

/// The prompter that was installed with this program: the file next to it.
/// A prompter found any other way, such as through `PATH`, could be one
/// somebody else put there.
fn installed_prompter() -> Prompter {
    installed("vault-prompt").map_or(Prompter::None, Prompter::Program)
}

/// A program installed next to this one.
fn installed(name: &str) -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .map(|exe| exe.with_file_name(name))
        .filter(|program| program.is_file())
}

/// The sockets systemd passed in, if this process was socket-activated.
struct Inherited {
    core: UnixListener,
    agent: Option<UnixListener>,
    admin: Option<UnixListener>,
}

/// The core's own socket, and the agent's and the one for root if the
/// unit has them. Which is which is read off their names and not off
/// their order.
fn inherited_listeners() -> Option<Inherited> {
    let pid: u32 = std::env::var("LISTEN_PID").ok()?.parse().ok()?;
    let count: i32 = std::env::var("LISTEN_FDS").ok()?.parse().ok()?;
    if pid != std::process::id() || !(1..=3).contains(&count) {
        return None;
    }
    // The environment says descriptors from 3 on were passed in. They are
    // taken only if each is a socket: whoever set the variables may not
    // have passed any, and 3 would then be whatever this process opens
    // next.
    let is_socket = |fd: i32| {
        // SAFETY: a zeroed stat is a valid one to have filled in.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat on a number; it fails if nothing is open there.
        unsafe { libc::fstat(fd, &mut stat) == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFSOCK }
    };
    if !(3..3 + count).all(is_socket) {
        return None;
    }
    let named = |listener: &UnixListener, name: &str| {
        listener.local_addr().is_ok_and(|addr| {
            addr.as_pathname()
                .is_some_and(|path| path.to_string_lossy().ends_with(name))
        })
    };
    let (mut core, mut agent, mut admin) = (None, None, None);
    for fd in 3..3 + count {
        // SAFETY: an open socket that, by the socket-activation protocol,
        // was passed for this process to own. This runs before anything
        // else is opened, so nothing else in the process has the number.
        let listener = unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            UnixListener::from_raw_fd(fd)
        };
        let place = if named(&listener, vaultd_proto::AGENT_SOCKET_NAME) {
            &mut agent
        } else if named(&listener, vaultd_proto::ADMIN_SOCKET_NAME) {
            &mut admin
        } else {
            &mut core
        };
        // Two of a kind is a unit this core does not understand.
        if place.replace(listener).is_some() {
            return None;
        }
    }
    Some(Inherited {
        core: core?,
        agent,
        admin,
    })
}

/// `open` is for a socket whose users are not this process's user: who
/// may speak on it is then decided for each connection and not by the
/// file's mode.
fn bind(
    path: &Path,
    open: bool,
    listen: fn(&Path) -> io::Result<UnixListener>,
) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(if open { 0o755 } else { 0o700 })
            .create(parent)?;
    }
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another vaultd is already listening on this socket",
            ));
        }
        fs::remove_file(path)?;
    }
    let listener = listen(path)?;
    let mode = if open { 0o666 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

fn run(options: Options, secure_exec: bool) -> Result<(), String> {
    // First of all, while descriptor 3 can only be what was passed in.
    let inherited = inherited_listeners();
    if options.require_secure_exec && !secure_exec {
        return Err(
            "not started in secure-execution mode. The vaultd binary needs a file capability \
             (setcap 'cap_ipc_lock=ep cap_setuid,cap_setgid=ei')."
                .into(),
        );
    }
    // Before any other thread exists, and before anything is read.
    let inspector = match options.owner {
        Some(owner) => serve_owner(owner, options.owner_group)?,
        None => Inspector::default(),
    };
    if !vaultd::subject::kernel_tells_processes_apart() {
        return Err(
            "this kernel cannot compare processes by pidfd. vaultd requires pidfs \
             (Linux 6.9 or later)."
                .into(),
        );
    }
    let data_dir = match (options.data_dir, options.owner) {
        (Some(dir), _) => dir,
        (None, Some(_)) => return Err("--owner requires --data-dir".into()),
        // SAFETY: getuid has no preconditions.
        (None, None) => user(unsafe { libc::getuid() })
            .map_err(|err| format!("{err}. Pass --data-dir."))?
            .0
            .join(".local/share/vaultd"),
    };
    // Held until the process exits, which is when the store is closed.
    let _store_lock = lock_store(&data_dir)?;
    let socket = match (options.socket, options.owner) {
        (Some(socket), _) => socket,
        (None, Some(owner)) => vaultd_proto::system_socket_path(owner),
        (None, None) => vaultd_proto::user_socket_path(),
    };
    // A core that is not the owner cannot reach the owner's display, so
    // the prompt is started for it.
    let prompter = match options.prompter.unwrap_or_else(installed_prompter) {
        Prompter::Program(program) if options.owner.is_some() || options.front_end_prompts => {
            Prompter::Attached {
                program,
                wait: PROMPT_WAIT,
            }
        }
        other => other,
    };
    let prompts = match &prompter {
        Prompter::Program(program) => format!("prompter {}", program.display()),
        Prompter::Attached { program, .. } => {
            format!("prompter {} (started by the front end)", program.display())
        }
        _ => "no prompter (vaultctl consent)".to_owned(),
    };
    let core = Core::open_with(
        &data_dir,
        Config {
            kdf: None,
            journal: options.journal.or_else(|| {
                (run_by_systemd() || inherited.is_some())
                    .then(|| vaultd::audit::JOURNAL_SOCKET.into())
            }),
            audit_keep: match options.audit_keep_days {
                0 => None,
                days => Some(Duration::from_secs(days.saturating_mul(24 * 60 * 60))),
            },
            consent: Settings {
                prompter,
                tokens: installed("vault-token").map_or(Tokens::None, Tokens::Program),
                ..Settings::default()
            },
            relayers: options
                .front_end
                .or_else(|| installed("vault-session"))
                .into_iter()
                .collect(),
        },
        inspector,
    )
    .map_err(|err| format!("cannot open the store in {}: {err}", data_dir.display()))?;

    let agent_socket = options
        .agent_socket
        .unwrap_or_else(|| vaultd_proto::agent_socket_beside(&socket));
    let admin_socket = vaultd_proto::admin_socket_beside(&socket);
    let (listener, agent, admin, origin) = match inherited {
        Some(inherited) => (
            inherited.core,
            inherited.agent.map(Ok),
            inherited.admin.map(Ok),
            "the socket passed by the service manager".to_owned(),
        ),
        None => (
            bind(&socket, options.owner.is_some(), |path| {
                server::listen(path)
            })
            .map_err(|err| {
                format!(
                    "cannot listen on {}: {}",
                    socket.display(),
                    vaultd_proto::os_error(&err)
                )
            })?,
            None,
            None,
            socket.display().to_string(),
        ),
    };
    // Only a core that keeps the store for another user answers root,
    // and one whose unit passes no socket for that makes it itself.
    let admin = match (options.owner, admin) {
        (None, _) => None,
        (Some(_), Some(passed)) => Some(passed),
        (Some(_), None) => Some(bind(&admin_socket, true, |path| server::listen(path))),
    };
    let admin = match admin {
        Some(Ok(listener)) => Some(listener),
        Some(Err(err)) => {
            eprintln!(
                "vaultd: operations that require root are unavailable: cannot listen on {}: {}",
                admin_socket.display(),
                vaultd_proto::os_error(&err)
            );
            None
        }
        None => None,
    };
    // A unit from before there was an agent passes one socket; the core
    // then makes the other where it can. Without it everything else works.
    let agent = match (options.agent, agent) {
        (false, _) => None,
        (true, Some(passed)) => Some(passed),
        (true, None) => Some(bind(&agent_socket, options.owner.is_some(), |path| {
            agent::listen(path)
        })),
    };
    let agent = match agent {
        Some(Ok(listener)) => Some(listener),
        Some(Err(err)) => {
            eprintln!(
                "vaultd: SSH agent disabled: cannot listen on {}: {}",
                agent_socket.display(),
                vaultd_proto::os_error(&err)
            );
            None
        }
        None => None,
    };

    eprintln!(
        "vaultd: listening on {origin}, store {} ({}), {prompts}",
        data_dir.display(),
        format!("{:?}", core.store_state()).to_lowercase()
    );
    if let Some(owner) = options.owner {
        eprintln!("vaultd: system mode for uid {owner}, all capabilities dropped");
    } else if !secure_exec {
        eprintln!(
            "vaultd: not started in secure-execution mode. A process of the same user could \
             have attached a debugger during startup."
        );
    }
    match secmem::memory() {
        secmem::Memory::Secret => {}
        secmem::Memory::Locked => {
            eprintln!(
                "vaultd: memfd_secret is unavailable. Keys are kept in locked anonymous memory."
            );
        }
        secmem::Memory::Unlocked => eprintln!(
            "vaultd: memfd_secret is unavailable and memory could not be locked. \
             Keys are kept in ordinary memory, which can be written to swap."
        ),
    }

    let core = Arc::new(core);
    if let Some(agent) = agent {
        if let Ok(addr) = agent.local_addr()
            && let Some(path) = addr.as_pathname()
        {
            eprintln!("vaultd: SSH agent listening on {}", path.display());
        }
        let core = Arc::clone(&core);
        std::thread::Builder::new()
            .name("agent".into())
            .spawn(move || {
                if let Err(err) = agent::serve(agent, core) {
                    eprintln!("vaultd: the SSH agent stopped: {err}");
                }
            })
            .map_err(|err| format!("cannot start the SSH agent: {err}"))?;
    }
    if let Some(admin) = admin {
        let core = Arc::clone(&core);
        std::thread::Builder::new()
            .name("root".into())
            .spawn(move || {
                if let Err(err) = server::serve_root(admin, core) {
                    eprintln!("vaultd: the root socket stopped: {err}");
                }
            })
            .map_err(|err| format!("cannot start the root socket: {err}"))?;
    }
    server::serve(listener, core).map_err(|err| format!("cannot accept connections: {err}"))
}

fn main() -> ExitCode {
    let secure_exec = harden();
    // A thread that dies holding the state lock must not leave a half-working
    // core behind.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::abort();
    }));

    let options = match parse_args() {
        Ok(Some(options)) => options,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("vaultd: {err}\nTry 'vaultd --help'.");
            return ExitCode::from(2);
        }
    };
    match run(options, secure_exec) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("vaultd: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn only_the_stream_systemd_gave_this_process_is_the_journals() {
        let dir =
            std::env::temp_dir().join(format!("vaultd-journal-stream-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = fs::File::create(dir.join("stream")).unwrap();
        let meta = file.metadata().unwrap();
        let fd = file.as_raw_fd();
        let named = format!("{}:{}", meta.dev(), meta.ino());
        assert!(is_journal_stream(OsStr::new(&named), fd));
        // Passed down from a service to a program it started, which
        // writes somewhere else.
        let other = format!("{}:{}", meta.dev(), meta.ino() + 1);
        assert!(!is_journal_stream(OsStr::new(&other), fd));
        for garbage in ["", "1", "a:b", "1:2:3"] {
            assert!(!is_journal_stream(OsStr::new(garbage), fd), "{garbage}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
