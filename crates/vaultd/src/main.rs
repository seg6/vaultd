//! The vaultd daemon.

use std::ffi::CStr;
use std::fs;
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use vaultd::consent::{Prompter, Settings};
use vaultd::core::{Config, Core};
use vaultd::{secmem, server};

const USAGE: &str = "\
usage: vaultd [options]

  --socket PATH            listen here (default: /run/user/<uid>/vaultd/core.sock)
  --data-dir DIR           keep the store here (default: ~/.local/share/vaultd)
  --prompter PROGRAM       ask for consent with this program (default: the
                           vault-prompt installed next to vaultd)
  --no-prompter            never open a prompt; requests for consent wait to
                           be answered with `vaultctl consent`
  --front-end PROGRAM      take the requests of other programs from this
                           program only (default: the vault-session
                           installed next to vaultd)
  --audit-keep-days N      remove audit records older than N days; 0 keeps
                           them for ever (default: 365)
  --journal-socket PATH    copy audit records to the journal listening here
                           (default: /run/systemd/journal/socket)
  --require-secure-exec    exit unless started in secure-execution mode
  -h, --help               show this text
  -V, --version            show the version
";

struct Options {
    socket: PathBuf,
    data_dir: Option<PathBuf>,
    /// `None` looks for the prompter next to this program.
    prompter: Option<Prompter>,
    /// `None` looks for the front end next to this program.
    front_end: Option<PathBuf>,
    audit_keep_days: u64,
    journal: PathBuf,
    require_secure_exec: bool,
}

fn parse_args() -> Result<Option<Options>, String> {
    let mut options = Options {
        socket: vaultd_proto::default_socket_path(),
        data_dir: None,
        prompter: None,
        front_end: None,
        audit_keep_days: 365,
        journal: vaultd::audit::JOURNAL_SOCKET.into(),
        require_secure_exec: false,
    };
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .map(PathBuf::from)
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match arg.to_str() {
            Some("--socket") => options.socket = value("--socket")?,
            Some("--data-dir") => options.data_dir = Some(value("--data-dir")?),
            Some("--prompter") => {
                options.prompter = Some(Prompter::Program(value("--prompter")?));
            }
            Some("--no-prompter") => options.prompter = Some(Prompter::None),
            Some("--front-end") => options.front_end = Some(value("--front-end")?),
            Some("--audit-keep-days") => {
                let days = value("--audit-keep-days")?;
                options.audit_keep_days = days
                    .to_str()
                    .and_then(|days| days.parse().ok())
                    .ok_or("--audit-keep-days needs a number of days")?;
            }
            Some("--journal-socket") => options.journal = value("--journal-socket")?,
            Some("--require-secure-exec") => options.require_secure_exec = true,
            Some("-h" | "--help") => {
                print!("{USAGE}");
                return Ok(None);
            }
            Some("-V" | "--version") => {
                println!("vaultd {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ => return Err(format!("unknown argument {}", arg.to_string_lossy())),
        }
    }
    Ok(Some(options))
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
            "the process could not be made undumpable"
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

/// The home directory from the user database. The environment is not
/// consulted: in secure-execution mode it is not to be trusted, and the
/// answer should not depend on how the core was started.
fn home_dir() -> io::Result<PathBuf> {
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: passwd is plain data, filled in by getpwuid_r.
    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer refers to live storage of the stated size.
    let rc = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &mut passwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() || passwd.pw_dir.is_null() {
        return Err(io::Error::other(
            "no home directory in the user database; pass --data-dir",
        ));
    }
    // SAFETY: pw_dir points at a NUL-terminated string inside `buf`.
    let dir = unsafe { CStr::from_ptr(passwd.pw_dir) };
    Ok(PathBuf::from(dir.to_string_lossy().into_owned()))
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

/// The socket systemd passed in, if this process was socket-activated.
fn inherited_listener() -> Option<UnixListener> {
    let pid: u32 = std::env::var("LISTEN_PID").ok()?.parse().ok()?;
    let count: u32 = std::env::var("LISTEN_FDS").ok()?.parse().ok()?;
    if pid != std::process::id() || count != 1 {
        return None;
    }
    // The environment says descriptor 3 was passed in. It is taken only
    // if it is a socket: whoever set the variables may not have passed
    // one, and 3 would then be whatever this process opens next.
    // SAFETY: a zeroed stat is a valid one to have filled in.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat on a number; it fails if nothing is open there.
    let is_socket =
        unsafe { libc::fstat(3, &mut stat) } == 0 && stat.st_mode & libc::S_IFMT == libc::S_IFSOCK;
    if !is_socket {
        return None;
    }
    // SAFETY: an open socket that, by the socket-activation protocol, was
    // passed for this process to own. This runs before anything else is
    // opened, so nothing else in the process has the number.
    unsafe {
        libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
        Some(UnixListener::from_raw_fd(3))
    }
}

fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another vaultd is already listening there",
            ));
        }
        fs::remove_file(path)?;
    }
    let listener = server::listen(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn run(options: Options, secure_exec: bool) -> Result<(), String> {
    // First of all, while descriptor 3 can only be what was passed in.
    let inherited = inherited_listener();
    if options.require_secure_exec && !secure_exec {
        return Err(
            "not started in secure-execution mode; the binary needs a file capability \
             (setcap cap_ipc_lock+ep)"
                .into(),
        );
    }
    if !vaultd::subject::kernel_tells_processes_apart() {
        return Err(
            "this kernel cannot tell one process from the next by its descriptor \
             (pidfs, Linux 6.9), and vaultd does not run without that"
                .into(),
        );
    }
    let data_dir = match options.data_dir {
        Some(dir) => dir,
        None => home_dir()
            .map_err(|err| err.to_string())?
            .join(".local/share/vaultd"),
    };
    let prompter = options.prompter.unwrap_or_else(installed_prompter);
    let prompts = match &prompter {
        Prompter::Program(program) => format!("prompts from {}", program.display()),
        _ => "no prompter, so consent is given with `vaultctl consent`".to_owned(),
    };
    let core = Core::open(
        &data_dir,
        Config {
            kdf: None,
            journal: Some(options.journal),
            audit_keep: match options.audit_keep_days {
                0 => None,
                days => Some(Duration::from_secs(days.saturating_mul(24 * 60 * 60))),
            },
            consent: Settings {
                prompter,
                ..Settings::default()
            },
            relayers: options
                .front_end
                .or_else(|| installed("vault-session"))
                .into_iter()
                .collect(),
        },
    )
    .map_err(|err| format!("cannot open the store in {}: {err}", data_dir.display()))?;

    let (listener, origin) = match inherited {
        Some(listener) => (
            listener,
            "the socket passed by the service manager".to_owned(),
        ),
        None => (
            bind(&options.socket)
                .map_err(|err| format!("cannot listen on {}: {err}", options.socket.display()))?,
            options.socket.display().to_string(),
        ),
    };

    eprintln!(
        "vaultd: listening on {origin}; store {:?} in {}; {prompts}",
        core.store_state(),
        data_dir.display()
    );
    if !secure_exec {
        eprintln!(
            "vaultd: not in secure-execution mode; same-user debuggers had a window at startup"
        );
    }
    match secmem::memory() {
        secmem::Memory::Secret => {}
        secmem::Memory::Locked => {
            eprintln!("vaultd: memfd_secret is unavailable; keys are in locked anonymous memory");
        }
        secmem::Memory::Unlocked => eprintln!(
            "vaultd: memfd_secret is unavailable and memory could not be locked; \
             keys are in ordinary memory, which can be written to swap"
        ),
    }

    server::serve(listener, Arc::new(core)).map_err(|err| format!("accept failed: {err}"))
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
            eprintln!("vaultd: {err}\n\n{USAGE}");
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
