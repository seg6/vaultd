use std::path::PathBuf;
use std::process::ExitCode;

use vault_session::logind::{self, Watch};
use vault_session::service::Ended;
use vault_session::{Options, run};

const USAGE: &str = "\
Usage: vault-session [OPTIONS]

Serves the Secret Service (org.freedesktop.secrets) on the session bus and
passes every request on to vaultd. Locks the store before the machine
sleeps, when you log out and when this service is stopped.

Options:
      --socket PATH          the core's socket [default: /run/vaultd/<uid>.sock where
                             the system keeps your store, else
                             $XDG_RUNTIME_DIR/vaultd/core.sock]
      --prompt PROGRAM       the prompt to start for a core that cannot start
                             one itself [default: the vault-prompt installed
                             beside this program]
      --replace              take the name from a service that allows being replaced
      --kwallet              also answer KWallet's interface, under the names
                             org.kde.kwalletd6 and org.kde.kwalletd5 where no
                             other service has them
      --keep-open-on-sleep   do not lock the store before suspend or hibernate
      --keep-open-on-exit    do not lock the store at logout or when this
                             service stops
  -h, --help                 print this help
  -V, --version              print the version";

/// What the command line asked for: the service's options, and whether
/// the store is locked when the service stops.
fn options() -> Result<Option<(Options, bool)>, String> {
    let mut options = Options {
        socket: vaultd_proto::default_socket_path(),
        bus: None,
        replace: false,
        watch: None,
        prompt: None,
        kwallet: false,
    };
    let (mut on_sleep, mut lock_on_exit) = (true, true);
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => {
                options.socket =
                    PathBuf::from(args.next().ok_or("--socket takes the path of a socket")?);
            }
            Some("--prompt") => {
                options.prompt = Some(PathBuf::from(
                    args.next().ok_or("--prompt takes the path of a program")?,
                ));
            }
            Some("--replace") => options.replace = true,
            Some("--kwallet") => options.kwallet = true,
            Some("--keep-open-on-sleep") => on_sleep = false,
            Some("--keep-open-on-exit") => lock_on_exit = false,
            Some("-h" | "--help") => {
                println!("{USAGE}");
                return Ok(None);
            }
            Some("-V" | "--version") => {
                println!("vault-session {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ => return Err(format!("unknown argument {arg:?}\n\n{USAGE}")),
        }
    }
    if on_sleep || lock_on_exit {
        options.watch = Some(Watch {
            address: None,
            sleep: on_sleep,
            logout: lock_on_exit,
        });
    }
    Ok(Some((options, lock_on_exit)))
}

/// Has the signals that end this service arrive on a thread that locks the
/// store first. The session ending is what usually sends them.
fn lock_when_told_to_stop(socket: PathBuf) {
    // SAFETY: a signal set on the stack, filled in before use. Blocking the
    // signals here, before any thread exists, makes every later thread
    // inherit the mask, so only `sigwait` below ever takes them.
    let mut stop: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut stop);
        libc::sigaddset(&mut stop, libc::SIGTERM);
        libc::sigaddset(&mut stop, libc::SIGINT);
        libc::sigaddset(&mut stop, libc::SIGHUP);
        libc::pthread_sigmask(libc::SIG_BLOCK, &stop, std::ptr::null_mut());
    }
    let waiter = std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            let mut signal = 0;
            // SAFETY: waits for one of the signals blocked above.
            unsafe { libc::sigwait(&stop, &mut signal) };
            logind::lock(&socket);
            std::process::exit(0);
        });
    if let Err(err) = waiter {
        eprintln!("vault-session: cannot watch for signals: {err}");
    }
}

fn main() -> ExitCode {
    let (options, lock_on_exit) = match options() {
        Ok(Some(options)) => options,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("vault-session: {msg}");
            return ExitCode::from(2);
        }
    };
    if lock_on_exit {
        lock_when_told_to_stop(options.socket.clone());
    }
    match run(&options, || {
        eprintln!("vault-session: serving {}", vault_session::bus::NAME)
    }) {
        Ok(Ended::NameLost) => {
            eprintln!("vault-session: another service took the name; leaving");
            ExitCode::SUCCESS
        }
        Ok(Ended::BusClosed) => {
            // The session is over. Lock before saying so: there may be
            // nobody left to say it to.
            if lock_on_exit {
                logind::lock(&options.socket);
            }
            eprintln!("vault-session: the message bus went away; leaving");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("vault-session: {msg}");
            ExitCode::FAILURE
        }
    }
}
