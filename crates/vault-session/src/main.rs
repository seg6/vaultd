use std::path::PathBuf;
use std::process::ExitCode;

use vault_session::logind::{self, Watch};
use vault_session::service::Ended;
use vault_session::{Options, run};

const USAGE: &str = "\
Usage: vault-session [OPTIONS]

Provide the Secret Service (org.freedesktop.secrets) on the session bus,
backed by vaultd.

Options:
      --socket PATH         Connect to vaultd at PATH [default:
                            /run/vaultd/<uid>.sock in system mode, else
                            $XDG_RUNTIME_DIR/vaultd/core.sock]
      --prompt PROGRAM      Start PROGRAM to show a prompt when vaultd cannot
                            start one itself [default: the vault-prompt
                            installed next to this program]
      --replace             Take over org.freedesktop.secrets from a running
                            service that allows replacement
      --kwallet             Also provide the KWallet interface as
                            org.kde.kwalletd6 and org.kde.kwalletd5, unless
                            another program already provides them
      --keep-open-on-sleep  Do not lock the store before suspend or hibernate
      --keep-open-on-exit   Do not lock the store at logout or when this
                            service stops
  -h, --help                Print help
  -V, --version             Print version";

/// A mistake on the command line: what was wrong, and where the help is.
fn usage(message: impl std::fmt::Display) -> String {
    format!("{message}\nTry 'vault-session --help'.")
}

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
    if std::env::args_os()
        .skip(1)
        .any(|arg| arg == "-h" || arg == "--help")
    {
        println!("{USAGE}");
        return Ok(None);
    }
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => {
                options.socket = PathBuf::from(
                    args.next()
                        .ok_or_else(|| usage("--socket requires a path"))?,
                );
            }
            Some("--prompt") => {
                options.prompt = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| usage("--prompt requires a program path"))?,
                ));
            }
            Some("--replace") => options.replace = true,
            Some("--kwallet") => options.kwallet = true,
            Some("--keep-open-on-sleep") => on_sleep = false,
            Some("--keep-open-on-exit") => lock_on_exit = false,
            Some("-V" | "--version") => {
                println!("vault-session {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ => return Err(usage(format!("unexpected argument {arg:?}"))),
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
            logind::lock_and_say(&socket, vaultd_proto::LockReason::Exit);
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
            eprintln!(
                "vault-session: another program took {}, exiting",
                vault_session::bus::NAME
            );
            ExitCode::SUCCESS
        }
        Ok(Ended::BusClosed) => {
            // The session is over. Lock before saying so: there may be
            // nobody left to say it to.
            if lock_on_exit {
                logind::lock_and_say(&options.socket, vaultd_proto::LockReason::Exit);
            }
            eprintln!("vault-session: the message bus connection closed, exiting");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("vault-session: {msg}");
            ExitCode::FAILURE
        }
    }
}
