use std::path::PathBuf;
use std::process::ExitCode;

use vault_session::service::Ended;
use vault_session::{Options, run};

const USAGE: &str = "\
Usage: vault-session [OPTIONS]

Serves the Secret Service (org.freedesktop.secrets) on the session bus and
passes every request on to vaultd.

Options:
      --socket PATH   the core's socket [default: $XDG_RUNTIME_DIR/vaultd/core.sock]
      --replace       take the name from a service that allows being replaced
  -h, --help          print this help
  -V, --version       print the version";

fn options() -> Result<Option<Options>, String> {
    let mut options = Options {
        socket: vaultd_proto::default_socket_path(),
        bus: None,
        replace: false,
    };
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => {
                options.socket =
                    PathBuf::from(args.next().ok_or("--socket takes the path of a socket")?);
            }
            Some("--replace") => options.replace = true,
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
    Ok(Some(options))
}

fn main() -> ExitCode {
    let options = match options() {
        Ok(Some(options)) => options,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("vault-session: {msg}");
            return ExitCode::from(2);
        }
    };
    match run(&options, || {
        eprintln!("vault-session: serving {}", vault_session::bus::NAME)
    }) {
        Ok(Ended::NameLost) => {
            eprintln!("vault-session: another service took the name; leaving");
            ExitCode::SUCCESS
        }
        Ok(Ended::BusClosed) => {
            eprintln!("vault-session: the message bus went away; leaving");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("vault-session: {msg}");
            ExitCode::FAILURE
        }
    }
}
