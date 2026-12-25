//! Command-line client for the vaultd secret store.

mod access;
mod apps;
mod args;
mod audit;
mod backup;
mod collections;
mod doctor;
mod env_file;
mod execute;
mod installation;
mod interaction;
mod items;
mod journal;
mod keyring;
mod keys;
mod output;
mod pam_picker;
mod personal;
mod publication;
mod resolve;
mod session;
mod setup;
mod ssh;
mod store;

use args::{Cli, Command};
use clap::FromArgMatches;
use session::{Failure, Result, Session};
use std::io;
use std::process::ExitCode;
use store::RecoveryCommand;

fn run(cli: Cli) -> Result<()> {
    let action = cli.command.unwrap_or(Command::Status);
    if cli.recovery_fd.is_some()
        && !matches!(
            action,
            Command::Init
                | Command::Recovery { command: Some(_) }
                | Command::Setup { undo: false, .. }
        )
    {
        return Err(Failure::usage(
            "--recovery-fd requires init, setup or recovery rotate",
        ));
    }
    if cli.json && !action.structured() {
        return Err(Failure::usage("--json requires a structured command"));
    }
    if cli.no_input
        && matches!(
            action,
            Command::Import {
                from_secret_service: true,
                ..
            } | Command::Ssh {
                command: Some(ssh::SshCommand::Add { .. })
            } | Command::Setup {
                dry_run: false,
                undo: false,
                skip_import: false,
                ..
            }
        )
    {
        return Err(Failure::new("this command may open an external prompt"));
    }
    if let Command::Apps {
        command: Some(apps::Command::ApproveUpdate { sha256, .. }),
    } = &action
        && (sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Failure::usage("expected a full SHA-256 digest"));
    }
    let admin = action.admin();
    let default_target = cli.socket.is_none() && cli.owner.is_none() && cli.password_fd.is_none();
    let purpose = action.purpose();
    let socket = match &cli.owner {
        // Where a core that keeps a store for someone else answers root.
        Some(owner) => {
            let uid =
                uid_of(owner).ok_or_else(|| Failure::new(format!("no such user: {owner}")))?;
            let core = cli
                .socket
                .unwrap_or_else(|| vaultd_proto::system_socket_path(uid));
            vaultd_proto::admin_socket_beside(&core)
        }
        None => cli.socket.unwrap_or_else(vaultd_proto::default_socket_path),
    };

    // Commands that work without vaultd never open a control connection.
    let connect = || -> Result<Session> {
        let mut session = Session::connect(&socket, cli.password_fd)?;
        session.purpose = purpose;
        session.custom_target = !default_target;
        if let Some(operation) = admin.as_ref() {
            session.require_admin(operation, default_target)?;
        }
        Ok(session)
    };
    match action {
        Command::Doctor { bus, verbose } => doctor::run(&socket, bus.as_deref(), verbose),
        Command::Setup {
            undo: true, yes, ..
        } => setup::undo(yes),
        Command::Setup {
            dry_run,
            yes,
            skip_import,
            allow_known,
            ..
        } => {
            if cli.owner.is_some() {
                return Err(Failure::new(
                    "setup is run by the user whose keyring it sets up, without --owner",
                ));
            }
            setup::run(
                &socket,
                setup::Options {
                    assume_yes: yes,
                    dry_run,
                    skip_import,
                    allow_known,
                    password_fd: cli.password_fd,
                },
            )
        }
        Command::Completions { shell } => {
            let mut command = <Cli as clap::CommandFactory>::command();
            clap_complete::generate(shell, &mut command, "vaultctl", &mut io::stdout());
            Ok(())
        }
        Command::Init => store::init(&mut connect()?),
        Command::Status => store::status(&mut connect()?),
        Command::Whoami { verbose } => store::whoami(&mut connect()?, verbose),
        Command::Unlock(options) => store::unlock(&mut connect()?, options),
        Command::Lock => store::lock(&mut connect()?),
        Command::Passwd { recovery } => store::passwd(&mut connect()?, recovery),
        Command::Recovery { command: None } => {
            println!("Usage  vaultctl recovery rotate");
            Ok(())
        }
        Command::Recovery {
            command: Some(RecoveryCommand::Rotate),
        } => store::rotate(&mut connect()?),
        Command::Apps { command } => apps::show(&mut connect()?, command),
        Command::Collection { command } => {
            let command = command.unwrap_or(collections::CollectionCommand::List);
            collections::run(&mut connect()?, command)
        }
        Command::Item { command } => {
            let command = command.unwrap_or(items::ItemCommand::List {
                collection: "default".into(),
                all: false,
            });
            items::run(&mut connect()?, command)
        }
        Command::Ssh { command } => {
            let command = command.unwrap_or(ssh::SshCommand::List { public: false });
            ssh::run(command, &socket, connect)
        }
        Command::Consent { command } => {
            let command = command.unwrap_or(access::ConsentCommand::List);
            access::consent(&mut connect()?, command)
        }
        Command::Key { command } => {
            let command = command.unwrap_or(keys::KeyCommand::List);
            keys::run(&mut connect()?, command)
        }
        Command::Grant { command } => {
            let command = command.unwrap_or(access::GrantCommand::List { verbose: false });
            access::grant(&mut connect()?, command)
        }
        Command::Policy { command } => {
            let command = command.unwrap_or(access::PolicyCommand::Summary);
            access::policy(&mut connect()?, command)
        }
        Command::Audit { command, filter } => audit::run(&mut connect()?, command, filter),
        Command::Run(options) => execute::run(&mut connect()?, options),
        Command::Check => backup::check(&mut connect()?),
        Command::Export {
            file,
            plain,
            passphrase,
        } => backup::export(&mut connect()?, &file, plain, passphrase),
        Command::Import {
            file: Some(file),
            passphrase,
            no_permissions,
            ..
        } => backup::import(&mut connect()?, &file, passphrase, !no_permissions),
        Command::Import {
            file: None,
            bus,
            allow_known,
            ..
        } => keyring::import(
            &mut connect()?,
            keyring::From::Address(bus.as_deref()),
            allow_known,
        ),
    }
}

fn main() -> ExitCode {
    let command = args::command();
    let cli = match command
        .try_get_matches()
        .and_then(|m| Cli::from_arg_matches(&m))
    {
        Ok(cli) => cli,
        Err(e) if !e.use_stderr() => {
            return match e.print() {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        Err(e) => {
            use clap::error::{ContextKind, ErrorKind};
            let reason = match e.kind() {
                ErrorKind::MissingRequiredArgument | ErrorKind::MissingSubcommand => {
                    "missing required argument"
                }
                ErrorKind::UnknownArgument => "unknown argument",
                ErrorKind::InvalidSubcommand => "unknown command",
                ErrorKind::ArgumentConflict => "conflicting arguments",
                _ => "invalid arguments",
            };
            let json = std::env::args_os()
                .skip(1)
                .take_while(|a| a != "--")
                .any(|a| a == "--json");
            if json {
                eprintln!(
                    "{}",
                    serde_json::json!({"error":{"code":"usage","message":reason}})
                );
            } else {
                output::error(reason);
                if let Some(usage) = e.get(ContextKind::Usage) {
                    eprintln!("{}", usage.to_string().replace("Usage: ", "Usage  ").trim());
                }
            }
            return ExitCode::from(2);
        }
    };
    // Keep Rust's EPIPE handling for recovery. A broken delivery needs an
    // actionable error even after the core has committed the new code.
    if !matches!(
        cli.command,
        Some(Command::Init | Command::Recovery { .. } | Command::Setup { .. })
    ) {
        // SAFETY: before any thread is started; SIG_DFL is always valid.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    let json = cli.json;
    let configured = interaction::configure(
        interaction::Options {
            json,
            no_input: cli.no_input,
            recovery_fd: cli.recovery_fd,
        },
        cli.password_fd,
    );
    match configured.and_then(|_| run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure {
            message: msg,
            kind,
            notes,
        }) => {
            if !msg.is_empty() {
                if json {
                    eprintln!(
                        "{}",
                        serde_json::json!({"error":{"code":kind.code(),"message":msg}})
                    )
                } else {
                    output::error(&msg);
                    for note in notes {
                        eprintln!("  {}", output::plain(&note));
                    }
                }
            }
            if kind == session::FailureKind::Usage {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// The number of a user given by name or by number.
fn uid_of(user: &str) -> Option<u32> {
    if let Ok(uid) = user.parse() {
        return Some(uid);
    }
    let name = std::ffi::CString::new(user).ok()?;
    // SAFETY: passwd is plain data, filled in by getpwnam_r.
    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: every pointer is to something that outlives the call, and
    // the buffer's length is the one given.
    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut passwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    (rc == 0 && !found.is_null()).then_some(passwd.pw_uid)
}
