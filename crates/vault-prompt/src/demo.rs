//! A stand-in for the core, for looking at the prompt and for tests.
//!
//! `vault-prompt --demo KIND[:CLASS] [--creator NAME] [--script PATH]
//! [--collection LABEL] [--key offer|only] [LABEL...]` shows a prompt for a
//! made-up request and accepts the password `demo`, or a pretend touch of a
//! security key whose PIN, when it asks for one, is `1234`. What happened is reported on standard error, one line, never
//! including the password.

use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use vaultd_proto::frame;
use vaultd_proto::prompt::{
    PromptAccess, PromptAnswer, PromptKey, PromptRequest, PromptSubject, PromptVerdict, PromptWhat,
};
use vaultd_proto::token::TokenError;
use vaultd_proto::{Class, KeyUse, Lifetime, Ops};

const PASSWORD: &[u8] = b"demo";
const PIN: &[u8] = b"1234";

pub const KINDS: &str = "unlock, access, key or locked";
const CLASSES: &str = "package, system, sandboxed, user-binary, interpreter or opaque";

/// The made-up request for `spec`, from the arguments after it: labels,
/// and `--creator NAME`, `--script PATH` and `--collection LABEL` to set
/// those facts. An empty value leaves the fact out.
pub fn request(spec: &str, args: Vec<String>) -> Result<PromptRequest, String> {
    let (kind, class) = spec.split_once(':').unwrap_or((spec, "package"));
    let class = match class {
        "package" => Class::Package,
        "system" => Class::System,
        "sandboxed" => Class::Sandboxed,
        "user-binary" => Class::UserBinary,
        "interpreter" => Class::Interpreter,
        "opaque" => Class::Opaque,
        other => return Err(format!("unknown class {other:?} (expected {CLASSES})")),
    };
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/user".to_owned());
    let (name, exe, ancestry, script) = match class {
        Class::Package => (
            "git-credential-vaultd",
            "/usr/bin/git-credential-vaultd".to_owned(),
            vec!["git".to_owned(), "fish".to_owned()],
            None,
        ),
        Class::System => (
            "backup-agent",
            "/usr/local/bin/backup-agent".to_owned(),
            vec!["systemd".to_owned()],
            None,
        ),
        Class::Sandboxed => (
            "app.ilo.browser",
            "/app/bin/ilo".to_owned(),
            vec!["flatpak".to_owned()],
            None,
        ),
        Class::UserBinary => (
            "sync",
            format!("{home}/.local/bin/sync"),
            vec!["fish".to_owned()],
            None,
        ),
        Class::Interpreter => (
            "python3",
            "/usr/bin/python3.14".to_owned(),
            vec!["fish".to_owned(), "foot".to_owned()],
            Some(format!("{home}/bin/cookies.py")),
        ),
        Class::Opaque => ("unknown", "(not readable)".to_owned(), vec![], None),
    };

    // Keys are asked for by ssh.
    let (name, exe) = match (kind, class) {
        ("key", Class::Package) => ("ssh", "/usr/bin/ssh".to_owned()),
        _ => (name, exe),
    };

    let mut labels = Vec::new();
    let mut creator = None;
    let mut collection = Some("Default".to_owned());
    let mut default_collection = true;
    let mut script = script;
    let mut key = PromptKey::None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .map(|value| Some(value).filter(|value| !value.is_empty()))
                .ok_or_else(|| format!("{arg} requires a value"))
        };
        match arg.as_str() {
            "--creator" => creator = value()?,
            "--key" => {
                key = match value()?.as_deref() {
                    Some("offer") => PromptKey::Offer,
                    Some("only") => PromptKey::Only,
                    _ => return Err("--key takes offer or only".into()),
                }
            }
            "--script" => script = value()?,
            "--collection" => {
                collection = value()?;
                default_collection = false;
            }
            _ => labels.push(arg),
        }
    }

    let lifetimes = match class {
        Class::Opaque => vec![Lifetime::Once],
        Class::Interpreter => vec![Lifetime::Once, Lifetime::Process],
        _ => vec![
            Lifetime::Once,
            Lifetime::Process,
            Lifetime::Session,
            Lifetime::Persistent,
        ],
    };
    // What the core picks before the user does.
    let lifetime = match class {
        Class::Package | Class::System | Class::Sandboxed => Lifetime::Session,
        Class::UserBinary | Class::Interpreter | Class::Opaque => Lifetime::Once,
    };
    let what = match kind {
        "unlock" => PromptWhat::Unlock,
        "access" => {
            let labels = if labels.is_empty() {
                vec!["GitHub token".to_owned()]
            } else {
                labels
            };
            PromptWhat::Access(PromptAccess {
                collection,
                count: labels.len() as u32,
                labels: labels.into_iter().take(3).collect(),
                ops: Ops::READ,
                locked: false,
                key_use: None,
                creator,
                default: default_collection,
            })
        }
        // A program that wants a signature made with a key.
        "key" => PromptWhat::Access(PromptAccess {
            collection: Some("ssh".to_owned()),
            count: 1,
            labels: vec![labels.into_iter().next().unwrap_or("github".to_owned())],
            ops: Ops::READ,
            locked: false,
            key_use: Some(KeyUse::Login {
                user: "git".to_owned(),
            }),
            creator,
            default: false,
        }),
        // A request made while the store is locked: nothing has a name yet.
        "locked" => PromptWhat::Access(PromptAccess {
            collection: None,
            count: labels.len().max(1) as u32,
            labels: Vec::new(),
            ops: Ops::READ,
            locked: true,
            key_use: None,
            creator: None,
            default: false,
        }),
        other => {
            return Err(format!(
                "unknown prompt kind {other:?} (expected {KINDS}, or KIND:CLASS with CLASS \
                 one of {CLASSES})"
            ));
        }
    };
    let unlock = matches!(what, PromptWhat::Unlock);
    Ok(PromptRequest {
        what,
        subject: PromptSubject {
            class,
            name: name.to_owned(),
            exe,
            pid: 4242,
            ancestry,
            script,
        },
        relayer: Some("/usr/lib/vaultd/vault-session".to_owned()),
        lifetimes: if unlock { Vec::new() } else { lifetimes },
        lifetime: if unlock { Lifetime::Once } else { lifetime },
        timeout: 120,
        key,
    })
}

/// Starts the stand-in and returns the prompter's end of the socket pair.
pub fn start(request: PromptRequest) -> io::Result<(OwnedFd, JoinHandle<()>)> {
    let (ours, theirs) = UnixStream::pair()?;
    let core = thread::spawn(move || {
        let line = match serve(&theirs, &request) {
            Ok(line) => line,
            Err(err) => format!("error: {err}"),
        };
        say(&line);
    });
    Ok((ours.into(), core))
}

/// Writes one line of the stand-in's account to standard error in a
/// single write. `eprintln!` writes its parts one by one, and the Wayland
/// library's debug output, which the tests turn on, can land between them.
fn say(line: &str) {
    let _ = io::stderr().write_all(format!("demo: {line}\n").as_bytes());
}

fn serve(sock: &UnixStream, request: &PromptRequest) -> io::Result<String> {
    let send = |verdict: PromptVerdict| -> io::Result<()> {
        frame::send(sock.as_fd(), &frame::encode(&verdict)?, None)
    };
    frame::send(sock.as_fd(), &frame::encode(request)?, None)?;
    let mut wrong = 0;
    loop {
        let Some(frame) = frame::recv(sock.as_fd())? else {
            return Ok("closed".to_owned());
        };
        match frame::decode::<PromptAnswer>(&frame.payload)? {
            PromptAnswer::Cancel => return Ok("cancelled".to_owned()),
            PromptAnswer::NoDisplay => return Ok("not shown".to_owned()),
            // The first try wants the PIN, as a key without a fingerprint
            // reader does.
            PromptAnswer::Key { lifetime, pin } => match pin {
                None => send(PromptVerdict::KeyFailed(TokenError::PinRequired))?,
                Some(pin) if pin.expose() != PIN => {
                    send(PromptVerdict::KeyFailed(TokenError::PinWrong {
                        retries: 7,
                    }))?;
                }
                Some(_) => {
                    send(PromptVerdict::Touch)?;
                    thread::sleep(Duration::from_millis(1500));
                    send(PromptVerdict::Accepted)?;
                    return Ok(format!("touched {lifetime:?}"));
                }
            },
            PromptAnswer::Password { password, lifetime } => {
                // Roughly what the key derivation costs the real core.
                thread::sleep(Duration::from_millis(300));
                if password.expose() == PASSWORD {
                    send(PromptVerdict::Accepted)?;
                    return Ok(format!("accepted {lifetime:?}"));
                }
                wrong += 1;
                say(&format!("wrong password ({} bytes)", password.len()));
                if wrong % 3 == 0 {
                    send(PromptVerdict::Throttled { seconds: 3 })?;
                } else {
                    send(PromptVerdict::WrongPassword)?;
                }
            }
        }
    }
}
