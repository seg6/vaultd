//! A stand-in for the core, for looking at the prompt and for tests.
//!
//! `vault-prompt --demo KIND[:CLASS] [--creator NAME] [--script PATH]
//! [--collection LABEL] [--key offer|only] [--fingerprint] [LABEL...]`
//! shows a prompt for a made-up request and accepts the password `demo`, or
//! a pretend touch of a security key. That key wants the PIN `1234`, or with
//! `--fingerprint` reads a finger instead: the first after three seconds,
//! which is the wrong one, and the next three seconds later. What happened
//! is reported on standard error, one line, never including the password.

use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use vaultd_proto::Secret;
use vaultd_proto::frame;
use vaultd_proto::polkit::{PolkitProgram, PolkitRequest};

use crate::helper::Reach;
use vaultd_proto::prompt::{
    PromptAccess, PromptAnswer, PromptKey, PromptRequest, PromptSubject, PromptVerdict, PromptWhat,
};
use vaultd_proto::token::TokenError;
use vaultd_proto::{Class, KeyUse, Lifetime, Ops};

const PASSWORD: &[u8] = b"demo";
const PIN: &[u8] = b"1234";

pub const KINDS: &str = "unlock, access, key or locked";
const CLASSES: &str = "package, system, sandboxed, user-binary, interpreter or opaque";

/// What the pretend security key is like.
#[derive(Clone, Copy, Default)]
pub struct Pretend {
    /// It reads a finger instead of asking for a PIN.
    pub fingerprint: bool,
}

/// The made-up request for `spec`, from the arguments after it: labels,
/// and `--creator NAME`, `--script PATH` and `--collection LABEL` to set
/// those facts. An empty value leaves the fact out. `--fingerprint` says
/// what the pretend key is like.
pub fn request(spec: &str, args: Vec<String>) -> Result<(PromptRequest, Pretend), String> {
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
    let mut pretend = Pretend::default();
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
            "--fingerprint" => pretend.fingerprint = true,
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
    Ok((
        PromptRequest {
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
        },
        pretend,
    ))
}

/// Starts the stand-in and returns the prompter's end of the socket pair.
pub fn start(request: PromptRequest, pretend: Pretend) -> io::Result<(OwnedFd, JoinHandle<()>)> {
    let (ours, theirs) = UnixStream::pair()?;
    let core = thread::Builder::new()
        .name("demo-core".into())
        .spawn(move || {
            let line = match serve(&theirs, &request, pretend) {
                Ok(line) => line,
                Err(err) => format!("error: {err}"),
            };
            say(&line);
        })?;
    Ok((ours.into(), core))
}

/// Writes one line of the stand-in's account to standard error in a
/// single write. `eprintln!` writes its parts one by one, and the Wayland
/// library's debug output, which the tests turn on, can land between them.
fn say(line: &str) {
    let _ = io::stderr().write_all(format!("demo: {line}\n").as_bytes());
}

/// Whether the prompter said something within `wait`.
fn heard(sock: &UnixStream, wait: Duration) -> bool {
    let mut poll = libc::pollfd {
        fd: sock.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd on the stack, for a live descriptor.
    unsafe { libc::poll(&mut poll, 1, wait.as_millis() as libc::c_int) > 0 }
}

fn serve(sock: &UnixStream, request: &PromptRequest, pretend: Pretend) -> io::Result<String> {
    let send = |verdict: PromptVerdict| -> io::Result<()> {
        frame::send(sock.as_fd(), &frame::encode(&verdict)?, None)
    };
    frame::send(sock.as_fd(), &frame::encode(request)?, None)?;
    let mut wrong = 0;
    let mut fingers = 0;
    loop {
        let Some(frame) = frame::recv(sock.as_fd())? else {
            return Ok("closed".to_owned());
        };
        match frame::decode::<PromptAnswer>(&frame.payload)? {
            PromptAnswer::Cancel => return Ok("cancelled".to_owned()),
            PromptAnswer::NoDisplay => return Ok("not shown".to_owned()),
            PromptAnswer::Key { lifetime, .. } if pretend.fingerprint => {
                send(PromptVerdict::Touch)?;
                // As the core does, a wait ends when the prompter says
                // something else.
                if heard(sock, Duration::from_secs(3)) {
                    send(PromptVerdict::KeyFailed(TokenError::NoTouch))?;
                    continue;
                }
                fingers += 1;
                if fingers == 1 {
                    send(PromptVerdict::KeyFailed(TokenError::NoMatch))?;
                    continue;
                }
                send(PromptVerdict::Accepted)?;
                return Ok(format!("touched {lifetime:?}"));
            }
            // The first try wants the PIN, as a key without a fingerprint
            // reader does.
            PromptAnswer::Key { lifetime, pin, .. } => match pin {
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

/// A sample polkit request and a helper of the demo's own that answers it:
/// `touch` reads a wrong finger and then the right one, `password` takes
/// "demo".
///
/// `touch` with a command is pkexec asking to run it as root for the
/// program that started the prompt, and one touch answers it.
pub fn polkit(kind: &str, command: &[String]) -> Result<(PolkitRequest, Reach), String> {
    let user = std::env::var("USER").unwrap_or_else(|_| "ada".into());
    let request = match kind {
        "touch" if !command.is_empty() => {
            let command = command.join(" ");
            // pkexec keeps both ends of a long command and drops the middle.
            let short = if command.chars().count() > 80 {
                let chars: Vec<char> = command.chars().collect();
                let head: String = chars[..38].iter().collect();
                let tail: String = chars[chars.len() - 37..].iter().collect();
                format!("{head} ... {tail}")
            } else {
                command.clone()
            };
            let parent = std::os::unix::process::parent_id();
            let exe = std::fs::read_link(format!("/proc/{parent}/exe"))
                .map(|exe| exe.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "/usr/bin/bash".into());
            PolkitRequest {
                action: "org.freedesktop.policykit.exec".into(),
                message: format!("Authentication is needed to run `{short}' as the super user"),
                user,
                other_user: false,
                program: Some(PolkitProgram {
                    pid: parent,
                    installed: exe.starts_with("/usr/"),
                    exe,
                }),
                command: Some(command),
                run_as: Some("root".into()),
                cookie: Secret::from("demo"),
            }
        }
        "touch" => PolkitRequest {
            action: "org.freedesktop.systemd1.manage-units".into(),
            message: "Authentication is required to restart 'sshd.service'.".into(),
            user,
            other_user: false,
            program: Some(PolkitProgram {
                pid: std::process::id(),
                exe: "/usr/bin/systemctl".into(),
                installed: true,
            }),
            command: None,
            run_as: None,
            cookie: Secret::from("demo"),
        },
        "password" => PolkitRequest {
            action: "org.freedesktop.policykit.exec".into(),
            // As pkexec words it: a command over 80 characters loses its
            // middle.
            message: "Authentication is needed to run `/usr/bin/pacman -U --needed /home/ada/ ... aultd-0.2.0-1-x86_64.pkg.tar.zst' as the super user"
                .into(),
            user,
            other_user: false,
            program: Some(PolkitProgram {
                pid: std::process::id(),
                exe: "/usr/bin/bash".into(),
                installed: true,
            }),
            command: Some(
                "/usr/bin/pacman -U --needed /home/ada/Downloads/vaultd-0.2.0-1-x86_64.pkg.tar.zst"
                    .into(),
            ),
            run_as: Some("root".into()),
            cookie: Secret::from("demo"),
        },
        other => return Err(format!("unknown polkit demo {other:?}: touch or password")),
    };
    let dir = std::env::temp_dir().join(format!("vault-prompt-demo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join("helper.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).map_err(|e| e.to_string())?;
    let touch = kind == "touch";
    // The sample without a command shows a finger that does not match first.
    let mut fingers = usize::from(!command.is_empty());
    thread::Builder::new()
        .name("demo-polkit".into())
        .spawn(move || {
            for sock in listener.incoming() {
                let Ok(sock) = sock else { break };
                let mut lines = BufReader::new(&sock);
                let mut writer = &sock;
                let mut line = String::new();
                for _ in 0..2 {
                    line.clear();
                    let _ = lines.read_line(&mut line);
                }
                let mut say = |text: &str| writeln!(writer, "{text}");
                if touch {
                    let _ = say("PAM_TEXT_INFO Please touch the FIDO authenticator.");
                    thread::sleep(Duration::from_secs(3));
                    if fingers == 0 {
                        fingers += 1;
                        let _ = say("PAM_ERROR_MSG Failed to match fingerprint");
                        thread::sleep(Duration::from_secs(3));
                    }
                    let _ = say("SUCCESS");
                } else {
                    let _ = say("PAM_PROMPT_ECHO_OFF Password: ");
                    line.clear();
                    let _ = lines.read_line(&mut line);
                    let _ = say(if line.trim_end_matches('\n') == "demo" {
                        "SUCCESS"
                    } else {
                        "FAILURE"
                    });
                }
            }
        })
        .map_err(|err| err.to_string())?;
    Ok((request, Reach::Socket(path)))
}
