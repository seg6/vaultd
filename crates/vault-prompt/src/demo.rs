//! A stand-in for the core, for looking at the prompt and for tests.
//!
//! `vault-prompt --demo KIND[:CLASS] [LABEL...]` shows a prompt for a made-up
//! request and accepts the password `demo`. What happened is reported on
//! standard error, one line, never including the password.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use vaultd_proto::frame;
use vaultd_proto::prompt::{
    PromptAccess, PromptAnswer, PromptRequest, PromptSubject, PromptVerdict, PromptWhat,
};
use vaultd_proto::{Class, KeyUse, Lifetime, Ops};

const PASSWORD: &[u8] = b"demo";

pub fn request(spec: &str, labels: Vec<String>) -> Result<PromptRequest, String> {
    let (kind, class) = spec.split_once(':').unwrap_or((spec, "package"));
    let class = match class {
        "package" => Class::Package,
        "system" => Class::System,
        "sandboxed" => Class::Sandboxed,
        "user-binary" => Class::UserBinary,
        "interpreter" => Class::Interpreter,
        "opaque" => Class::Opaque,
        other => {
            return Err(format!(
                "unknown class {other:?} (expected package, system, sandboxed, user-binary, \
                 interpreter or opaque)"
            ));
        }
    };
    let (name, exe, ancestry) = match class {
        Class::Package => ("chromium", "/usr/lib/chromium/chromium", vec![]),
        Class::System => ("backup-agent", "/usr/local/bin/backup-agent", vec![]),
        Class::Sandboxed => ("org.mozilla.firefox", "/app/lib/firefox/firefox", vec![]),
        Class::UserBinary => ("sync", "/home/user/.local/bin/sync", vec![]),
        Class::Interpreter => (
            "python3.13",
            "/usr/bin/python3.13",
            vec!["bash".to_owned(), "foot".to_owned()],
        ),
        Class::Opaque => ("unknown", "(not readable)", vec![]),
    };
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
    let what = match kind {
        "unlock" => PromptWhat::Unlock,
        "access" => {
            let labels = if labels.is_empty() {
                vec!["GitHub token".to_owned()]
            } else {
                labels
            };
            PromptWhat::Access(PromptAccess {
                collection: Some("Login".to_owned()),
                count: labels.len() as u32,
                labels: labels.into_iter().take(3).collect(),
                ops: Ops::READ,
                locked: false,
                key_use: None,
                creator: None,
            })
        }
        // A program that wants a signature made with a key.
        "key" => PromptWhat::Access(PromptAccess {
            collection: Some("SSH keys".to_owned()),
            count: 1,
            labels: vec![labels.into_iter().next().unwrap_or("github".to_owned())],
            ops: Ops::READ,
            locked: false,
            key_use: Some(KeyUse::Login {
                user: "git".to_owned(),
            }),
            creator: None,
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
        }),
        other => {
            return Err(format!(
                "unknown prompt kind {other:?} (expected unlock or access, or KIND:CLASS with \
                 CLASS one of package, system, sandboxed, user-binary, interpreter, opaque)"
            ));
        }
    };
    let unlock = matches!(what, PromptWhat::Unlock);
    Ok(PromptRequest {
        what,
        subject: PromptSubject {
            class,
            name: name.to_owned(),
            exe: exe.to_owned(),
            pid: 4242,
            ancestry,
            script: None,
        },
        relayer: (class == Class::Sandboxed).then(|| "the Secret Service bridge".to_owned()),
        lifetimes: if unlock { Vec::new() } else { lifetimes },
        lifetime: Lifetime::Once,
        timeout: 120,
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
        eprintln!("demo: {line}");
    });
    Ok((ours.into(), core))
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
            PromptAnswer::Password { password, lifetime } => {
                // Roughly what the key derivation costs the real core.
                thread::sleep(Duration::from_millis(300));
                if password.expose() == PASSWORD {
                    send(PromptVerdict::Accepted)?;
                    return Ok(format!("accepted {lifetime:?}"));
                }
                wrong += 1;
                eprintln!("demo: wrong password ({} bytes)", password.len());
                if wrong % 3 == 0 {
                    send(PromptVerdict::Throttled { seconds: 3 })?;
                } else {
                    send(PromptVerdict::WrongPassword)?;
                }
            }
        }
    }
}
