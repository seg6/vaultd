//! git's credential helper for the vaultd store.
//!
//! git runs `git credential-vaultd get`, `store` or `erase` and writes
//! what it knows about a remote on standard input, a `key=value` to a
//! line. This program speaks that and nothing else, and only about items
//! it made itself: those are its own in the core's eyes, so git is not
//! asked about what git stored. A program that hands out whatever it is
//! asked for could not be given that standing, which is why this is not
//! a part of `vaultctl`.
//!
//! A helper that has nothing to say says nothing and ends well, and git
//! goes on to the next helper or asks the user. That is what happens
//! here whenever the store cannot answer.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use vaultd_proto::{
    Access, Attrs, ById, Call, Client, ClientError, CollectionRef, ConsentClose, ConsentState,
    ConsentWhat, CreateItem, ItemRef, Reply, Search, Secret, StartConsent, StoreState,
};
use zeroize::Zeroize;

/// What marks an item as one of this helper's.
const MARK: (&str, &str) = ("service", "git");
/// The most git is read: a remote's description is a few lines.
const MOST_INPUT: usize = 64 * 1024;
/// How long the user has to open a locked store before git asks for the
/// password itself.
const PATIENCE: Duration = Duration::from_secs(120);
/// How long a request waits in silence before the user is told what it
/// is waiting for. Most are answered sooner, at a prompt the user sees.
const QUIET: Duration = Duration::from_secs(2);

const USAGE: &str = "\
Usage: git-credential-vaultd [OPTIONS] <get|store|erase>

Git credential helper that keeps passwords in the vaultd store.

Git runs this program. To enable it:
    git config --global credential.helper vaultd

Options:
      --socket PATH  Connect to vaultd at PATH
  -h, --help         Print help
  -V, --version      Print version";

/// What git said about a remote.
#[derive(Default)]
struct Asked {
    protocol: Option<String>,
    host: Option<String>,
    path: Option<String>,
    username: Option<String>,
    password: Option<Secret>,
}

impl Asked {
    /// Reads git's lines up to an empty one. Keys this helper has no use
    /// for are passed over; a line that is no `key=value` is an error.
    fn read(mut input: impl Read) -> io::Result<Asked> {
        // Room for all of it at once: the password is in here, and a
        // buffer that grew would leave it behind.
        let mut text = vec![0u8; MOST_INPUT + 1];
        let mut len = 0;
        while len < text.len() {
            match input.read(&mut text[len..])? {
                0 => break,
                more => len += more,
            }
        }
        let asked = if len > MOST_INPUT {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "input is larger than 64 KiB",
            ))
        } else {
            Asked::parse(&text[..len])
        };
        text.zeroize();
        asked
    }

    fn parse(text: &[u8]) -> io::Result<Asked> {
        let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
        let mut asked = Asked::default();
        for line in text.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                break;
            }
            let at = line
                .iter()
                .position(|byte| *byte == b'=')
                .ok_or_else(|| bad("invalid input line (expected key=value)"))?;
            let (key, value) = (&line[..at], &line[at + 1..]);
            if value.contains(&0) {
                return Err(bad("value contains a NUL byte"));
            }
            // A key with nothing after it is a thing git does not know.
            let words = || match String::from_utf8(value.to_vec()) {
                Ok(value) => Ok(Some(value).filter(|value| !value.is_empty())),
                Err(_) => Err(bad("value is not valid UTF-8")),
            };
            match key {
                b"protocol" => asked.protocol = words()?,
                b"host" => asked.host = words()?,
                b"path" => asked.path = words()?,
                b"username" => asked.username = words()?,
                b"password" => asked.password = Some(Secret::new(value.to_vec())),
                _ => {}
            }
        }
        Ok(asked)
    }

    /// The attributes an item for this remote has, with the user's name
    /// if git gave one. `None` if git did not say which remote.
    fn attrs(&self) -> Option<Attrs> {
        let mut attrs = Attrs::new();
        attrs.insert(MARK.0.to_owned(), MARK.1.to_owned());
        attrs.insert("protocol".to_owned(), self.protocol.clone()?);
        attrs.insert("host".to_owned(), self.host.clone()?);
        if let Some(path) = &self.path {
            attrs.insert("path".to_owned(), path.clone());
        }
        if let Some(username) = &self.username {
            attrs.insert("username".to_owned(), username.clone());
        }
        Some(attrs)
    }

    fn label(&self) -> String {
        let part = |text: &Option<String>| text.clone().unwrap_or_default();
        let mut label = format!("{}://", part(&self.protocol));
        if let Some(username) = &self.username {
            label.push_str(username);
            label.push('@');
        }
        label.push_str(&part(&self.host));
        if let Some(path) = &self.path {
            label.push('/');
            label.push_str(path);
        }
        label
    }
}

/// The items of this helper's own that are for the remote, newest first.
fn own(client: &mut Client, asked: &Asked) -> Result<Vec<ItemRef>, ClientError> {
    let Some(attrs) = asked.attrs() else {
        return Ok(Vec::new());
    };
    let reply = client.call(Call::Search(Search {
        attrs,
        collection: None,
    }))?;
    let Reply::Items(mut found) = reply else {
        return Err(vaultd_proto::client::unexpected(&reply));
    };
    // A search finds what has at least these attributes. Without a path
    // from git, an item kept for one path of the host is not meant. And
    // what another program stored under the same names is not this
    // helper's to hand to git: it would have to ask, and does not.
    found.retain(|item| {
        item.access == Access::Granted
            && item
                .meta
                .as_ref()
                .is_some_and(|meta| meta.attrs.get("path") == asked.path.as_ref())
    });
    found.sort_by_key(|item| std::cmp::Reverse(item.meta.as_ref().map(|meta| meta.modified)));
    Ok(found)
}

fn secret(client: &mut Client, item: &ItemRef) -> Result<Secret, ClientError> {
    match client.call(Call::GetSecret(ById { id: item.id }))? {
        Reply::Secret(reply) => Ok(reply.secret),
        other => Err(vaultd_proto::client::unexpected(&other)),
    }
}

/// Asks for a locked store to be opened and waits for it. The password
/// goes to the core at its prompt, or from `vaultctl consent`, and not
/// through here.
fn opened(client: &mut Client) -> Result<bool, ClientError> {
    let display: BTreeMap<String, String> = [
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XAUTHORITY",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
    ]
    .into_iter()
    .filter_map(|name| Some((name.to_owned(), std::env::var(name).ok()?)))
    .collect();
    let reply = client.call(Call::StartConsent(StartConsent {
        what: ConsentWhat::Unlock,
        display,
    }))?;
    let Reply::Consent(info) = reply else {
        return Err(vaultd_proto::client::unexpected(&reply));
    };
    let info = if info.state != ConsentState::Pending {
        info
    } else {
        let done = match client.wait_consent(&info.id, Some(QUIET))? {
            Some(done) => Some(done),
            None => {
                // git shows what a helper writes on standard error.
                eprintln!("git-credential-vaultd: waiting for the store to be unlocked");
                client.wait_consent(&info.id, Some(PATIENCE.saturating_sub(QUIET)))?
            }
        };
        match done {
            Some(done) => done,
            None => {
                let _ = client.call(Call::CancelConsent(ById { id: info.id }));
                eprintln!(
                    "git-credential-vaultd: store not unlocked within {} s. Answer at the \
                     prompt or with `vaultctl consent allow`.",
                    PATIENCE.as_secs()
                );
                return Ok(false);
            }
        }
    };
    if info.state == ConsentState::Granted {
        return Ok(true);
    }
    eprintln!(
        "git-credential-vaultd: {}",
        not_unlocked(info.state, info.closed)
    );
    Ok(false)
}

/// Why the store was not unlocked, as far as vaultd said.
fn not_unlocked(state: ConsentState, closed: Option<ConsentClose>) -> &'static str {
    if state == ConsentState::Denied {
        return "policy denies unlocking the store for git-credential-vaultd";
    }
    match closed {
        Some(ConsentClose::Denied) => "store not unlocked, the request was denied",
        Some(ConsentClose::TimedOut) => "store not unlocked, no answer",
        Some(ConsentClose::RequesterExited | ConsentClose::Withdrawn) => {
            "store not unlocked, the request was withdrawn"
        }
        Some(ConsentClose::PrompterFailed) => {
            "store not unlocked, the prompt failed. Run `vaultctl doctor` for details."
        }
        // A vaultd that does not say why.
        None => "store not unlocked, the request was closed",
    }
}

fn get(client: &mut Client, state: StoreState, asked: &Asked) -> Result<(), ClientError> {
    if asked.attrs().is_none() || (state == StoreState::Locked && !opened(client)?) {
        return Ok(());
    }
    let found = own(client, asked)?;
    let Some(item) = found.first() else {
        return Ok(());
    };
    let Some(username) = item
        .meta
        .as_ref()
        .and_then(|meta| meta.attrs.get("username"))
    else {
        return Ok(());
    };
    let password = secret(client, item)?;
    // All of the answer in one piece, which is wiped once it is written.
    let mut answer = Vec::with_capacity(username.len() + password.expose().len() + 32);
    answer.extend_from_slice(b"username=");
    answer.extend_from_slice(username.as_bytes());
    answer.extend_from_slice(b"\npassword=");
    answer.extend_from_slice(password.expose());
    answer.push(b'\n');
    let mut out = io::stdout().lock();
    let written = out.write_all(&answer).and_then(|()| out.flush());
    answer.zeroize();
    Ok(written?)
}

fn store(client: &mut Client, state: StoreState, asked: &Asked) -> Result<(), ClientError> {
    // git stores what has just worked. A store that is locked now was
    // not opened for the question either, and the user typed the
    // password to git: asking to open it for this would be asking twice.
    // So it is not stored, and the user is told.
    let (Some(attrs), Some(password), Some(_)) = (asked.attrs(), &asked.password, &asked.username)
    else {
        return Ok(());
    };
    if state != StoreState::Unlocked {
        eprintln!(
            "git-credential-vaultd: password not saved, the store is locked. git saves it on \
             the next use while the store is unlocked."
        );
        return Ok(());
    }
    client.call(Call::CreateItem(CreateItem {
        collection: CollectionRef::Alias("default".to_owned()),
        label: asked.label(),
        attrs,
        secret: Secret::new(password.expose().to_vec()),
        content_type: "text/plain".to_owned(),
        replace: true,
    }))?;
    Ok(())
}

fn erase(client: &mut Client, state: StoreState, asked: &Asked) -> Result<(), ClientError> {
    if state != StoreState::Unlocked {
        return Ok(());
    }
    for item in own(client, asked)? {
        // git names the password that was refused where it knows it. A
        // newer one that is stored by now is not the one to forget.
        if let Some(refused) = &asked.password
            && secret(client, &item)?.expose() != refused.expose()
        {
            continue;
        }
        client.call(Call::DeleteItem(ById { id: item.id }))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut socket = None;
    let mut action = None;
    let mut unexpected = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => match args.next() {
                Some(path) => socket = Some(PathBuf::from(path)),
                None => {
                    eprintln!(
                        "git-credential-vaultd: --socket requires a path\n\
                         Try 'git-credential-vaultd --help'."
                    );
                    return ExitCode::from(2);
                }
            },
            Some("-h" | "--help") => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            Some("-V" | "--version") => {
                println!("git-credential-vaultd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            Some(word) if action.is_none() && !word.is_empty() && !word.starts_with('-') => {
                action = Some(word.to_owned());
            }
            _ => {
                unexpected = Some(arg);
                break;
            }
        }
    }
    let work = match (action.as_deref(), unexpected) {
        (_, Some(arg)) => {
            eprintln!(
                "git-credential-vaultd: unexpected argument {arg:?}\n\
                 Try 'git-credential-vaultd --help'."
            );
            return ExitCode::from(2);
        }
        (Some("get"), None) => get,
        (Some("store"), None) => store,
        (Some("erase"), None) => erase,
        // git may come to know actions this helper does not, and says
        // that one it does not know is to be left alone.
        (Some(_), None) => return ExitCode::SUCCESS,
        (None, None) => {
            eprintln!(
                "git-credential-vaultd: expected get, store or erase\n\
                 Try 'git-credential-vaultd --help'."
            );
            return ExitCode::from(2);
        }
    };
    let asked = match Asked::read(io::stdin().lock()) {
        Ok(asked) => asked,
        Err(err) => {
            eprintln!("git-credential-vaultd: {err}");
            return ExitCode::FAILURE;
        }
    };
    let socket = socket.unwrap_or_else(vaultd_proto::default_socket_path);
    let done = match Client::connect(&socket, "git-credential-vaultd") {
        Ok((mut client, hello)) => work(&mut client, hello.state, &asked),
        // Nothing listens there: no socket, or one left by a vaultd
        // that is gone.
        Err(ClientError::Io(err))
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            eprintln!(
                "git-credential-vaultd: vaultd is not running at {}. Run `vaultctl doctor` for \
                 details.",
                socket.display()
            );
            return ExitCode::SUCCESS;
        }
        Err(err) => Err(err),
    };
    if let Err(err) = done {
        // Said, and no more than said: git carries on without this
        // helper, which is better than a fetch that fails.
        eprintln!("git-credential-vaultd: {err}");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_git_writes_is_read_up_to_the_empty_line() {
        let asked = Asked::parse(
            b"capability[]=authtype\nprotocol=https\nhost=example.org:8443\npath=a/b.git\n\
              username=me\npassword=p=w d\nwwwauth[]=Basic realm=\"x\"\n\nhost=other\n",
        )
        .unwrap();
        assert_eq!(asked.host.as_deref(), Some("example.org:8443"));
        assert_eq!(asked.password.as_ref().unwrap().expose(), b"p=w d");
        assert_eq!(asked.label(), "https://me@example.org:8443/a/b.git");
        let attrs = asked.attrs().unwrap();
        assert_eq!(attrs.len(), 5);
        assert_eq!(attrs["service"], "git");
        assert_eq!(attrs["path"], "a/b.git");
    }

    #[test]
    fn a_remote_that_is_not_named_has_no_item() {
        assert!(Asked::parse(b"protocol=https\n").unwrap().attrs().is_none());
        assert!(
            Asked::parse(b"host=example.org\n")
                .unwrap()
                .attrs()
                .is_none()
        );
        assert!(Asked::parse(b"").unwrap().attrs().is_none());
    }

    #[test]
    fn lines_that_are_not_git_s_are_refused() {
        assert!(Asked::parse(b"protocol\n").is_err());
        assert!(Asked::parse(b"host=a\0b\n").is_err());
        assert!(Asked::parse(b"host=\xff\n").is_err());
        assert!(Asked::read(&vec![b'a'; MOST_INPUT + 1][..]).is_err());
    }

    #[test]
    fn a_store_left_locked_is_told_apart_by_why() {
        assert_eq!(
            not_unlocked(ConsentState::Denied, None),
            "policy denies unlocking the store for git-credential-vaultd"
        );
        let dismissed = |closed| not_unlocked(ConsentState::Dismissed, Some(closed));
        assert_eq!(
            dismissed(ConsentClose::Denied),
            "store not unlocked, the request was denied"
        );
        assert_eq!(
            dismissed(ConsentClose::TimedOut),
            "store not unlocked, no answer"
        );
        assert_eq!(
            dismissed(ConsentClose::RequesterExited),
            "store not unlocked, the request was withdrawn"
        );
        assert!(dismissed(ConsentClose::PrompterFailed).contains("prompt failed"));
        // An older vaultd says nothing of why.
        assert_eq!(
            not_unlocked(ConsentState::Dismissed, None),
            "store not unlocked, the request was closed"
        );
    }
}
