//! Docker's credential helper for the vaultd store.
//!
//! Docker, and the tools that read its configuration (podman, buildah,
//! skopeo), run `docker-credential-vaultd get`, `store`, `erase` or
//! `list`. `get` and `erase` read a registry's address on standard input,
//! `store` reads `{"ServerURL", "Username", "Secret"}` as JSON. An answer
//! goes to standard output, and so does an error, with exit status 1.
//!
//! Like the git helper this is a program of its own and not a part of
//! `vaultctl`: it speaks only of the items it made, which are its own in
//! the core's eyes, so docker is not asked about what docker stored.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vaultd_proto::{
    Access, Attrs, ById, Call, Client, ClientError, CollectionRef, ConsentState, ConsentWhat,
    CreateItem, ItemRef, Reply, Search, Secret, StartConsent, StoreState,
};
use zeroize::Zeroize;

/// What marks an item as one of this helper's.
const MARK: (&str, &str) = ("service", "docker");
const SERVER: &str = "server";
const USERNAME: &str = "username";
/// The most read: an address, or one set of credentials.
const MOST_INPUT: usize = 64 * 1024;
/// How long the user has to open a locked store.
const PATIENCE: Duration = Duration::from_secs(120);
/// The words docker looks for to tell "nothing stored" from a failure.
const NOT_FOUND: &str = "credentials not found in native keychain";

const USAGE: &str = "\
Usage: docker-credential-vaultd [OPTIONS] <get|store|erase|list|version>

Docker credential helper that keeps registry logins in the vaultd store.

Docker runs this program. To enable it, set in ~/.docker/config.json:
    \"credsStore\": \"vaultd\"

Options:
      --socket PATH  Connect to vaultd at PATH
  -h, --help         Print help
  -V, --version      Print version";

/// Why an action gave no answer. Written to standard output.
enum Failed {
    NotFound,
    Said(String),
}

impl From<ClientError> for Failed {
    fn from(err: ClientError) -> Failed {
        Failed::Said(err.to_string())
    }
}

impl From<io::Error> for Failed {
    fn from(err: io::Error) -> Failed {
        Failed::Said(err.to_string())
    }
}

type Done = Result<(), Failed>;

/// What `store` is given.
#[derive(Deserialize)]
struct Login {
    #[serde(rename = "ServerURL")]
    server: String,
    #[serde(rename = "Username")]
    username: String,
    #[serde(rename = "Secret")]
    secret: String,
}

impl Drop for Login {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// What `get` answers.
#[derive(Serialize)]
struct Answer<'a> {
    #[serde(rename = "ServerURL")]
    server: &'a str,
    #[serde(rename = "Username")]
    username: &'a str,
    #[serde(rename = "Secret")]
    secret: &'a str,
}

/// All of standard input, in a buffer that is wiped afterwards: a login
/// has the password in it.
struct Input(Vec<u8>);

impl Input {
    fn read(mut from: impl Read) -> io::Result<Input> {
        // Room for all of it at once: a buffer that grew would leave
        // copies behind.
        let mut text = Input(vec![0u8; MOST_INPUT + 1]);
        let mut len = 0;
        while len < text.0.len() {
            match from.read(&mut text.0[len..])? {
                0 => break,
                more => len += more,
            }
        }
        if len > MOST_INPUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "input is larger than 64 KiB",
            ));
        }
        text.0.truncate(len);
        Ok(text)
    }

    /// The registry's address, as docker writes it for `get` and `erase`.
    fn server(&self) -> Result<String, Failed> {
        let text = std::str::from_utf8(&self.0)
            .map_err(|_| Failed::Said("the server URL is not valid UTF-8".into()))?;
        let server = text.trim();
        if server.is_empty() {
            return Err(Failed::Said("no server URL".into()));
        }
        Ok(server.to_owned())
    }

    fn login(&self) -> Result<Login, Failed> {
        let login: Login = serde_json::from_slice(&self.0)
            .map_err(|err| Failed::Said(format!("cannot read the credentials: {err}")))?;
        if login.server.trim().is_empty() {
            return Err(Failed::Said("no server URL".into()));
        }
        Ok(login)
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// This helper's items, newest first: all of them, or those for one
/// registry.
fn own(client: &mut Client, server: Option<&str>) -> Result<Vec<ItemRef>, ClientError> {
    let mut attrs = Attrs::new();
    attrs.insert(MARK.0.to_owned(), MARK.1.to_owned());
    if let Some(server) = server {
        attrs.insert(SERVER.to_owned(), server.to_owned());
    }
    let reply = client.call(Call::Search(Search {
        attrs,
        collection: None,
    }))?;
    let Reply::Items(mut found) = reply else {
        return Err(vaultd_proto::client::unexpected(&reply));
    };
    // What another program stored under the same names is not this
    // helper's to hand out: it would have to ask, and does not.
    found.retain(|item| item.access == Access::Granted && item.meta.is_some());
    found.sort_by_key(|item| std::cmp::Reverse(item.meta.as_ref().map(|meta| meta.modified)));
    Ok(found)
}

fn attr<'a>(item: &'a ItemRef, name: &str) -> Option<&'a String> {
    item.meta.as_ref().and_then(|meta| meta.attrs.get(name))
}

/// Asks for a locked store to be opened and waits for it. The password
/// goes to the core at its prompt, or from `vaultctl consent`.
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
    if info.state != ConsentState::Pending {
        return Ok(info.state == ConsentState::Granted);
    }
    match client.wait_consent(&info.id, Some(PATIENCE))? {
        Some(done) => Ok(done.state == ConsentState::Granted),
        None => {
            let _ = client.call(Call::CancelConsent(ById { id: info.id }));
            Ok(false)
        }
    }
}

/// The store open, asking for it to be opened if it is locked.
fn open(client: &mut Client, state: StoreState) -> Done {
    if state == StoreState::Unlocked || opened(client)? {
        Ok(())
    } else {
        Err(Failed::Said("the vaultd store is locked".into()))
    }
}

fn get(client: &mut Client, state: StoreState, input: &Input) -> Done {
    let server = input.server()?;
    open(client, state)?;
    let found = own(client, Some(&server))?;
    let Some((item, username)) = found
        .iter()
        .find_map(|item| Some((item, attr(item, USERNAME)?)))
    else {
        return Err(Failed::NotFound);
    };
    let secret = match client.call(Call::GetSecret(ById { id: item.id }))? {
        Reply::Secret(reply) => reply.secret,
        other => return Err(vaultd_proto::client::unexpected(&other).into()),
    };
    let secret = std::str::from_utf8(secret.expose())
        .map_err(|_| Failed::Said("the stored secret is not valid UTF-8".into()))?;
    let mut answer = serde_json::to_vec(&Answer {
        server: &server,
        username,
        secret,
    })
    .map_err(|err| Failed::Said(err.to_string()))?;
    let mut out = io::stdout().lock();
    let written = out.write_all(&answer).and_then(|()| out.flush());
    answer.zeroize();
    Ok(written?)
}

fn store(client: &mut Client, state: StoreState, input: &Input) -> Done {
    let login = input.login()?;
    // Docker stores what has just worked, and has nowhere else to put it:
    // a locked store is asked to open, where the git helper would not.
    open(client, state)?;
    let server = login.server.trim();
    let mut attrs = Attrs::new();
    attrs.insert(MARK.0.to_owned(), MARK.1.to_owned());
    attrs.insert(SERVER.to_owned(), server.to_owned());
    attrs.insert(USERNAME.to_owned(), login.username.clone());
    let reply = client.call(Call::CreateItem(CreateItem {
        collection: CollectionRef::Alias("default".to_owned()),
        label: format!("Docker: {server}"),
        attrs,
        secret: Secret::new(login.secret.as_bytes().to_vec()),
        content_type: "text/plain".to_owned(),
        replace: true,
    }))?;
    let Reply::Item(kept) = reply else {
        return Err(vaultd_proto::client::unexpected(&reply).into());
    };
    // One login to a registry: one under another name is the old one.
    for item in own(client, Some(server))? {
        if item.id != kept.id {
            client.call(Call::DeleteItem(ById { id: item.id }))?;
        }
    }
    Ok(())
}

fn erase(client: &mut Client, state: StoreState, input: &Input) -> Done {
    let server = input.server()?;
    open(client, state)?;
    let found = own(client, Some(&server))?;
    if found.is_empty() {
        return Err(Failed::NotFound);
    }
    for item in found {
        client.call(Call::DeleteItem(ById { id: item.id }))?;
    }
    Ok(())
}

fn list(client: &mut Client, state: StoreState, _: &Input) -> Done {
    // Tools list to see what is there, unasked by the user: a locked
    // store lists nothing rather than asking to be opened.
    let mut servers = BTreeMap::new();
    if state == StoreState::Unlocked {
        for item in own(client, None)? {
            if let (Some(server), Some(username)) = (attr(&item, SERVER), attr(&item, USERNAME)) {
                // Newest first: an older one for the same registry waits.
                servers
                    .entry(server.clone())
                    .or_insert_with(|| username.clone());
            }
        }
    }
    let text = serde_json::to_string(&servers).map_err(|err| Failed::Said(err.to_string()))?;
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// Says why on standard output, where docker reads it.
fn failed(why: &str) -> ExitCode {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{why}");
    let _ = out.flush();
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut socket = None;
    let mut action = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => match args.next() {
                Some(path) => socket = Some(PathBuf::from(path)),
                None => {
                    eprintln!(
                        "docker-credential-vaultd: --socket requires a path\n\
                         Try 'docker-credential-vaultd --help'."
                    );
                    return ExitCode::from(2);
                }
            },
            Some("-h" | "--help") => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            Some("-V" | "--version" | "version") if action.is_none() => {
                println!("docker-credential-vaultd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            Some(word) if action.is_none() && !word.is_empty() && !word.starts_with('-') => {
                action = Some(word.to_owned());
            }
            _ => {
                eprintln!(
                    "docker-credential-vaultd: unexpected argument {arg:?}\n\
                     Try 'docker-credential-vaultd --help'."
                );
                return ExitCode::from(2);
            }
        }
    }
    let work = match action.as_deref() {
        Some("get") => get,
        Some("store") => store,
        Some("erase") => erase,
        Some("list") => list,
        Some(other) => return failed(&format!("unknown action: {other}")),
        None => {
            eprintln!(
                "docker-credential-vaultd: expected get, store, erase or list\n\
                 Try 'docker-credential-vaultd --help'."
            );
            return ExitCode::from(2);
        }
    };
    let input = match Input::read(io::stdin().lock()) {
        Ok(input) => input,
        Err(err) => return failed(&err.to_string()),
    };
    let socket = socket.unwrap_or_else(vaultd_proto::default_socket_path);
    let done = match Client::connect(&socket, "docker-credential-vaultd") {
        Ok((mut client, hello)) => work(&mut client, hello.state, &input),
        Err(ClientError::Io(err))
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Err(Failed::Said(format!(
                "vaultd is not running at {}. Run `vaultctl doctor` for details.",
                socket.display()
            )))
        }
        Err(err) => Err(err.into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failed::NotFound) => failed(NOT_FOUND),
        Err(Failed::Said(why)) => failed(&why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_read_without_the_space_around_it() {
        let input = Input::read(&b"https://index.docker.io/v1/\n"[..]).unwrap();
        assert_eq!(input.server().ok().unwrap(), "https://index.docker.io/v1/");
        assert!(Input::read(&b"  \n"[..]).unwrap().server().is_err());
        assert!(Input::read(&b"\xff"[..]).unwrap().server().is_err());
        assert!(Input::read(&vec![b'a'; MOST_INPUT + 1][..]).is_err());
    }

    #[test]
    fn a_login_is_read_from_docker_s_json() {
        let input =
            Input::read(&br#"{"ServerURL":"ghcr.io","Username":"ada","Secret":"p\"w"}"#[..])
                .unwrap();
        let login = input.login().ok().unwrap();
        assert_eq!(
            (
                login.server.as_str(),
                login.username.as_str(),
                login.secret.as_str()
            ),
            ("ghcr.io", "ada", "p\"w")
        );
        assert!(
            Input::read(&br#"{"ServerURL":"ghcr.io"}"#[..])
                .unwrap()
                .login()
                .is_err()
        );
        assert!(Input::read(&b"ghcr.io"[..]).unwrap().login().is_err());
    }
}
