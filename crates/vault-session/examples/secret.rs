//! A Secret Service client in one file: stores a secret, or looks one up
//! and unlocks it through a prompt if it has to.
//!
//!     secret store LABEL KEY=VALUE...     (the secret is read from stdin)
//!     secret lookup KEY=VALUE...
//!     secret portal APP                   (prints the key in hex)
//!     secret own-key                      (the same, from inside a sandbox)
//!
//! It talks to whatever owns `org.freedesktop.secrets` on the session bus,
//! over an encrypted session, the way libsecret does. `portal` asks
//! vault-session for a sandboxed program's key the way the desktop portal
//! does, and `own-key` asks the desktop portal itself, the way libsecret
//! does inside Flatpak.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::process::ExitCode;

use vault_session::dh;
use zbus::blocking::{Connection, MessageIterator};
use zbus::zvariant::{Fd, ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{MatchRule, message};

const NAME: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const DEFAULT: &str = "/org/freedesktop/secrets/aliases/default";
const ALGORITHM: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

type Wire = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);
type Failure = Box<dyn std::error::Error>;

struct Session {
    bus: Connection,
    path: OwnedObjectPath,
    key: dh::Key,
}

fn open() -> Result<Session, Failure> {
    let bus = Connection::session()?;
    let ours = dh::Keypair::generate();
    let reply = bus.call_method(
        Some(NAME),
        ROOT,
        Some(SERVICE),
        "OpenSession",
        &(ALGORITHM, Value::from(ours.public().to_vec())),
    )?;
    let (theirs, path): (OwnedValue, OwnedObjectPath) = reply.body().deserialize()?;
    let key = ours
        .agree(&Vec::<u8>::try_from(theirs)?)
        .ok_or("the service sent a public key outside the group")?;
    Ok(Session { bus, path, key })
}

/// Starts a prompt and waits for it to finish. True when the user agreed.
fn prompt(bus: &Connection, path: &OwnedObjectPath) -> Result<bool, Failure> {
    let rule = MatchRule::builder()
        .msg_type(message::Type::Signal)
        .interface("org.freedesktop.Secret.Prompt")?
        .member("Completed")?
        .path(path.as_str())?
        .build();
    let mut signals = MessageIterator::for_match_rule(rule, bus, None)?;
    bus.call_method(
        Some(NAME),
        path.as_str(),
        Some("org.freedesktop.Secret.Prompt"),
        "Prompt",
        &("",),
    )?;
    let completed = signals.next().ok_or("the bus went away")??;
    let (dismissed, _): (bool, OwnedValue) = completed.body().deserialize()?;
    Ok(!dismissed)
}

fn attributes(args: &[String]) -> Result<HashMap<String, String>, Failure> {
    args.iter()
        .map(|arg| {
            let (key, value) = arg.split_once('=').ok_or("attributes are KEY=VALUE")?;
            Ok((key.to_owned(), value.to_owned()))
        })
        .collect()
}

fn store(label: &str, attrs: &[String]) -> Result<ExitCode, Failure> {
    let mut secret = Vec::new();
    std::io::stdin().read_to_end(&mut secret)?;
    let session = open()?;
    let (iv, sealed) = session.key.seal(&secret);
    let wire: Wire = (session.path.clone(), iv, sealed, "text/plain".into());
    let properties = HashMap::from([
        ("org.freedesktop.Secret.Item.Label", Value::from(label)),
        (
            "org.freedesktop.Secret.Item.Attributes",
            Value::from(attributes(attrs)?),
        ),
    ]);
    let reply = session.bus.call_method(
        Some(NAME),
        DEFAULT,
        Some("org.freedesktop.Secret.Collection"),
        "CreateItem",
        &(properties, wire, true),
    )?;
    let (item, _): (OwnedObjectPath, OwnedObjectPath) = reply.body().deserialize()?;
    println!("{}", item.as_str());
    Ok(ExitCode::SUCCESS)
}

fn lookup(attrs: &[String]) -> Result<ExitCode, Failure> {
    let session = open()?;
    let reply = session.bus.call_method(
        Some(NAME),
        ROOT,
        Some(SERVICE),
        "SearchItems",
        &(attributes(attrs)?,),
    )?;
    let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
        reply.body().deserialize()?;
    let item = match (unlocked.first(), locked.first()) {
        (Some(item), _) => item.clone(),
        (None, Some(item)) => {
            let reply = session.bus.call_method(
                Some(NAME),
                ROOT,
                Some(SERVICE),
                "Unlock",
                &(vec![item.clone()],),
            )?;
            let (_, path): (Vec<OwnedObjectPath>, OwnedObjectPath) = reply.body().deserialize()?;
            if path.as_str() != "/" && !prompt(&session.bus, &path)? {
                eprintln!("secret: the request was turned down");
                return Ok(ExitCode::from(2));
            }
            item.clone()
        }
        (None, None) => {
            eprintln!("secret: nothing matches");
            return Ok(ExitCode::from(3));
        }
    };
    let reply = session.bus.call_method(
        Some(NAME),
        item.as_str(),
        Some("org.freedesktop.Secret.Item"),
        "GetSecret",
        &(session.path.clone(),),
    )?;
    let ((_, iv, sealed, _),): (Wire,) = reply.body().deserialize()?;
    let secret = session
        .key
        .open(&iv, &sealed)
        .ok_or("the secret does not decrypt")?;
    std::io::stdout().write_all(&secret)?;
    Ok(ExitCode::SUCCESS)
}

fn portal(app: &str) -> Result<ExitCode, Failure> {
    let bus = Connection::session()?;
    let (mut reader, writer) = std::io::pipe()?;
    let handle = ObjectPath::try_from("/org/freedesktop/portal/desktop/request/example/r1")?;
    let reply = bus.call_method(
        Some("org.freedesktop.impl.portal.desktop.vaultd"),
        "/org/freedesktop/portal/desktop",
        Some("org.freedesktop.impl.portal.Secret"),
        "RetrieveSecret",
        &(
            handle,
            app,
            Fd::from(writer.as_fd()),
            HashMap::<&str, Value<'_>>::new(),
        ),
    )?;
    drop(writer);
    let (response, _): (u32, HashMap<String, OwnedValue>) = reply.body().deserialize()?;
    if response != 0 {
        eprintln!("secret: the portal request ended with {response}");
        return Ok(ExitCode::from(2));
    }
    let mut key = Vec::new();
    reader.read_to_end(&mut key)?;
    println!("{}", hex(&key));
    Ok(ExitCode::SUCCESS)
}

fn hex(key: &[u8]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn own_key() -> Result<ExitCode, Failure> {
    let bus = Connection::session()?;
    let (mut reader, writer) = std::io::pipe()?;
    let token = format!("t{}", std::process::id());
    let unique = bus
        .unique_name()
        .ok_or("the bus gave this client no name")?;
    let sender = unique.trim_start_matches(':').replace('.', "_");
    let handle = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
    let rule = MatchRule::builder()
        .msg_type(message::Type::Signal)
        .interface("org.freedesktop.portal.Request")?
        .member("Response")?
        .path(handle.as_str())?
        .build();
    let mut signals = MessageIterator::for_match_rule(rule, &bus, None)?;
    bus.call_method(
        Some("org.freedesktop.portal.Desktop"),
        "/org/freedesktop/portal/desktop",
        Some("org.freedesktop.portal.Secret"),
        "RetrieveSecret",
        &(
            Fd::from(writer.as_fd()),
            HashMap::from([("handle_token", Value::from(token.as_str()))]),
        ),
    )?;
    drop(writer);
    let response = signals.next().ok_or("the bus went away")??;
    let (response, _): (u32, HashMap<String, OwnedValue>) = response.body().deserialize()?;
    if response != 0 {
        eprintln!("secret: the portal request ended with {response}");
        return Ok(ExitCode::from(2));
    }
    let mut key = Vec::new();
    reader.read_to_end(&mut key)?;
    println!("{}", hex(&key));
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((command, rest)) if command == "store" && !rest.is_empty() => {
            store(&rest[0], &rest[1..])
        }
        Some((command, rest)) if command == "lookup" => lookup(rest),
        Some((command, [app])) if command == "portal" => portal(app),
        Some((command, [])) if command == "own-key" => own_key(),
        _ => {
            eprintln!(
                "usage: secret store LABEL KEY=VALUE... | secret lookup KEY=VALUE... | \
                 secret portal APP | secret own-key"
            );
            return ExitCode::from(64);
        }
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("secret: {err}");
            ExitCode::FAILURE
        }
    }
}
