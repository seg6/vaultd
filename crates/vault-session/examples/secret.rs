//! A Secret Service client in one file: stores a secret, or looks one up
//! and unlocks it through a prompt if it has to.
//!
//!     secret store LABEL KEY=VALUE...     (the secret is read from stdin)
//!     secret lookup KEY=VALUE...
//! It talks to whatever owns `org.freedesktop.secrets` on the session bus,
//! over an encrypted session, the way libsecret does.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::ExitCode;

use vault_session::dh;
use zbus::blocking::{Connection, MessageIterator};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((command, rest)) if command == "store" && !rest.is_empty() => {
            store(&rest[0], &rest[1..])
        }
        Some((command, rest)) if command == "lookup" => lookup(rest),
        _ => {
            eprintln!("usage: secret store LABEL KEY=VALUE... | secret lookup KEY=VALUE...");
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
