//! Reading what another keyring holds, as one of its clients.
//!
//! Every desktop keyring answers the Secret Service, so that is how its
//! contents are read: the collections it lists, each item's label,
//! attributes and times, and each secret through a session of the kind the
//! keyring offers. Nothing is written to the keyring that is read.
//!
//! What was read becomes a [`Backup`], which the core takes in one piece.
//! Items get ids worked out from what they are, so reading the same keyring
//! a second time adds only what is new in it.

use std::collections::{BTreeMap, HashMap};

use sha2::{Digest, Sha256};
use vaultd_proto::{
    Attrs, BACKUP_FORMAT, Backup, BackupCollection, BackupItem, Id, MetadataMode, Protection,
    Secret, item_misfit,
};
use zbus::blocking::{Connection, MessageIterator};
use zbus::zvariant::{DynamicType, OwnedObjectPath, OwnedValue, Value};
use zbus::{MatchRule, message};

use crate::bus::NAME;
use crate::dh;

const ROOT: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";

const DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// The collection gnome-keyring and others keep in memory for one login.
/// What is in it was never meant to outlive the session.
const TRANSIENT: &str = "/org/freedesktop/secrets/collection/session";

/// The longest label a collection is given here. A keyring that allows
/// longer ones has it cut.
const MAX_COLLECTION_LABEL: usize = 256;

type Wire = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// The process that answers the Secret Service on a bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub pid: Option<u32>,
    /// The program it runs, when that could be read.
    pub program: Option<String>,
}

impl Provider {
    /// A name to call it by.
    pub fn name(&self) -> String {
        let program = self
            .program
            .as_deref()
            .and_then(|path| path.rsplit('/').next())
            .unwrap_or("a keyring");
        match self.pid {
            Some(pid) => format!("{program} (pid {pid})"),
            None => program.to_owned(),
        }
    }

    /// Whether it is this very service: there is nothing to bring over
    /// from the store into itself.
    pub fn ours(&self) -> bool {
        self.program
            .as_deref()
            .and_then(|path| path.rsplit('/').next())
            .is_some_and(|file| file.split(' ').next() == Some("vault-session"))
    }
}

/// Something that could not be read or cannot be stored, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    /// Its label where that was readable, its object path where not.
    pub what: String,
    /// The collection it is in.
    pub collection: String,
    pub why: String,
}

pub struct SourceItem {
    pub label: String,
    pub attrs: Attrs,
    pub secret: Secret,
    pub content_type: String,
    /// Seconds since 1970. Zero where the keyring does not say.
    pub created: i64,
    pub modified: i64,
}

pub struct SourceCollection {
    pub path: String,
    pub label: String,
    /// Whether the keyring's `default` alias names it.
    pub default: bool,
    pub created: i64,
    pub modified: i64,
    pub items: Vec<SourceItem>,
}

/// Everything a keyring gave up.
pub struct Source {
    pub provider: Provider,
    pub collections: Vec<SourceCollection>,
    pub unread: Vec<Unread>,
}

/// What the reader is doing while the user may have to act: the keyring
/// shows windows of its own to unlock what is locked.
pub enum Progress<'a> {
    /// A collection is locked and the keyring was asked to unlock it.
    Unlocking(&'a str),
    /// Some items of a collection are locked on their own.
    UnlockingItems(&'a str, usize),
}

struct Reader<'a> {
    owner: &'a str,
    bus: &'a Connection,
    session: OwnedObjectPath,
    /// The key of an encrypted session. `None` when the keyring only
    /// offers to send secrets as they are.
    key: Option<dh::Key>,
}

fn explain(err: &zbus::Error) -> String {
    match err {
        zbus::Error::MethodError(name, text, _) => match text.as_deref() {
            Some(text) if !text.is_empty() => format!("{name}: {text}"),
            _ => name.to_string(),
        },
        other => other.to_string(),
    }
}

/// The last part of an object path.
fn last(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn seconds(value: Option<&OwnedValue>) -> i64 {
    value
        .and_then(|value| u64::try_from(value).ok())
        .and_then(|seconds| i64::try_from(seconds).ok())
        .unwrap_or(0)
}

fn text(value: Option<&OwnedValue>) -> Option<String> {
    value.and_then(|value| <&str>::try_from(value).ok().map(str::to_owned))
}

/// The unique name of whoever owns `name` on `bus`.
fn owner_of(bus: &Connection, name: &str) -> Result<Option<String>, String> {
    match bus.call_method(Some(BUS), BUS_PATH, Some(BUS), "GetNameOwner", &(name,)) {
        Ok(reply) => reply
            .body()
            .deserialize::<String>()
            .map(Some)
            .map_err(|e| format!("invalid owner for {name}: {e}")),
        Err(zbus::Error::MethodError(code, _, _))
            if code.as_str() == "org.freedesktop.DBus.Error.NameHasNoOwner" =>
        {
            Ok(None)
        }
        Err(e) => Err(format!(
            "cannot identify the owner of {name}: {}",
            explain(&e)
        )),
    }
}

pub fn holder_of(bus: &Connection, name: &str) -> Result<Option<Provider>, String> {
    Ok(owner_of(bus, name)?.map(|owner| described(bus, &owner)))
}

/// Bind review and import to one unique name on the same connection.
pub struct Binding<'a> {
    bus: &'a Connection,
    unique: Option<String>,
    provider: Option<Provider>,
}

impl<'a> Binding<'a> {
    pub fn inspect(bus: &'a Connection) -> Result<Self, String> {
        let unique = owner_of(bus, NAME)?;
        let provider = unique.as_deref().map(|name| described(bus, name));
        Ok(Self {
            bus,
            unique,
            provider,
        })
    }

    pub fn provider(&self) -> Option<&Provider> {
        self.provider.as_ref()
    }

    pub fn verify(&self) -> Result<(), String> {
        if owner_of(self.bus, NAME)? != self.unique {
            return Err("the Secret Service provider changed. Review the import again.".into());
        }
        Ok(())
    }

    pub fn read(&self, progress: &mut dyn FnMut(Progress<'_>)) -> Result<Source, String> {
        self.verify()?;
        let owner = self.unique.as_deref().ok_or("no keyring to import")?;
        let source = read_from(self.bus, owner, progress)?;
        self.verify()?;
        Ok(source)
    }
}

fn described(bus: &Connection, owner: &str) -> Provider {
    let pid = bus
        .call_method(
            Some(BUS),
            BUS_PATH,
            Some(BUS),
            "GetConnectionUnixProcessID",
            &(owner,),
        )
        .ok()
        .and_then(|reply| reply.body().deserialize::<u32>().ok());
    let program = pid
        .and_then(|pid| std::fs::read_link(format!("/proc/{pid}/exe")).ok())
        .map(|path| path.to_string_lossy().into_owned());
    Provider { pid, program }
}

impl<'a> Reader<'a> {
    fn call<B>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> zbus::Result<zbus::Message>
    where
        B: serde::Serialize + DynamicType,
    {
        self.bus
            .call_method(Some(self.owner), path, Some(interface), method, body)
    }

    /// Opens a session, encrypted where the keyring can.
    fn open(bus: &'a Connection, owner: &'a str) -> Result<Reader<'a>, String> {
        let open =
            |algorithm: &str, input: Value<'_>| -> zbus::Result<(OwnedValue, OwnedObjectPath)> {
                bus.call_method(
                    Some(owner),
                    ROOT,
                    Some(SERVICE),
                    "OpenSession",
                    &(algorithm, input),
                )?
                .body()
                .deserialize()
            };
        let pair = dh::Keypair::generate();
        let encrypted =
            open(DH, Value::from(pair.public().to_vec())).and_then(|(theirs, session)| {
                let theirs = Vec::<u8>::try_from(theirs).map_err(zbus::Error::from)?;
                let key = pair.agree(&theirs).ok_or_else(|| {
                    zbus::Error::Failure("the keyring sent an invalid public key".into())
                })?;
                Ok((session, key))
            });
        match encrypted {
            Ok((session, key)) => Ok(Reader {
                owner,
                bus,
                session,
                key: Some(key),
            }),
            Err(first) => match open("plain", Value::from("")) {
                Ok((_, session)) => Ok(Reader {
                    owner,
                    bus,
                    session,
                    key: None,
                }),
                Err(_) => Err(format!(
                    "cannot open a session with the keyring: {}",
                    explain(&first)
                )),
            },
        }
    }

    fn property<T>(&self, path: &str, interface: &str, name: &str) -> Result<T, String>
    where
        T: TryFrom<OwnedValue>,
    {
        let reply = self
            .call(path, PROPERTIES, "Get", &(interface, name))
            .map_err(|err| explain(&err))?;
        let value: OwnedValue = reply
            .body()
            .deserialize()
            .map_err(|err| format!("{name}: {err}"))?;
        T::try_from(value).map_err(|_| format!("{name} has the wrong type"))
    }

    fn properties(
        &self,
        path: &str,
        interface: &str,
    ) -> Result<HashMap<String, OwnedValue>, String> {
        self.call(path, PROPERTIES, "GetAll", &(interface,))
            .map_err(|err| explain(&err))?
            .body()
            .deserialize()
            .map_err(|err| err.to_string())
    }

    /// Asks the keyring to unlock objects and sees its prompt through.
    /// What is still locked afterwards says so when it is read.
    fn unlock(&self, objects: &[OwnedObjectPath]) -> Result<(), String> {
        let reply = self
            .call(ROOT, SERVICE, "Unlock", &(objects,))
            .map_err(|err| explain(&err))?;
        let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
            reply.body().deserialize().map_err(|err| err.to_string())?;
        if prompt.as_str() == "/" {
            return Ok(());
        }
        let rule = MatchRule::builder()
            .msg_type(message::Type::Signal)
            .sender(self.owner)
            .and_then(|rule| rule.interface(PROMPT))
            .and_then(|rule| rule.member("Completed"))
            .and_then(|rule| rule.path(prompt.as_str()))
            .map_err(|err| err.to_string())?
            .build();
        // Listening before the prompt starts: a keyring with nothing to
        // ask completes at once.
        let mut completed = MessageIterator::for_match_rule(rule, self.bus, Some(8))
            .map_err(|err| err.to_string())?;
        self.call(prompt.as_str(), PROMPT, "Prompt", &("",))
            .map_err(|err| explain(&err))?;
        let signal = completed
            .next()
            .ok_or("the message bus connection closed")?
            .map_err(|err| err.to_string())?;
        let (dismissed, _): (bool, OwnedValue) =
            signal.body().deserialize().map_err(|err| err.to_string())?;
        if dismissed {
            return Err("the unlock prompt was dismissed".into());
        }
        Ok(())
    }

    fn secret(&self, path: &str) -> Result<(Secret, String), String> {
        let reply = self
            .call(path, ITEM, "GetSecret", &(&self.session,))
            .map_err(|err| explain(&err))?;
        let ((_, parameters, value, content_type),): (Wire,) = reply
            .body()
            .deserialize()
            .map_err(|err| format!("cannot parse the keyring's reply: {err}"))?;
        let secret = match &self.key {
            Some(key) => {
                let plain = key
                    .open(&parameters, &value)
                    .ok_or("cannot decrypt the secret")?;
                Secret::new(plain.to_vec())
            }
            None => Secret::new(value),
        };
        let content_type = if content_type.is_empty() {
            "text/plain".to_owned()
        } else {
            content_type
        };
        Ok((secret, content_type))
    }

    fn item(&self, path: &str) -> Result<SourceItem, (Option<String>, String)> {
        let about = self.properties(path, ITEM).map_err(|why| (None, why))?;
        let label = text(about.get("Label")).unwrap_or_default();
        let attrs: Attrs = about
            .get("Attributes")
            .and_then(|value| HashMap::<String, String>::try_from(value.try_clone().ok()?).ok())
            .map(|attrs| attrs.into_iter().collect())
            .ok_or_else(|| {
                (
                    Some(label.clone()),
                    "cannot read the item's attributes".to_owned(),
                )
            })?;
        let (secret, content_type) = self
            .secret(path)
            .map_err(|why| (Some(label.clone()), why))?;
        Ok(SourceItem {
            label,
            attrs,
            secret,
            content_type,
            created: seconds(about.get("Created")),
            modified: seconds(about.get("Modified")),
        })
    }

    fn collection(
        &self,
        path: &str,
        default: bool,
        unread: &mut Vec<Unread>,
        progress: &mut dyn FnMut(Progress<'_>),
    ) -> Result<SourceCollection, String> {
        let about = self.properties(path, COLLECTION)?;
        let label = text(about.get("Label"))
            .filter(|label| !label.is_empty())
            .unwrap_or_else(|| last(path).to_owned());
        let locked = about
            .get("Locked")
            .and_then(|value| bool::try_from(value).ok())
            .unwrap_or(false);
        if locked {
            progress(Progress::Unlocking(&label));
            let object = OwnedObjectPath::try_from(path).map_err(|err| err.to_string())?;
            self.unlock(&[object])?;
        }

        let paths: Vec<OwnedObjectPath> = self.property(path, COLLECTION, "Items")?;
        let locked: Vec<OwnedObjectPath> = paths
            .iter()
            .filter(|item| {
                self.property::<bool>(item.as_str(), ITEM, "Locked")
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        if !locked.is_empty() {
            progress(Progress::UnlockingItems(&label, locked.len()));
            // Refused or not, each item says for itself below.
            let _ = self.unlock(&locked);
        }

        let mut items = Vec::new();
        for item in &paths {
            match self.item(item.as_str()) {
                Ok(item) => items.push(item),
                Err((known, why)) => unread.push(Unread {
                    what: known
                        .filter(|label| !label.is_empty())
                        .unwrap_or_else(|| item.to_string()),
                    collection: label.clone(),
                    why,
                }),
            }
        }
        Ok(SourceCollection {
            path: path.to_owned(),
            label,
            default,
            created: seconds(about.get("Created")),
            modified: seconds(about.get("Modified")),
            items,
        })
    }
}

/// Reads every collection and item of the keyring on `bus`.
///
/// A collection or item that cannot be read is listed in what comes back
/// and does not stop the rest. Only having no keyring to read, or one
/// that opens no session, is an error.
pub fn read(bus: &Connection, progress: &mut dyn FnMut(Progress<'_>)) -> Result<Source, String> {
    let mut binding = Binding::inspect(bus)?;
    if binding.provider().is_none() {
        let _ = bus.call_method(
            Some(BUS),
            BUS_PATH,
            Some(BUS),
            "StartServiceByName",
            &(NAME, 0u32),
        );
        binding = Binding::inspect(bus)?;
        if binding.provider().is_none() {
            return Err(format!(
                "no keyring is running: no program on this bus provides {NAME}"
            ));
        }
    }
    binding.read(progress)
}

fn read_from(
    bus: &Connection,
    owner: &str,
    progress: &mut dyn FnMut(Progress<'_>),
) -> Result<Source, String> {
    let provider = described(bus, owner);
    if provider.ours() {
        return Err(format!(
            "the keyring on this bus is vaultd itself ({}), there is nothing to import",
            provider.name()
        ));
    }
    let reader = Reader::open(bus, owner)?;
    let paths: Vec<OwnedObjectPath> = reader
        .property(ROOT, SERVICE, "Collections")
        .map_err(|why| format!("cannot list the keyring's collections: {why}"))?;
    let default = reader
        .call(ROOT, SERVICE, "ReadAlias", &("default",))
        .ok()
        .and_then(|reply| reply.body().deserialize::<OwnedObjectPath>().ok())
        .filter(|path| path.as_str() != "/");

    let mut unread = Vec::new();
    let mut collections = Vec::new();
    for path in &paths {
        if path.as_str() == TRANSIENT {
            continue;
        }
        let is_default = default.as_ref() == Some(path);
        match reader.collection(path.as_str(), is_default, &mut unread, progress) {
            Ok(collection) => collections.push(collection),
            Err(why) => unread.push(Unread {
                what: "all items".into(),
                collection: last(path.as_str()).to_owned(),
                why,
            }),
        }
    }
    // Sessions end with the connection; closing is a courtesy.
    let _ = reader.call(
        reader.session.as_str(),
        "org.freedesktop.Secret.Session",
        "Close",
        &(),
    );
    Ok(Source {
        provider,
        collections,
        unread,
    })
}

/// The same for the session bus, or for the bus at `address` when the
/// keyring to read is on another one.
pub fn read_bus(
    address: Option<&str>,
    progress: &mut dyn FnMut(Progress<'_>),
) -> Result<Source, String> {
    let bus = crate::bus::connect(address)
        .map_err(|err| format!("cannot connect to the message bus: {err}"))?;
    read(&bus, progress)
}

/// Hashes fields so that no two different lists of fields give the same
/// bytes.
struct Fields(Sha256);

impl Fields {
    fn new(kind: &str) -> Fields {
        let mut fields = Fields(Sha256::new());
        fields.add(b"vaultd import");
        fields.add(kind.as_bytes());
        fields
    }

    fn add(&mut self, field: &[u8]) {
        self.0.update((field.len() as u64).to_le_bytes());
        self.0.update(field);
    }

    fn id(self) -> Id {
        let digest = self.0.finalize();
        Id::from_slice(&digest[..16]).expect("a SHA-256 digest has 32 bytes")
    }
}

/// The id a collection of another keyring has in the store. A keyring
/// names its collections by where they are, and that stays.
fn collection_id(path: &str) -> Id {
    let mut fields = Fields::new("collection");
    fields.add(path.as_bytes());
    fields.id()
}

/// The id of an item, from everything about it that identifies it but its
/// secret: a program that changes a password keeps the item it is in.
/// `nth` tells apart items that are the same in all of that.
fn item_id(collection: &Id, item: &SourceItem, nth: u32) -> Id {
    let mut fields = Fields::new("item");
    fields.add(collection.as_bytes());
    fields.add(item.label.as_bytes());
    fields.add(&(item.attrs.len() as u64).to_le_bytes());
    for (name, value) in &item.attrs {
        fields.add(name.as_bytes());
        fields.add(value.as_bytes());
    }
    fields.add(&item.created.to_le_bytes());
    fields.add(&nth.to_le_bytes());
    fields.id()
}

fn cut(label: &str, most: usize) -> String {
    if label.len() <= most {
        return label.to_owned();
    }
    let mut end = most;
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    label[..end].to_owned()
}

impl Source {
    pub fn items(&self) -> usize {
        self.collections
            .iter()
            .map(|collection| collection.items.len())
            .sum()
    }

    /// Turns what was read into what the store takes, and lists what the
    /// store would refuse instead of letting it stop the rest.
    ///
    /// The keyring's default collection becomes the store's, `default`:
    /// programs look for their items there. Every other collection keeps
    /// its label and gets an id of its own. `now` stands in for the times
    /// a keyring does not keep.
    pub fn into_backup(self, default: Id, now: i64) -> (Backup, Vec<Unread>) {
        let mut misfits = Vec::new();
        let mut collections = Vec::new();
        for collection in self.collections {
            let id = if collection.default {
                default
            } else {
                collection_id(&collection.path)
            };
            let time = |seconds: i64| if seconds > 0 { seconds } else { now };
            let mut seen: BTreeMap<Id, u32> = BTreeMap::new();
            let mut items = Vec::new();
            for item in collection.items {
                if let Some(why) = item_misfit(
                    &item.label,
                    &item.attrs,
                    &item.content_type,
                    item.secret.expose().len(),
                ) {
                    misfits.push(Unread {
                        what: cut(&item.label, 80),
                        collection: collection.label.clone(),
                        why: why.to_owned(),
                    });
                    continue;
                }
                let nth = seen.entry(item_id(&id, &item, 0)).or_insert(0);
                let item_id = item_id(&id, &item, *nth);
                *nth += 1;
                let created = time(item.created);
                items.push(BackupItem {
                    id: item_id,
                    label: item.label,
                    attrs: item.attrs,
                    secret: item.secret,
                    content_type: item.content_type,
                    created,
                    modified: time(item.modified).max(created),
                    // No program of this store wrote it.
                    owner: None,
                    creator: None,
                    written: None,
                });
            }
            let created = time(collection.created);
            collections.push(BackupCollection {
                id,
                label: cut(&collection.label, MAX_COLLECTION_LABEL),
                aliases: Vec::new(),
                protection: Protection::Login,
                metadata: MetadataMode::Private,
                created,
                modified: time(collection.modified).max(created),
                items,
            });
        }
        let backup = Backup {
            format: BACKUP_FORMAT,
            created: now,
            collections,
            policy: None,
            grants: Vec::new(),
        };
        (backup, misfits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(label: &str, attrs: &[(&str, &str)], secret: &[u8], created: i64) -> SourceItem {
        SourceItem {
            label: label.into(),
            attrs: attrs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            secret: Secret::new(secret.to_vec()),
            content_type: "text/plain".into(),
            created,
            modified: created,
        }
    }

    fn source(items: Vec<SourceItem>) -> Source {
        Source {
            provider: Provider {
                pid: None,
                program: None,
            },
            collections: vec![
                SourceCollection {
                    path: "/org/freedesktop/secrets/collection/login".into(),
                    label: "Login".into(),
                    default: true,
                    created: 0,
                    modified: 0,
                    items,
                },
                SourceCollection {
                    path: "/org/freedesktop/secrets/collection/work".into(),
                    label: "Work".into(),
                    default: false,
                    created: 5,
                    modified: 9,
                    items: vec![item("vpn", &[("host", "vpn")], b"x", 7)],
                },
            ],
            unread: Vec::new(),
        }
    }

    fn ids(backup: &Backup) -> Vec<Vec<Id>> {
        backup
            .collections
            .iter()
            .map(|collection| collection.items.iter().map(|item| item.id).collect())
            .collect()
    }

    #[test]
    fn the_same_keyring_gives_the_same_ids_whatever_the_secrets_are() {
        let store = Id::random();
        let read = |secret: &[u8]| {
            source(vec![
                item("mail", &[("user", "ada")], secret, 100),
                item("mail", &[("user", "bob")], secret, 100),
            ])
            .into_backup(store, 1000)
            .0
        };
        let (first, second) = (read(b"one"), read(b"another"));
        assert_eq!(ids(&first), ids(&second));
        assert_eq!(first.collections[0].id, store);
        assert_ne!(first.collections[1].id, store);
        assert_eq!(first.collections[1].id, second.collections[1].id);

        // Every item has an id of its own, also two that differ in nothing
        // but their secrets.
        let twins = source(vec![
            item("twin", &[("n", "1")], b"a", 100),
            item("twin", &[("n", "1")], b"b", 100),
            item("twin", &[("n", "1")], b"c", 101),
        ])
        .into_backup(store, 1000)
        .0;
        let mut all: Vec<Id> = ids(&twins).concat();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 4);
    }

    #[test]
    fn fields_that_run_into_each_other_do_not_give_the_same_id() {
        let collection = Id::random();
        let a = item("ab", &[("c", "d")], b"", 1);
        let b = item("a", &[("bc", "d")], b"", 1);
        let c = item("ab", &[("c", "d")], b"", 2);
        assert_ne!(item_id(&collection, &a, 0), item_id(&collection, &b, 0));
        assert_ne!(item_id(&collection, &a, 0), item_id(&collection, &c, 0));
        assert_ne!(item_id(&collection, &a, 0), item_id(&collection, &a, 1));
        assert_ne!(item_id(&collection, &a, 0), item_id(&Id::random(), &a, 0));
    }

    #[test]
    fn what_the_store_would_refuse_is_listed_and_the_rest_goes_in() {
        let long = "x".repeat(vaultd_proto::MAX_LABEL + 1);
        let (backup, misfits) = source(vec![
            item("fits", &[], b"s", 0),
            item(&long, &[], b"s", 0),
            item("big", &[], &vec![0u8; vaultd_proto::MAX_SECRET + 1], 0),
        ])
        .into_backup(Id::random(), 1000);
        assert_eq!(backup.collections[0].items.len(), 1);
        let whys: Vec<&str> = misfits.iter().map(|misfit| misfit.why.as_str()).collect();
        assert_eq!(whys, ["the label is too long", "the secret is too large"]);
        assert_eq!(misfits[0].what.len(), 80);
        assert_eq!(misfits[1].collection, "Login");

        // A keyring that keeps no times gets the time of the import.
        let kept = &backup.collections[0];
        assert_eq!((kept.created, kept.modified), (1000, 1000));
        assert_eq!(
            (kept.items[0].created, kept.items[0].modified),
            (1000, 1000)
        );
        let work = &backup.collections[1];
        assert_eq!((work.created, work.modified), (5, 9));
        assert_eq!(work.items[0].created, 7);
    }

    #[test]
    fn this_service_is_told_apart_from_other_keyrings() {
        let ours = |program: &str| {
            Provider {
                pid: Some(1),
                program: Some(program.into()),
            }
            .ours()
        };
        assert!(ours("/usr/bin/vault-session"));
        assert!(ours("/usr/bin/vault-session (deleted)"));
        assert!(!ours("/usr/bin/gnome-keyring-daemon"));
        assert!(!ours("/usr/bin/vault-session-other"));
        assert!(
            !Provider {
                pid: None,
                program: None
            }
            .ours()
        );
    }
}
