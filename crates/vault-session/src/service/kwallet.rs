//! KWallet's own interface, for programs that talk to its daemon and never
//! learned the Secret Service.
//!
//! A wallet is a collection: `kdewallet` is the default one, any other
//! name the collection with that label. An entry is the item KWallet's
//! daemon makes since it became a client of the Secret Service itself:
//! the folder in the attribute `server`, the key in `user`, the kind of
//! entry in `type`, under the schema `org.qt.keychain` and with the label
//! `folder/key`. So an entry stored here is the entry that daemon would
//! have stored, and either finds what the other wrote.
//!
//! As everywhere in this service, the caller is the process the bus says
//! it is. The application name a program passes is its own word and is
//! only ever handed back to programs that ask who has a wallet open.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use vaultd_proto::{
    Access, Attrs, ById, Call, CollectionInfo, CollectionRef, ConsentWhat, CreateCollection,
    CreateItem, Id, ItemRef, Lifetime, ListItems, MAX_ATTR_VALUE, MAX_LABEL, MAX_SECRET,
    MetadataMode, Ops, Reply, RequestAccess, Search, Secret, UpdateItem,
};
use zbus::message::Message;
use zbus::zvariant::{DynamicType, Value};
use zeroize::Zeroize;

use super::{Job, MAX_BATCH, Request, SCHEMA_ATTR, Service, Write, args, consent_refused};
use crate::fault::Fault;
use crate::paths;

pub const INTERFACE: &str = "org.kde.KWallet";

/// The wallet KWallet's programs are given when they ask which to use.
const DEFAULT_WALLET: &str = "kdewallet";

/// The attributes KWallet's daemon keeps an entry's folder, key and kind
/// in, and the schema it stores them under.
const FOLDER_ATTR: &str = "server";
const KEY_ATTR: &str = "user";
const KIND_ATTR: &str = "type";
const SCHEMA: &str = "org.qt.keychain";
/// What it says every secret is, base64 and JSON included.
const CONTENT_TYPE: &str = "text/plain";

/// Wallets one client may have open at a time.
const MAX_HANDLES: usize = 64;
/// Folders one client may have made that hold nothing yet.
const MAX_EMPTY_FOLDERS: usize = 256;
/// The longest application name that is kept.
const MAX_APP: usize = 255;

/// What kind of entry a program stores, in KWallet's numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Password,
    Stream,
    Map,
}

impl Kind {
    fn from_number(number: i32) -> Option<Kind> {
        match number {
            1 => Some(Kind::Password),
            2 => Some(Kind::Stream),
            3 => Some(Kind::Map),
            _ => None,
        }
    }

    fn number(self) -> i32 {
        match self {
            Kind::Password => 1,
            Kind::Stream => 2,
            Kind::Map => 3,
        }
    }

    /// The word KWallet's daemon writes into the `type` attribute.
    fn stored(self) -> &'static str {
        match self {
            Kind::Password => "plaintext",
            Kind::Stream => "base64",
            Kind::Map => "map",
        }
    }
}

/// How an item holds its entry, going by its `type` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stored {
    /// Text as it is. Also what an item without the attribute is taken
    /// for, which is every item some other program stored.
    Plain,
    /// Bytes in base64.
    Base64,
    /// Bytes as they are: what older versions of the daemon wrote.
    Binary,
    /// A JSON object of strings.
    Map,
}

impl Stored {
    fn of(attrs: &Attrs) -> Stored {
        match attrs.get(KIND_ATTR).map(String::as_str) {
            Some("map") => Stored::Map,
            Some("base64") => Stored::Base64,
            Some("binary") => Stored::Binary,
            _ => Stored::Plain,
        }
    }

    fn kind(self) -> Kind {
        match self {
            Stored::Plain => Kind::Password,
            Stored::Base64 | Stored::Binary => Kind::Stream,
            Stored::Map => Kind::Map,
        }
    }
}

/// Which of the reading calls a value is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Read {
    /// `readPassword`: text, and only of a password.
    Password,
    /// `readEntry`: the bytes of whatever is there.
    Entry,
    /// `readMap`: a map as Qt writes one to a stream, and only of a map.
    Map,
}

/// A wallet a client has open.
struct Handle {
    /// Unique bus name of the client. Nobody else may use the handle.
    owner: String,
    wallet: String,
    collection: Id,
    /// What the client called itself.
    app: String,
}

/// How a client is told that its wallet is open, or is not.
#[derive(Clone)]
pub(super) enum Answer {
    /// In the reply to `open`.
    Call(Message),
    /// With `walletAsyncOpened` for this transaction of `openAsync`.
    Signal(i32),
}

/// Where an entry is, for the signals that follow a change to it.
#[derive(Clone)]
pub(super) struct Place {
    wallet: String,
    collection: Id,
    folder: String,
}

/// A call that is not answered until the user has decided.
pub(super) enum Waiting {
    Open {
        answer: Answer,
        wallet: String,
        app: String,
    },
    Read {
        msg: Message,
        item: Id,
        how: Read,
    },
    Write {
        msg: Message,
        write: Write,
        place: Place,
    },
    Remove {
        msg: Message,
        item: Id,
        place: Place,
    },
}

#[derive(Default)]
pub(super) struct State {
    handles: HashMap<i32, Handle>,
    /// Folders made with `createFolder` that hold nothing yet, by client.
    /// A folder is otherwise only what its entries say, so these last as
    /// long as the client does, as they last as long as KWallet's daemon
    /// runs.
    empty: HashMap<String, BTreeSet<(Id, String)>>,
    /// The last number given to an `openAsync`.
    transactions: i32,
}

fn pairs(attrs: &[(&str, &str)]) -> Attrs {
    attrs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// The label KWallet's daemon gives an entry, cut to what the vault takes.
fn label(folder: &str, key: &str) -> String {
    let mut label = format!("{folder}/{key}");
    let mut end = label.len().min(MAX_LABEL);
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    label.truncate(end);
    label
}

fn shortened(app: &str) -> String {
    app.chars().take(MAX_APP).collect()
}

// --- how values are kept -----------------------------------------------------

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let bits = u32::from(group[0]) << 16 | u32::from(group[1]) << 8 | u32::from(group[2]);
        for (place, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if place <= chunk.len() {
                out.push(BASE64[(bits >> shift) as usize & 63]);
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// Reads base64 the way Qt does: what is not part of it is passed over,
/// and it ends at the padding.
fn from_base64(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut count) = (0u32, 0u32);
    for byte in text {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// One string from a `QDataStream`: its length in bytes, then UTF-16 with
/// the high byte first. A length of all ones is Qt's null string.
fn stream_string(bytes: &mut &[u8]) -> Option<String> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    let length = u32::from_be_bytes(*length);
    *bytes = rest;
    if length == u32::MAX {
        return Some(String::new());
    }
    let length = usize::try_from(length).ok()?;
    if length % 2 != 0 || length > bytes.len() {
        return None;
    }
    let (text, rest) = bytes.split_at(length);
    *bytes = rest;
    let (pairs, _) = text.as_chunks::<2>();
    let units = pairs.iter().map(|pair| u16::from_be_bytes(*pair));
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

/// The map a program passes to `writeMap`: a `QMap<QString, QString>` as
/// Qt writes it to a `QDataStream`, which is a count and then each key
/// and value.
fn map_from_stream(mut bytes: &[u8]) -> Option<BTreeMap<String, String>> {
    let (count, rest) = bytes.split_first_chunk::<4>()?;
    let count = u32::from_be_bytes(*count);
    bytes = rest;
    let mut map = BTreeMap::new();
    for _ in 0..count {
        // Runs out of bytes long before a made-up count is reached.
        let key = stream_string(&mut bytes)?;
        let value = stream_string(&mut bytes)?;
        map.insert(key, value);
    }
    Some(map)
}

fn map_to_stream(map: &BTreeMap<String, String>) -> Vec<u8> {
    fn string(out: &mut Vec<u8>, text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        out.extend(((units.len() * 2) as u32).to_be_bytes());
        for unit in units {
            out.extend(unit.to_be_bytes());
        }
    }
    let mut out = Vec::new();
    out.extend((map.len() as u32).to_be_bytes());
    for (key, value) in map {
        string(&mut out, key);
        string(&mut out, value);
    }
    out
}

/// The map in an item's secret: a JSON object. What is not a string in it
/// reads as an empty one, as it does to KWallet's daemon.
fn map_from_json(json: &[u8]) -> BTreeMap<String, String> {
    let object: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(json).unwrap_or_default();
    object
        .into_iter()
        .map(|(key, value)| match value {
            serde_json::Value::String(value) => (key, value),
            _ => (key, String::new()),
        })
        .collect()
}

/// What an item's secret is for a value a program wrote. `None` for a map
/// that is not one.
fn to_stored(kind: Kind, value: &[u8]) -> Option<Vec<u8>> {
    match kind {
        // The daemon reads a password as text and writes that text.
        Kind::Password => Some(String::from_utf8_lossy(value).into_owned().into_bytes()),
        Kind::Stream => Some(base64(value)),
        Kind::Map => serde_json::to_vec(&map_from_stream(value)?).ok(),
    }
}

/// What a reading call hands back for an item's secret. `None` where the
/// entry is not of the kind the call reads.
fn from_stored(stored: Stored, how: Read, secret: &[u8]) -> Option<Vec<u8>> {
    match (how, stored) {
        (Read::Password | Read::Entry, Stored::Plain) | (Read::Entry, Stored::Binary) => {
            Some(secret.to_vec())
        }
        (Read::Entry, Stored::Base64) => Some(from_base64(secret)),
        (Read::Entry | Read::Map, Stored::Map) => Some(map_to_stream(&map_from_json(secret))),
        _ => None,
    }
}

/// Whether `text` fits a pattern in which `*` stands for anything and `?`
/// for one character, as the old list calls took their keys.
fn fits(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if let Some((at, from)) = star {
            p = at + 1;
            t = from + 1;
            star = Some((at, from + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

impl Service {
    /// Has this service answer KWallet's interface too.
    pub fn with_kwallet(mut self) -> Service {
        self.kwallet = Some(State::default());
        self
    }

    fn kw(&mut self) -> &mut State {
        self.kwallet.get_or_insert_with(State::default)
    }

    /// KWallet's daemon is one object at two paths, and its signals come
    /// from both.
    fn kw_signal<B>(&self, to: Option<&str>, name: &str, body: &B)
    where
        B: serde::Serialize + DynamicType,
    {
        for path in paths::KWALLET {
            self.signal(to, path, INTERFACE, name, body);
        }
    }

    // --- dispatch ----------------------------------------------------------

    pub(super) fn on_kwallet(&mut self, rq: &Request<'_>, member: &str) -> Result<(), Fault> {
        type Entry = (i32, String, String, String);
        match member {
            "isEnabled" => self.reply(rq.msg, &(true,)),
            "networkWallet" | "localWallet" => self.reply(rq.msg, &(DEFAULT_WALLET,)),
            "wallets" => self.reply(rq.msg, &(self.wallets(),)),
            "open" => {
                let (wallet, _window, app): (String, i64, String) = args(rq.msg)?;
                self.open(rq.sender, wallet, app, Answer::Call(rq.msg.clone()));
            }
            "openAsync" => {
                let (wallet, _window, app, _session): (String, i64, String, bool) = args(rq.msg)?;
                let transaction = self.transaction();
                self.reply(rq.msg, &(transaction,));
                self.open(rq.sender, wallet, app, Answer::Signal(transaction));
            }
            // A wallet in a file of the caller's choosing: there is no
            // such thing here, and nothing is opened.
            "openPath" => {
                let _: (String, i64, String) = args(rq.msg)?;
                self.reply(rq.msg, &(-1,));
            }
            "openPathAsync" => {
                let _: (String, i64, String, bool) = args(rq.msg)?;
                let transaction = self.transaction();
                self.reply(rq.msg, &(transaction,));
                self.wallet_opened(rq.sender, &Answer::Signal(transaction), -1);
            }
            "close" => {
                let code = match args::<(String, bool)>(rq.msg) {
                    Ok((wallet, force)) => self.close_wallet(rq.sender, &wallet, force),
                    Err(_) => {
                        let (handle, _force, _app): (i32, bool, String) = args(rq.msg)?;
                        self.close_handle(rq.sender, handle)
                    }
                };
                self.reply(rq.msg, &(code,));
            }
            "isOpen" => {
                let state = self.kw();
                let open = match args::<(String,)>(rq.msg) {
                    Ok((wallet,)) => state.handles.values().any(|open| open.wallet == wallet),
                    Err(_) => {
                        let (handle,): (i32,) = args(rq.msg)?;
                        state
                            .handles
                            .get(&handle)
                            .is_some_and(|open| open.owner == rq.sender)
                    }
                };
                self.reply(rq.msg, &(open,));
            }
            "users" => {
                let (wallet,): (String,) = args(rq.msg)?;
                let apps: BTreeSet<String> = self
                    .kw()
                    .handles
                    .values()
                    .filter(|open| open.wallet == wallet)
                    .map(|open| open.app.clone())
                    .collect();
                let apps: Vec<String> = apps.into_iter().collect();
                self.reply(rq.msg, &(apps,));
            }
            "disconnectApplication" => {
                let (wallet, app): (String, String) = args(rq.msg)?;
                // A program closes what it opened itself, under whatever
                // name; what others have open is theirs.
                let own = self.handles_of(rq.sender, |open| {
                    open.wallet == wallet && open.app == shortened(&app)
                });
                let found = !own.is_empty();
                self.drop_handles(own, true);
                self.reply(rq.msg, &(found,));
            }
            "closeAllWallets" => {
                let _: () = args(rq.msg)?;
                // Closing every wallet for everyone is what locking the
                // store is, which any program may ask for.
                if self.ask(rq.sender, Call::Lock).is_ok() {
                    self.kwallet_locked();
                }
                self.reply(rq.msg, &());
            }
            // Nothing is kept back from the disk, so there is nothing to
            // write out.
            "sync" => {
                let _: (i32, String) = args(rq.msg)?;
                self.reply(rq.msg, &());
            }
            // A collection is removed with `vaultctl`, by someone who
            // knows the password.
            "deleteWallet" => {
                let _: (String,) = args(rq.msg)?;
                self.reply(rq.msg, &(-1,));
            }
            // KWallet would show a window of its own for this. The store's
            // password is changed with `vaultctl`.
            "changePassword" => {
                let _: (String, i64, String) = args(rq.msg)?;
                self.reply(rq.msg, &());
            }
            // How KWallet's PAM module opens a wallet at login. The store
            // has a module of its own, and is not opened by a hash handed
            // over the bus.
            "pamOpen" => {
                let (_wallet, mut hash, _timeout): (String, Vec<u8>, i32) = args(rq.msg)?;
                hash.zeroize();
                self.reply(rq.msg, &());
            }
            "reconfigure" => self.reply(rq.msg, &()),

            "folderList" => {
                let (handle, _app): (i32, String) = args(rq.msg)?;
                let folders = self.folders(rq.sender, handle);
                self.reply(rq.msg, &(folders,));
            }
            "hasFolder" => {
                let (handle, folder, _app): (i32, String, String) = args(rq.msg)?;
                let has = self
                    .held(rq.sender, handle)
                    .is_some_and(|place| self.has_folder(rq.sender, place.collection, &folder));
                self.reply(rq.msg, &(has,));
            }
            "createFolder" => {
                let (handle, folder, _app): (i32, String, String) = args(rq.msg)?;
                let made = self.create_folder(rq.sender, handle, folder);
                self.reply(rq.msg, &(made,));
            }
            "removeFolder" => {
                let (handle, folder, _app): (i32, String, String) = args(rq.msg)?;
                let removed = self.remove_folder(rq.sender, handle, &folder);
                self.reply(rq.msg, &(removed,));
            }
            "entryList" => {
                let (handle, folder, _app): (i32, String, String) = args(rq.msg)?;
                let keys = self.keys(rq.sender, handle, &folder);
                self.reply(rq.msg, &(keys,));
            }
            "hasEntry" => {
                let (handle, folder, key, _app): Entry = args(rq.msg)?;
                let has = self
                    .held(rq.sender, handle)
                    .and_then(|place| self.entry(rq.sender, place.collection, &folder, &key))
                    .is_some();
                self.reply(rq.msg, &(has,));
            }
            "entryType" => {
                let (handle, folder, key, _app): Entry = args(rq.msg)?;
                let kind = self.entry_type(rq.sender, handle, &folder, &key);
                self.reply(rq.msg, &(kind,));
            }
            "folderDoesNotExist" => {
                let (wallet, folder): (String, String) = args(rq.msg)?;
                let exists = self.wallet(&wallet).is_some_and(|info| {
                    !self
                        .find(rq.sender, info.id, &[(FOLDER_ATTR, &folder)])
                        .is_empty()
                });
                self.reply(rq.msg, &(!exists,));
            }
            "keyDoesNotExist" => {
                let (wallet, folder, key): (String, String, String) = args(rq.msg)?;
                let exists = self
                    .wallet(&wallet)
                    .and_then(|info| self.entry(rq.sender, info.id, &folder, &key))
                    .is_some();
                self.reply(rq.msg, &(!exists,));
            }

            "readPassword" => self.read_entry(rq, Read::Password)?,
            "readEntry" => self.read_entry(rq, Read::Entry)?,
            "readMap" => self.read_entry(rq, Read::Map)?,
            "passwordList" => self.read_all(rq, Read::Password, false)?,
            "entriesList" => self.read_all(rq, Read::Entry, false)?,
            "mapList" => self.read_all(rq, Read::Map, false)?,
            "readPasswordList" => self.read_all(rq, Read::Password, true)?,
            "readEntryList" => self.read_all(rq, Read::Entry, true)?,
            "readMapList" => self.read_all(rq, Read::Map, true)?,

            "writePassword" => {
                let (handle, folder, key, value, _app): (i32, String, String, String, String) =
                    args(rq.msg)?;
                let value = Secret::new(value.into_bytes());
                self.write_entry(rq, handle, folder, key, &value, Some(Kind::Password));
            }
            "writeMap" => {
                let (handle, folder, key, value, _app): (i32, String, String, Vec<u8>, String) =
                    args(rq.msg)?;
                let value = Secret::new(value);
                self.write_entry(rq, handle, folder, key, &value, Some(Kind::Map));
            }
            "writeEntry" => {
                type Typed = (i32, String, String, Vec<u8>, i32, String);
                let (handle, folder, key, value, kind) = match args::<Typed>(rq.msg) {
                    Ok((handle, folder, key, value, kind, _app)) => {
                        (handle, folder, key, value, Kind::from_number(kind))
                    }
                    Err(_) => {
                        let (handle, folder, key, value, _app): (
                            i32,
                            String,
                            String,
                            Vec<u8>,
                            String,
                        ) = args(rq.msg)?;
                        (handle, folder, key, value, Some(Kind::Stream))
                    }
                };
                let value = Secret::new(value);
                self.write_entry(rq, handle, folder, key, &value, kind);
            }
            "renameEntry" => {
                let (handle, folder, old, new, _app): (i32, String, String, String, String) =
                    args(rq.msg)?;
                self.rename_entry(rq, handle, folder, &old, &new);
            }
            "removeEntry" => {
                let (handle, folder, key, _app): Entry = args(rq.msg)?;
                self.remove_entry(rq, handle, folder, &key);
            }
            _ => return Err(Fault::UnknownMethod),
        }
        Ok(())
    }

    // --- wallets -----------------------------------------------------------

    /// The wallets there are: the default collection under KWallet's name
    /// for it, the others under their labels.
    fn wallets(&self) -> Vec<String> {
        let all = self.collections().unwrap_or_default();
        let default = |info: &&CollectionInfo| info.aliases.iter().any(|a| a == "default");
        let mut names = Vec::new();
        if all.iter().any(|info| default(&info)) {
            names.push(DEFAULT_WALLET.to_owned());
        }
        for info in all.iter().filter(|info| !default(info)) {
            // Labels cannot be read while the store is locked.
            if let Some(label) = info.label.as_ref().filter(|label| !label.is_empty())
                && !names.contains(label)
            {
                names.push(label.clone());
            }
        }
        names
    }

    /// The collection a wallet's name stands for, if there is one.
    fn wallet(&self, name: &str) -> Option<CollectionInfo> {
        let all = self.collections().ok()?;
        if name == DEFAULT_WALLET {
            return all
                .into_iter()
                .find(|info| info.aliases.iter().any(|alias| alias == "default"));
        }
        all.into_iter()
            .find(|info| info.label.as_deref() == Some(name))
    }

    fn transaction(&mut self) -> i32 {
        let state = self.kw();
        state.transactions = state.transactions.checked_add(1).unwrap_or(1);
        state.transactions
    }

    /// Opens a wallet for a client. On a locked store the user is asked
    /// to open it first, and the client hears nothing until that is
    /// decided: a wallet that needs its password is what KWallet's
    /// programs wait for.
    fn open(&mut self, sender: &str, wallet: String, app: String, answer: Answer) {
        if wallet.is_empty() || wallet.len() > MAX_LABEL {
            return self.wallet_opened(sender, &answer, -1);
        }
        let locked = match self.collections() {
            // A store that was never set up has nothing to open.
            Ok(all) if !all.is_empty() => all.iter().any(|info| info.locked),
            _ => return self.wallet_opened(sender, &answer, -1),
        };
        if !locked {
            let handle = self.open_now(sender, &wallet, &app);
            return self.wallet_opened(sender, &answer, handle);
        }
        let job = Job::KWallet(Waiting::Open {
            answer: answer.clone(),
            wallet,
            app,
        });
        match self.enqueue("k", sender, ConsentWhat::Unlock, job) {
            Ok(name) => self.start(&name),
            Err(_) => self.wallet_opened(sender, &answer, -1),
        }
    }

    /// Hands out a handle for a wallet on an open store, making the
    /// collection if the name is new. `-1` when that cannot be done.
    fn open_now(&mut self, sender: &str, wallet: &str, app: &str) -> i32 {
        let info = match self.wallet(wallet) {
            Some(info) => info,
            None if wallet == DEFAULT_WALLET => return -1,
            None => {
                let new = CreateCollection {
                    label: wallet.to_owned(),
                    metadata: MetadataMode::Private,
                    alias: None,
                };
                match self.ask(sender, Call::CreateCollection(new)) {
                    Ok(Reply::Collection(info)) => info,
                    _ => return -1,
                }
            }
        };
        if info.locked {
            return -1;
        }
        let state = self.kw();
        let own = state.handles.values().filter(|open| open.owner == sender);
        if own.count() >= MAX_HANDLES {
            return -1;
        }
        // A number nobody can guess is no protection, a handle only works
        // for the client that got it; it is what KWallet's daemon gives.
        let handle = loop {
            let mut bytes = [0u8; 4];
            vaultd_proto::random_bytes(&mut bytes);
            let handle = i32::from_ne_bytes(bytes) & i32::MAX;
            if !state.handles.contains_key(&handle) {
                break handle;
            }
        };
        state.handles.insert(
            handle,
            Handle {
                owner: sender.to_owned(),
                wallet: wallet.to_owned(),
                collection: info.id,
                app: shortened(app),
            },
        );
        self.kw_signal(None, "walletOpened", &(wallet,));
        handle
    }

    fn wallet_opened(&self, sender: &str, answer: &Answer, handle: i32) {
        match answer {
            Answer::Call(msg) => self.reply(msg, &(handle,)),
            Answer::Signal(transaction) => {
                self.kw_signal(Some(sender), "walletAsyncOpened", &(*transaction, handle));
            }
        }
    }

    /// The wallet a handle stands for, if the caller is the client that
    /// was given it.
    fn held(&mut self, sender: &str, handle: i32) -> Option<Place> {
        self.kw()
            .handles
            .get(&handle)
            .filter(|open| open.owner == sender)
            .map(|open| Place {
                wallet: open.wallet.clone(),
                collection: open.collection,
                folder: String::new(),
            })
    }

    fn handles_of(&mut self, sender: &str, which: impl Fn(&Handle) -> bool) -> Vec<i32> {
        self.kw()
            .handles
            .iter()
            .filter(|(_, open)| open.owner == sender && which(open))
            .map(|(handle, _)| *handle)
            .collect()
    }

    /// Closes handles and says so. `tell` is whether their owners are
    /// still there to be told.
    fn drop_handles(&mut self, handles: Vec<i32>, tell: bool) {
        let state = self.kw();
        let gone: Vec<(i32, Handle)> = handles
            .into_iter()
            .filter_map(|handle| Some((handle, state.handles.remove(&handle)?)))
            .collect();
        if gone.is_empty() {
            return;
        }
        let mut wallets = BTreeSet::new();
        let mut apps = BTreeSet::new();
        for (_, closed) in &gone {
            let left = |same: &dyn Fn(&Handle) -> bool| state.handles.values().any(same);
            if !left(&|open| open.wallet == closed.wallet) {
                wallets.insert(closed.wallet.clone());
            }
            if !left(&|open| {
                open.wallet == closed.wallet && open.owner == closed.owner && open.app == closed.app
            }) {
                apps.insert((closed.wallet.clone(), closed.app.clone()));
            }
        }
        let none_left = state.handles.is_empty();
        if tell {
            for (handle, closed) in &gone {
                // Two signals of one name: the older one carries the
                // handle too.
                self.kw_signal(Some(&closed.owner), "walletClosed", &(*handle,));
                self.kw_signal(Some(&closed.owner), "walletClosedId", &(*handle,));
            }
        }
        for wallet in &wallets {
            self.kw_signal(None, "walletClosed", &(wallet.as_str(),));
        }
        for (wallet, app) in &apps {
            self.kw_signal(
                None,
                "applicationDisconnected",
                &(wallet.as_str(), app.as_str()),
            );
        }
        if none_left {
            self.kw_signal(None, "allWalletsClosed", &());
        }
    }

    /// `close` by name. A program closes its own handles on the wallet;
    /// the answer is whether anyone still has it open, as it is from
    /// KWallet's daemon.
    fn close_wallet(&mut self, sender: &str, wallet: &str, force: bool) -> i32 {
        if force {
            let own = self.handles_of(sender, |open| open.wallet == wallet);
            self.drop_handles(own, true);
        }
        let in_use = self.kw().handles.values().any(|open| open.wallet == wallet);
        i32::from(in_use)
    }

    fn close_handle(&mut self, sender: &str, handle: i32) -> i32 {
        if self.held(sender, handle).is_none() {
            return -1;
        }
        self.drop_handles(vec![handle], true);
        0
    }

    /// A client left the bus: its handles and its empty folders go.
    pub(super) fn kwallet_forget(&mut self, name: &str) {
        if self.kwallet.is_none() {
            return;
        }
        let own = self.handles_of(name, |_| true);
        self.drop_handles(own, false);
        self.kw().empty.remove(name);
    }

    /// The store locked: every wallet is closed for everyone, and clients
    /// open theirs again when they next want something.
    pub(super) fn kwallet_locked(&mut self) {
        if self.kwallet.is_none() {
            return;
        }
        let all = self.kw().handles.keys().copied().collect();
        self.drop_handles(all, true);
    }

    /// The collections there are changed.
    pub(super) fn kwallet_collections(&mut self, created: Option<&Id>) {
        if self.kwallet.is_none() {
            return;
        }
        if let Some(id) = created
            && let Ok(all) = self.collections()
            && let Some(label) = all
                .iter()
                .find(|info| info.id == *id)
                .and_then(|info| info.label.as_ref())
        {
            self.kw_signal(None, "walletCreated", &(label.as_str(),));
        }
        self.kw_signal(None, "walletListDirty", &());
    }

    // --- finding entries ---------------------------------------------------

    /// The items of a collection that carry these attributes, as the
    /// caller may see them. Nothing, where a value is longer than the
    /// vault takes one.
    fn find(&mut self, sender: &str, collection: Id, attrs: &[(&str, &str)]) -> Vec<ItemRef> {
        if attrs.iter().any(|(_, value)| value.len() > MAX_ATTR_VALUE) {
            return Vec::new();
        }
        let search = Search {
            attrs: pairs(attrs),
            collection: Some(CollectionRef::Id(collection)),
        };
        match self.ask(sender, Call::Search(search)) {
            Ok(Reply::Items(items)) => items,
            _ => Vec::new(),
        }
    }

    /// The item behind a folder and key. Where there is more than one,
    /// the one the caller can use already.
    fn entry(&mut self, sender: &str, collection: Id, folder: &str, key: &str) -> Option<ItemRef> {
        let mut found = self.find(
            sender,
            collection,
            &[(FOLDER_ATTR, folder), (KEY_ATTR, key)],
        );
        let at = found
            .iter()
            .position(|item| item.access == Access::Granted)
            .unwrap_or(0);
        (!found.is_empty()).then(|| found.swap_remove(at))
    }

    /// The entries of a collection the caller may see the names of, as
    /// folder, key and item: all of them, or those of one folder. In a
    /// collection that keeps names private those are the caller's own.
    fn named(
        &mut self,
        sender: &str,
        collection: Id,
        folder: Option<&str>,
    ) -> Vec<(String, String, ItemRef)> {
        let items = match folder {
            Some(folder) => self.find(sender, collection, &[(FOLDER_ATTR, folder)]),
            None => {
                let list = ListItems {
                    collection: CollectionRef::Id(collection),
                };
                match self.ask(sender, Call::ListItems(list)) {
                    Ok(Reply::Items(items)) => items,
                    _ => Vec::new(),
                }
            }
        };
        items
            .into_iter()
            .filter_map(|item| {
                let attrs = &item.meta.as_ref()?.attrs;
                let folder = attrs.get(FOLDER_ATTR)?.clone();
                let key = attrs.get(KEY_ATTR)?.clone();
                Some((folder, key, item))
            })
            .collect()
    }

    fn empty_folders(&mut self, sender: &str, collection: Id) -> Vec<String> {
        self.kw()
            .empty
            .get(sender)
            .into_iter()
            .flatten()
            .filter(|(of, _)| *of == collection)
            .map(|(_, folder)| folder.clone())
            .collect()
    }

    fn folders(&mut self, sender: &str, handle: i32) -> Vec<String> {
        let Some(place) = self.held(sender, handle) else {
            return Vec::new();
        };
        let mut folders: BTreeSet<String> = self
            .empty_folders(sender, place.collection)
            .into_iter()
            .collect();
        for (folder, _, _) in self.named(sender, place.collection, None) {
            folders.insert(folder);
        }
        folders.into_iter().collect()
    }

    /// Whether a folder is there. One that holds another program's
    /// entries is, though its name is in no list: an entry is never
    /// hidden from a program that names it.
    fn has_folder(&mut self, sender: &str, collection: Id, folder: &str) -> bool {
        self.empty_folders(sender, collection)
            .iter()
            .any(|known| known == folder)
            || !self
                .find(sender, collection, &[(FOLDER_ATTR, folder)])
                .is_empty()
    }

    fn create_folder(&mut self, sender: &str, handle: i32, folder: String) -> bool {
        let Some(place) = self.held(sender, handle) else {
            return false;
        };
        if folder.len() > MAX_ATTR_VALUE {
            return false;
        }
        if self.has_folder(sender, place.collection, &folder) {
            return true;
        }
        let own = self.kw().empty.entry(sender.to_owned()).or_default();
        if own.len() >= MAX_EMPTY_FOLDERS {
            return false;
        }
        own.insert((place.collection, folder));
        self.kw_signal(None, "folderListUpdated", &(place.wallet.as_str(),));
        true
    }

    /// Removes a folder with the entries the caller may remove without
    /// the user being asked: one question for each entry of a folder is
    /// not a thing to put up. `true` when nothing of the folder is left.
    fn remove_folder(&mut self, sender: &str, handle: i32, folder: &str) -> bool {
        let Some(place) = self.held(sender, handle) else {
            return false;
        };
        let was_empty = self
            .kw()
            .empty
            .get_mut(sender)
            .is_some_and(|own| own.remove(&(place.collection, folder.to_owned())));
        let items = self.find(sender, place.collection, &[(FOLDER_ATTR, folder)]);
        let mut left = false;
        for item in items.iter().take(MAX_BATCH) {
            let removed = item.access == Access::Granted
                && self
                    .ask(sender, Call::DeleteItem(ById { id: item.id }))
                    .is_ok();
            left |= !removed;
        }
        left |= items.len() > MAX_BATCH;
        if was_empty || !items.is_empty() {
            self.kw_signal(None, "folderListUpdated", &(place.wallet.as_str(),));
        }
        (was_empty || !items.is_empty()) && !left
    }

    fn keys(&mut self, sender: &str, handle: i32, folder: &str) -> Vec<String> {
        let Some(place) = self.held(sender, handle) else {
            return Vec::new();
        };
        let keys: BTreeSet<String> = self
            .named(sender, place.collection, Some(folder))
            .into_iter()
            .map(|(_, key, _)| key)
            .collect();
        keys.into_iter().collect()
    }

    /// The kind of an entry in KWallet's numbers; zero when there is none.
    fn entry_type(&mut self, sender: &str, handle: i32, folder: &str, key: &str) -> i32 {
        let Some(place) = self.held(sender, handle) else {
            return 0;
        };
        let Some(item) = self.entry(sender, place.collection, folder, key) else {
            return 0;
        };
        if let Some(meta) = &item.meta {
            return Stored::of(&meta.attrs).kind().number();
        }
        // The attributes are not the caller's to read, but an item can be
        // found by them, and the kind is one of few.
        for (word, kind) in [
            ("map", Kind::Map),
            ("base64", Kind::Stream),
            ("binary", Kind::Stream),
        ] {
            let attrs = [(FOLDER_ATTR, folder), (KEY_ATTR, key), (KIND_ATTR, word)];
            let of_kind = self.find(sender, place.collection, &attrs);
            if of_kind.iter().any(|found| found.id == item.id) {
                return kind.number();
            }
        }
        Kind::Password.number()
    }

    // --- reading -----------------------------------------------------------

    /// One of the three reading calls. Where the caller has no grant for
    /// the entry, the answer waits for the user: these calls have no way
    /// to say "unlock first", and to KWallet's programs an empty answer
    /// means there is no such entry.
    fn read_entry(&mut self, rq: &Request<'_>, how: Read) -> Result<(), Fault> {
        let (handle, folder, key, _app): (i32, String, String, String) = args(rq.msg)?;
        let item = self
            .held(rq.sender, handle)
            .and_then(|place| self.entry(rq.sender, place.collection, &folder, &key));
        match item {
            Some(item) if item.access == Access::Granted => {
                let value = self.value(rq.sender, &item.id, how);
                self.read_reply(rq.msg, how, value);
            }
            Some(item) if item.access == Access::Ask => {
                let what = ConsentWhat::Access(RequestAccess {
                    items: vec![item.id],
                    ops: Ops::READ,
                    lifetime: Lifetime::Persistent,
                });
                let job = Job::KWallet(Waiting::Read {
                    msg: rq.msg.clone(),
                    item: item.id,
                    how,
                });
                match self.enqueue("k", rq.sender, what, job) {
                    Ok(name) => self.start(&name),
                    Err(_) => self.read_reply(rq.msg, how, None),
                }
            }
            _ => self.read_reply(rq.msg, how, None),
        }
        Ok(())
    }

    /// An entry's value for a caller who may read it.
    fn value(&mut self, sender: &str, id: &Id, how: Read) -> Option<Secret> {
        // The kind is among the attributes, which a grant lets the
        // caller see.
        let Ok(Reply::Item(item)) = self.ask(sender, Call::GetItem(ById { id: *id })) else {
            return None;
        };
        let stored = Stored::of(&item.meta?.attrs);
        let Ok(Reply::Secret(reply)) = self.ask(sender, Call::GetSecret(ById { id: *id })) else {
            return None;
        };
        from_stored(stored, how, reply.secret.expose()).map(Secret::new)
    }

    fn read_reply(&self, msg: &Message, how: Read, value: Option<Secret>) {
        let bytes = value.as_ref().map_or(&[][..], Secret::expose);
        match how {
            Read::Password => self.reply(msg, &(&*String::from_utf8_lossy(bytes),)),
            Read::Entry | Read::Map => self.reply(msg, &(bytes,)),
        }
    }

    /// The calls that read a whole folder, and their older forms that
    /// take a pattern for the key. They hand back what the caller may
    /// read without the user being asked.
    fn read_all(&mut self, rq: &Request<'_>, how: Read, pattern: bool) -> Result<(), Fault> {
        let (handle, folder, pattern) = if pattern {
            let (handle, folder, pattern, _app): (i32, String, String, String) = args(rq.msg)?;
            (handle, folder, Some(pattern))
        } else {
            let (handle, folder, _app): (i32, String, String) = args(rq.msg)?;
            (handle, folder, None)
        };
        let mut values: HashMap<String, Value<'_>> = HashMap::new();
        let entries = match self.held(rq.sender, handle) {
            Some(place) => self.named(rq.sender, place.collection, Some(&folder)),
            None => Vec::new(),
        };
        for (_, key, item) in entries {
            if values.len() >= MAX_BATCH {
                break;
            }
            let wanted = item.access == Access::Granted
                && pattern.as_ref().is_none_or(|pattern| fits(pattern, &key));
            if !wanted {
                continue;
            }
            if let Some(value) = self.value(rq.sender, &item.id, how) {
                let value = match how {
                    Read::Password => {
                        Value::from(String::from_utf8_lossy(value.expose()).into_owned())
                    }
                    Read::Entry | Read::Map => Value::from(value.expose().to_vec()),
                };
                values.insert(key, value);
            }
        }
        self.reply(rq.msg, &(values,));
        Ok(())
    }

    // --- changing ----------------------------------------------------------

    /// Where the entries a call is about are, if the handle is the
    /// caller's and the names are ones the vault can keep.
    fn place(&mut self, sender: &str, handle: i32, folder: String, keys: &[&str]) -> Option<Place> {
        let fit =
            folder.len() <= MAX_ATTR_VALUE && keys.iter().all(|key| key.len() <= MAX_ATTR_VALUE);
        let place = self.held(sender, handle).filter(|_| fit)?;
        Some(Place { folder, ..place })
    }

    fn write_entry(
        &mut self,
        rq: &Request<'_>,
        handle: i32,
        folder: String,
        key: String,
        value: &Secret,
        kind: Option<Kind>,
    ) {
        let prepared = kind.and_then(|kind| {
            let place = self.place(rq.sender, handle, folder, &[&key])?;
            let secret = to_stored(kind, value.expose()).map(Secret::new)?;
            (secret.len() <= MAX_SECRET).then_some((kind, place, secret))
        });
        let Some((kind, place, secret)) = prepared else {
            return self.reply(rq.msg, &(-1,));
        };
        // An entry of the caller's own is changed where it is, whatever
        // kind it was. Anything else is stored as KWallet's daemon stores
        // it: over the item with exactly these attributes if there is
        // one, which the user is asked about when it is not the caller's.
        let own = self
            .entry(rq.sender, place.collection, &place.folder, &key)
            .filter(|item| item.access == Access::Granted)
            .and_then(|item| Some((item.id, item.meta?.attrs)));
        let label = label(&place.folder, &key);
        let write = match own {
            Some((id, mut attrs)) => {
                attrs.insert(KIND_ATTR.to_owned(), kind.stored().to_owned());
                Write::Update(UpdateItem {
                    id,
                    label: Some(label),
                    attrs: Some(attrs),
                    secret: Some(secret),
                    content_type: Some(CONTENT_TYPE.to_owned()),
                })
            }
            None => Write::Create(CreateItem {
                collection: CollectionRef::Id(place.collection),
                label,
                attrs: pairs(&[
                    (FOLDER_ATTR, &place.folder),
                    (KEY_ATTR, &key),
                    (KIND_ATTR, kind.stored()),
                    (SCHEMA_ATTR, SCHEMA),
                ]),
                secret,
                content_type: CONTENT_TYPE.to_owned(),
                replace: true,
            }),
        };
        self.change(rq, write, place);
    }

    fn rename_entry(
        &mut self,
        rq: &Request<'_>,
        handle: i32,
        folder: String,
        old: &str,
        new: &str,
    ) {
        let renamed = self
            .place(rq.sender, handle, folder, &[old, new])
            .and_then(|place| {
                let item = self.entry(rq.sender, place.collection, &place.folder, old)?;
                if self
                    .entry(rq.sender, place.collection, &place.folder, new)
                    .is_some()
                {
                    return None;
                }
                // The key is one attribute among those the item has, and
                // only a caller who can see them can change one.
                let mut attrs = item.meta?.attrs;
                attrs.insert(KEY_ATTR.to_owned(), new.to_owned());
                let update = UpdateItem {
                    id: item.id,
                    label: Some(label(&place.folder, new)),
                    attrs: Some(attrs),
                    secret: None,
                    content_type: None,
                };
                Some((Write::Update(update), place))
            });
        match renamed {
            Some((write, place)) => self.change(rq, write, place),
            None => self.reply(rq.msg, &(-1,)),
        }
    }

    /// Makes a change to an entry. Where the vault wants the user's
    /// consent first, the call is answered once the user has decided.
    fn change(&mut self, rq: &Request<'_>, write: Write, place: Place) {
        let new_folder = !self.has_folder(rq.sender, place.collection, &place.folder);
        match self.perform(rq.sender, write.clone()) {
            Ok(_) => self.changed(rq.msg, &place, new_folder),
            Err(err) => {
                let held = consent_refused(&err).and_then(|item| {
                    let what = ConsentWhat::Access(RequestAccess {
                        items: vec![item],
                        ops: Ops {
                            read: false,
                            write: true,
                            delete: false,
                        },
                        lifetime: Lifetime::Persistent,
                    });
                    let job = Job::KWallet(Waiting::Write {
                        msg: rq.msg.clone(),
                        write,
                        place,
                    });
                    self.enqueue("k", rq.sender, what, job).ok()
                });
                match held {
                    Some(name) => self.start(&name),
                    None => self.reply(rq.msg, &(-1,)),
                }
            }
        }
    }

    fn changed(&mut self, msg: &Message, place: &Place, new_folder: bool) {
        self.reply(msg, &(0,));
        // The folder holds something now and needs no remembering.
        for own in self.kw().empty.values_mut() {
            own.remove(&(place.collection, place.folder.clone()));
        }
        if new_folder {
            self.kw_signal(None, "folderListUpdated", &(place.wallet.as_str(),));
        }
        self.kw_signal(
            None,
            "folderUpdated",
            &(place.wallet.as_str(), place.folder.as_str()),
        );
    }

    fn remove_entry(&mut self, rq: &Request<'_>, handle: i32, folder: String, key: &str) {
        let found = self
            .place(rq.sender, handle, folder, &[key])
            .and_then(|place| {
                let item = self.entry(rq.sender, place.collection, &place.folder, key)?;
                Some((item.id, place))
            });
        let Some((item, place)) = found else {
            return self.reply(rq.msg, &(-1,));
        };
        match self.ask(rq.sender, Call::DeleteItem(ById { id: item })) {
            Ok(_) => self.removed(rq.msg, &place),
            Err(err) if consent_refused(&err).is_some() => {
                let what = ConsentWhat::Access(RequestAccess {
                    items: vec![item],
                    ops: Ops {
                        read: false,
                        write: false,
                        delete: true,
                    },
                    lifetime: Lifetime::Once,
                });
                let job = Job::KWallet(Waiting::Remove {
                    msg: rq.msg.clone(),
                    item,
                    place,
                });
                match self.enqueue("k", rq.sender, what, job) {
                    Ok(name) => self.start(&name),
                    Err(_) => self.reply(rq.msg, &(-1,)),
                }
            }
            Err(_) => self.reply(rq.msg, &(-1,)),
        }
    }

    fn removed(&mut self, msg: &Message, place: &Place) {
        self.reply(msg, &(0,));
        // Only the service itself can say whether the folder went with
        // its last entry: other programs' entries count.
        let search = Search {
            attrs: pairs(&[(FOLDER_ATTR, &place.folder)]),
            collection: Some(CollectionRef::Id(place.collection)),
        };
        let left = self.link.call(Call::Search(search), None);
        if matches!(left, Ok(Reply::Items(left)) if left.is_empty()) {
            self.kw_signal(None, "folderListUpdated", &(place.wallet.as_str(),));
        }
        self.kw_signal(
            None,
            "folderUpdated",
            &(place.wallet.as_str(), place.folder.as_str()),
        );
    }

    /// The user decided about a call that was waiting.
    pub(super) fn kwallet_decided(&mut self, owner: &str, waiting: Waiting, granted: bool) {
        match waiting {
            Waiting::Open {
                answer,
                wallet,
                app,
            } => {
                let handle = if granted {
                    self.open_now(owner, &wallet, &app)
                } else {
                    -1
                };
                self.wallet_opened(owner, &answer, handle);
            }
            Waiting::Read { msg, item, how } => {
                let value = granted.then(|| self.value(owner, &item, how)).flatten();
                self.read_reply(&msg, how, value);
            }
            Waiting::Write { msg, write, place } => {
                let new_folder = !self.has_folder(owner, place.collection, &place.folder);
                if granted && self.perform(owner, write).is_ok() {
                    self.changed(&msg, &place, new_folder);
                } else {
                    self.reply(&msg, &(-1,));
                }
            }
            Waiting::Remove { msg, item, place } => {
                if granted && self.ask(owner, Call::DeleteItem(ById { id: item })).is_ok() {
                    self.removed(&msg, &place);
                } else {
                    self.reply(&msg, &(-1,));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn base64_is_the_padded_kind_and_reads_back() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded.as_bytes());
            assert_eq!(from_base64(encoded.as_bytes()), plain.as_bytes());
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xfe]), b"+//+");
        // Line breaks and whatever follows the padding are passed over.
        assert_eq!(from_base64(b"Zm9v\nYmE=\njunk"), b"fooba");
    }

    #[test]
    fn a_map_is_read_from_qts_stream_and_written_back_the_same() {
        // QMap{"a": "b", "é": ""} as QDataStream writes it.
        let stream = [
            0, 0, 0, 2, // two entries
            0, 0, 0, 2, 0, b'a', 0, 0, 0, 2, 0, b'b', // "a" -> "b"
            0, 0, 0, 2, 0, 0xe9, 0, 0, 0, 0, // "é" -> ""
        ];
        let read = map_from_stream(&stream).unwrap();
        assert_eq!(read, map(&[("a", "b"), ("é", "")]));
        assert_eq!(map_to_stream(&read), stream);

        // A null string reads as an empty one.
        let null = [0, 0, 0, 1, 0, 0, 0, 2, 0, b'k', 0xff, 0xff, 0xff, 0xff];
        assert_eq!(map_from_stream(&null).unwrap(), map(&[("k", "")]));
    }

    #[test]
    fn a_stream_that_is_no_map_is_refused() {
        assert_eq!(map_from_stream(&[]), None);
        assert_eq!(map_from_stream(&[0, 0, 0]), None);
        // A count with nothing behind it, and a length past the end.
        assert_eq!(map_from_stream(&[0xff, 0xff, 0xff, 0xfe]), None);
        assert_eq!(map_from_stream(&[0, 0, 0, 1, 0, 0, 1, 0, 0, b'a']), None);
        // Half a character, and half a surrogate pair.
        assert_eq!(map_from_stream(&[0, 0, 0, 1, 0, 0, 0, 1, b'a']), None);
        let lone = [0, 0, 0, 1, 0, 0, 0, 2, 0xd8, 0, 0, 0, 0, 0];
        assert_eq!(map_from_stream(&lone), None);
    }

    #[test]
    fn each_kind_is_kept_the_way_kwallets_daemon_keeps_it() {
        assert_eq!(to_stored(Kind::Password, b"hunter2").unwrap(), b"hunter2");
        assert_eq!(to_stored(Kind::Stream, &[0, 255]).unwrap(), b"AP8=");
        let stream = map_to_stream(&map(&[("user", "ada"), ("quote", "say \"hi\"")]));
        assert_eq!(
            to_stored(Kind::Map, &stream).unwrap(),
            br#"{"quote":"say \"hi\"","user":"ada"}"#
        );
        assert_eq!(to_stored(Kind::Map, b"not a map"), None);
    }

    #[test]
    fn a_reading_call_gets_what_it_reads_and_nothing_of_another_kind() {
        let json = br#"{"user":"ada","n":5}"#;
        let stream = map_to_stream(&map(&[("user", "ada"), ("n", "")]));
        assert_eq!(
            from_stored(Stored::Map, Read::Map, json),
            Some(stream.clone())
        );
        assert_eq!(from_stored(Stored::Map, Read::Entry, json), Some(stream));
        assert_eq!(from_stored(Stored::Map, Read::Password, json), None);

        assert_eq!(
            from_stored(Stored::Base64, Read::Entry, b"AP8="),
            Some(vec![0, 255])
        );
        assert_eq!(
            from_stored(Stored::Binary, Read::Entry, &[0, 255]),
            Some(vec![0, 255])
        );
        assert_eq!(from_stored(Stored::Base64, Read::Password, b"AP8="), None);

        assert_eq!(
            from_stored(Stored::Plain, Read::Password, b"pw"),
            Some(b"pw".to_vec())
        );
        assert_eq!(
            from_stored(Stored::Plain, Read::Entry, b"pw"),
            Some(b"pw".to_vec())
        );
        assert_eq!(from_stored(Stored::Plain, Read::Map, b"pw"), None);
    }

    #[test]
    fn the_kind_is_what_the_type_attribute_says() {
        let of = |word: &str| Stored::of(&pairs(&[(KIND_ATTR, word)]));
        assert_eq!(of("plaintext"), Stored::Plain);
        assert_eq!(of("map"), Stored::Map);
        assert_eq!(of("base64"), Stored::Base64);
        assert_eq!(of("binary"), Stored::Binary);
        // What some other program stored has no such attribute.
        assert_eq!(Stored::of(&Attrs::new()), Stored::Plain);
        for kind in [Kind::Password, Kind::Stream, Kind::Map] {
            assert_eq!(of(kind.stored()).kind(), kind);
            assert_eq!(Kind::from_number(kind.number()), Some(kind));
        }
        assert_eq!(Kind::from_number(0), None);
    }

    #[test]
    fn patterns_take_stars_and_question_marks() {
        assert!(fits("*", ""));
        assert!(fits("*", "anything"));
        assert!(fits("*@*", "ada@example.org"));
        assert!(!fits("*@*", "ada"));
        assert!(fits("a?a", "ada"));
        assert!(!fits("a?a", "adda"));
        assert!(fits("ada", "ada"));
        assert!(!fits("ada", "adam"));
        assert!(fits("a*a*", "abracadabra"));
    }

    #[test]
    fn a_label_is_cut_where_a_character_ends() {
        assert_eq!(label("Passwords", "ada"), "Passwords/ada");
        let long = label(&"é".repeat(MAX_LABEL), "key");
        assert!(long.len() <= MAX_LABEL);
        assert!(long.chars().all(|c| c == 'é'));
    }
}
