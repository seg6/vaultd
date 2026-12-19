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

mod codec;
mod folders;
mod handles;
mod read;
mod write;

use codec::Kind;
use std::collections::{BTreeSet, HashMap};
use vaultd_proto::{Attrs, Call, Id, ItemRevision, Secret};
use zbus::message::Message;
use zbus::zvariant::DynamicType;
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

/// The longest application name that is kept.
const MAX_APP: usize = 255;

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
    handle: i32,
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
        handle: i32,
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
        target: ItemRevision,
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

fn shortened(app: &str) -> String {
    app.chars().take(MAX_APP).collect()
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

    pub(super) fn on_kwallet(&mut self, rq: &Request<'_>, member: &str) -> Result<(), Fault> {
        type Entry = (i32, String, String, String);
        match member {
            "isEnabled" => self.reply(rq.msg, &(true,)),
            "networkWallet" | "localWallet" => self.reply(rq.msg, &(DEFAULT_WALLET,)),
            "wallets" => self.reply(rq.msg, &(self.wallets()?,)),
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
                let folders = self.folders(rq.sender, handle)?;
                self.reply(rq.msg, &(folders,));
            }
            "hasFolder" => {
                let (handle, folder, _app): (i32, String, String) = args(rq.msg)?;
                let has = self
                    .held(rq.sender, handle)
                    .map(|place| self.has_folder(rq.sender, place.collection, &folder))
                    .transpose()?
                    .unwrap_or(false);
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
                let keys = self.keys(rq.sender, handle, &folder)?;
                self.reply(rq.msg, &(keys,));
            }
            "hasEntry" => {
                let (handle, folder, key, _app): Entry = args(rq.msg)?;
                let has = self
                    .held(rq.sender, handle)
                    .map(|place| self.entry(rq.sender, place.collection, &folder, &key))
                    .transpose()?
                    .flatten()
                    .is_some();
                self.reply(rq.msg, &(has,));
            }
            "entryType" => {
                let (handle, folder, key, _app): Entry = args(rq.msg)?;
                let kind = self.entry_type(rq.sender, handle, &folder, &key)?;
                self.reply(rq.msg, &(kind,));
            }
            "folderDoesNotExist" => {
                let (wallet, folder): (String, String) = args(rq.msg)?;
                let exists = match self.wallet(&wallet)? {
                    Some(info) => !self
                        .find(rq.sender, info.id, &[(FOLDER_ATTR, &folder)])?
                        .is_empty(),
                    None => false,
                };
                self.reply(rq.msg, &(!exists,));
            }
            "keyDoesNotExist" => {
                let (wallet, folder, key): (String, String, String) = args(rq.msg)?;
                let exists = match self.wallet(&wallet)? {
                    Some(info) => self.entry(rq.sender, info.id, &folder, &key)?.is_some(),
                    None => false,
                };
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
            Waiting::Read {
                msg,
                handle,
                item,
                how,
            } => {
                if !granted || self.held(owner, handle).is_none() {
                    return self.read_reply(&msg, how, None);
                }
                match self.value(owner, &item, how) {
                    Ok(value) => self.read_reply(&msg, how, value),
                    Err(fault) => self.fail(&msg, &fault),
                }
            }
            Waiting::Write { msg, write, place } => {
                if granted
                    && self.held(owner, place.handle).is_some()
                    && let Ok(exists) = self.has_folder(owner, place.collection, &place.folder)
                    && self.perform(owner, write).is_ok()
                {
                    self.changed(&msg, &place, !exists);
                } else {
                    self.reply(&msg, &(-1,));
                }
            }
            Waiting::Remove { msg, target, place } => {
                if granted
                    && self.held(owner, place.handle).is_some()
                    && self.ask(owner, Call::DeleteIfCurrent(target)).is_ok()
                {
                    self.removed(&msg, &place);
                } else {
                    self.reply(&msg, &(-1,));
                }
            }
        }
    }
}
