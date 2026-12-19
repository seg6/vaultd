//! Collection and item resolution, reads and writes for Secret Service clients.

use super::{
    GENERIC_TYPE, ITEM, Job, Request, SCHEMA_ATTR, Service, Write, args, consent_refused,
    item_path, none, odd, op, unexpected,
};
use crate::fault::Fault;
use crate::link::LinkError;
use crate::paths;
use crate::paths::Named;
use crate::sessions::Wire;
use std::collections::HashMap;
use vaultd_proto::{
    Access, Attrs, ById, Call, CollectionInfo, CollectionRef, ConsentWhat, CreateItem, ErrorCode,
    Id, ItemRef, Lifetime, Ops, Reply, RequestAccess, Search, UpdateItem,
};
use zbus::message::Message;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

/// The label, attributes and type from the properties given to `CreateItem`.
fn item_properties(mut given: HashMap<String, OwnedValue>) -> Result<(String, Attrs), Fault> {
    let bad = |what: &str| Fault::InvalidArgs(format!("the item's {what} has the wrong type"));
    let label = match given.remove("org.freedesktop.Secret.Item.Label") {
        Some(value) => String::try_from(value).map_err(|_| bad("label"))?,
        None => String::new(),
    };
    let mut attrs: Attrs = match given.remove("org.freedesktop.Secret.Item.Attributes") {
        Some(value) => HashMap::<String, String>::try_from(value)
            .map_err(|_| bad("attributes"))?
            .into_iter()
            .collect(),
        None => Attrs::new(),
    };
    if let Some(value) = given.remove("org.freedesktop.Secret.Item.Type") {
        let kind = String::try_from(value).map_err(|_| bad("type"))?;
        if !kind.is_empty() && kind != GENERIC_TYPE && !attrs.contains_key(SCHEMA_ATTR) {
            attrs.insert(SCHEMA_ATTR.to_owned(), kind);
        }
    }
    Ok((label, attrs))
}

impl Service {
    pub(super) fn collections(&self) -> Result<Vec<CollectionInfo>, Fault> {
        match self.link.call(Call::ListCollections, None) {
            Ok(Reply::Collections(all)) => Ok(all),
            Ok(other) => Err(unexpected(other)),
            // A store that has not been set up yet has no collections.
            Err(LinkError::Refused(body)) if body.code == ErrorCode::Invalid => Ok(Vec::new()),
            Err(err) => Err(err.into()),
        }
    }

    pub(super) fn collection(&self, named: &Named) -> Result<CollectionInfo, Fault> {
        let all = self.collections()?;
        let has = |info: &CollectionInfo, alias: &str| info.aliases.iter().any(|a| a == alias);
        let found = match named {
            Named::Id(id) => all.iter().find(|info| info.id == *id),
            Named::Alias(name) => all.iter().find(|info| has(info, name)).or_else(|| {
                // Clients that hard-code the path of GNOME's login keyring
                // mean the default collection.
                (name == "login")
                    .then(|| all.iter().find(|info| has(info, "default")))
                    .flatten()
            }),
        };
        found.cloned().ok_or(Fault::NoSuchObject)
    }

    /// An item as the calling client may see it.
    pub(super) fn item(&mut self, sender: &str, named: &Named, id: &Id) -> Result<ItemRef, Fault> {
        let item = match self.ask(sender, Call::GetItem(ById { id: *id }))? {
            Reply::Item(item) => item,
            other => return Err(unexpected(other)),
        };
        let collection = match named {
            Named::Id(collection) => *collection,
            Named::Alias(_) => self.collection(named)?.id,
        };
        if collection != item.collection {
            return Err(Fault::NoSuchObject);
        }
        self.told(sender, &item);
        Ok(item)
    }

    pub(super) fn search(
        &mut self,
        sender: &str,
        attrs: Attrs,
        collection: Option<Id>,
    ) -> Result<Vec<ItemRef>, Fault> {
        let search = Search {
            attrs,
            collection: collection.map(CollectionRef::Id),
        };
        match self.ask(sender, Call::Search(search))? {
            Reply::Items(items) => {
                for item in &items {
                    self.told(sender, item);
                }
                Ok(items)
            }
            other => Err(unexpected(other)),
        }
    }

    /// Reads one secret for a client and encodes it for its session.
    pub(super) fn read(
        &mut self,
        sender: &str,
        id: &Id,
        session_path: OwnedObjectPath,
    ) -> Result<Wire, Fault> {
        let reply = match self.ask(sender, Call::GetSecret(ById { id: *id }))? {
            Reply::Secret(reply) => reply,
            other => return Err(unexpected(other)),
        };
        let wire = self.session(sender, &session_path)?.seal(
            session_path.clone(),
            &reply.secret,
            &reply.content_type,
        );
        self.after_read(sender, id);
        Ok(wire)
    }

    /// A grant for one read is used up by it. A client that was told the
    /// item is unlocked hears that it no longer is.
    fn after_read(&mut self, sender: &str, id: &Id) {
        if !self
            .peers
            .get(sender)
            .is_some_and(|peer| peer.unlocked.contains(id))
        {
            return;
        }
        if let Ok(Reply::Item(item)) = self.ask(sender, Call::GetItem(ById { id: *id }))
            && item.access != Access::Granted
        {
            self.told(sender, &item);
            self.locked_changed(Some(sender), item_path(&item).as_str(), ITEM, true);
        }
    }

    pub(super) fn on_collection(
        &mut self,
        rq: &Request<'_>,
        named: &Named,
        member: &str,
    ) -> Result<(), Fault> {
        let info = self.collection(named)?;
        match member {
            "Delete" => Err(Fault::NotSupported(
                "not supported over D-Bus. Use `vaultctl collection delete` to delete a collection.".into(),
            )),
            "SearchItems" => {
                let attrs: Attrs = args(rq.msg)?;
                let found = self.search(rq.sender, attrs, Some(info.id))?;
                let paths: Vec<_> = found.iter().map(item_path).collect();
                self.reply(rq.msg, &(paths,));
                Ok(())
            }
            "CreateItem" => {
                let (properties, secret, replace): (HashMap<String, OwnedValue>, Wire, bool) =
                    args(rq.msg)?;
                let (label, attrs) = item_properties(properties)?;
                let (secret, content_type) = self.decode(rq.sender, secret)?;
                let new = CreateItem {
                    collection: CollectionRef::Id(info.id),
                    label,
                    attrs,
                    secret,
                    content_type,
                    replace,
                };
                self.write(rq, Write::Create(new))
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    pub(super) fn on_item(
        &mut self,
        rq: &Request<'_>,
        named: &Named,
        id: &Id,
        member: &str,
    ) -> Result<(), Fault> {
        // Also checks that the item is in the collection the path names.
        self.item(rq.sender, named, id)?;
        match member {
            "GetSecret" => {
                let session: OwnedObjectPath = args(rq.msg)?;
                self.session(rq.sender, &session)?;
                let wire = self.read(rq.sender, id, session)?;
                self.reply(rq.msg, &(wire,));
                Ok(())
            }
            "SetSecret" => {
                let (secret,): (Wire,) = args(rq.msg)?;
                let (secret, content_type) = self.decode(rq.sender, secret)?;
                self.write(
                    rq,
                    Write::Update(UpdateItem {
                        id: *id,
                        label: None,
                        attrs: None,
                        secret: Some(secret),
                        content_type: Some(content_type),
                    }),
                )
            }
            "Delete" => match self.ask(rq.sender, Call::DeleteItem(ById { id: *id })) {
                Ok(_) => {
                    self.reply(rq.msg, &(none(),));
                    Ok(())
                }
                Err(err) if consent_refused(&err).is_some() => {
                    let what = ConsentWhat::Access(RequestAccess {
                        items: vec![*id],
                        ops: Ops {
                            read: false,
                            write: false,
                            delete: true,
                        },
                        lifetime: Lifetime::Once,
                    });
                    let prompt = self.prompt(rq.sender, what, Job::DeleteItem(*id))?;
                    self.reply(rq.msg, &(op(paths::prompt(&prompt)),));
                    Ok(())
                }
                Err(err) => Err(err.into()),
            },
            _ => Err(Fault::UnknownMethod),
        }
    }

    /// Makes a change to an item. Where the vault wants the user's consent
    /// first, the call is not answered until the user has decided: these
    /// calls have no way to hand back a prompt, or have one that some
    /// clients ignore, taking the change for done.
    pub(super) fn write(&mut self, rq: &Request<'_>, write: Write) -> Result<(), Fault> {
        match self.perform(rq.sender, write.clone()) {
            Ok(item) => {
                self.written(rq.msg, &write, &item);
                Ok(())
            }
            Err(err) => match consent_refused(&err) {
                Some(item) => {
                    let what = ConsentWhat::Access(RequestAccess {
                        items: vec![item],
                        ops: Ops {
                            read: false,
                            write: true,
                            delete: false,
                        },
                        lifetime: Lifetime::Persistent,
                    });
                    let name =
                        self.enqueue("h", rq.sender, what, Job::Held(rq.msg.clone(), write))?;
                    self.start(&name);
                    Ok(())
                }
                None => Err(err.into()),
            },
        }
    }

    pub(super) fn perform(&mut self, sender: &str, write: Write) -> Result<ItemRef, LinkError> {
        let call = match write {
            Write::Create(new) => Call::CreateItem(new),
            Write::Update(update) => Call::UpdateItem(update),
            Write::Conditional(update, revision) => Call::UpdateIfCurrent { update, revision },
        };
        match self.ask(sender, call)? {
            Reply::Item(item) => {
                self.told(sender, &item);
                Ok(item)
            }
            other => Err(odd(other)),
        }
    }

    /// Answers the call a write came in.
    pub(super) fn written(&self, msg: &Message, write: &Write, item: &ItemRef) {
        match write {
            Write::Create(_) => self.reply(msg, &(item_path(item), none())),
            Write::Update(_) | Write::Conditional(..) => self.reply(msg, &()),
        }
    }
}
