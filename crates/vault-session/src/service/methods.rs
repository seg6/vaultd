//! Methods of org.freedesktop.Secret.Service.

use super::{Job, MAX_BATCH, Request, Service, args, item_path, none, op, unexpected};
use crate::fault::Fault;
use crate::link::LinkError;
use crate::paths;
use crate::paths::{Named, Target};
use crate::sessions::Wire;
use std::collections::HashMap;
use vaultd_proto::{
    Access, Attrs, Call, ConsentWhat, CreateCollection, ErrorCode, ItemRef, Lifetime, MetadataMode,
    Ops, Reply, RequestAccess,
};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

impl Service {
    pub(super) fn service(&mut self, rq: &Request<'_>, member: &str) -> Result<(), Fault> {
        match member {
            "OpenSession" => self.open_session(rq),
            "CreateCollection" => self.create_collection(rq),
            "SearchItems" => {
                let attrs: Attrs = args(rq.msg)?;
                let (unlocked, locked): (Vec<_>, Vec<_>) = self
                    .search(rq.sender, attrs, None)?
                    .into_iter()
                    .partition(|item| item.access == Access::Granted);
                let paths = |items: Vec<ItemRef>| items.iter().map(item_path).collect::<Vec<_>>();
                self.reply(rq.msg, &(paths(unlocked), paths(locked)));
                Ok(())
            }
            "Unlock" => self.unlock(rq),
            "Lock" => self.lock(rq),
            "GetSecrets" => self.get_secrets(rq),
            "ReadAlias" => {
                let name: String = args(rq.msg)?;
                let path = match self.collection(&Named::Alias(name)) {
                    Ok(info) => op(paths::collection(&info.id)),
                    Err(Fault::NoSuchObject) => none(),
                    Err(fault) => return Err(fault),
                };
                self.reply(rq.msg, &(path,));
                Ok(())
            }
            "SetAlias" => {
                let (name, path): (String, OwnedObjectPath) = args(rq.msg)?;
                // Moving an alias changes where every other client's
                // secrets go. That is an administrative change, which the
                // vault takes with a password on a terminal.
                let current = self.collection(&Named::Alias(name.clone())).ok();
                let wanted = match paths::parse(path.as_str()) {
                    Some(Target::Collection(named)) => Some(self.collection(&named)?.id),
                    _ if path.as_str() == paths::NONE => None,
                    _ => return Err(Fault::NoSuchObject),
                };
                if current.map(|info| info.id) == wanted {
                    self.reply(rq.msg, &());
                    return Ok(());
                }
                Err(Fault::NotSupported(format!(
                    "not supported over D-Bus. Use `vaultctl collection alias {name}` to change an alias."
                )))
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    fn create_collection(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let (mut properties, alias): (HashMap<String, OwnedValue>, String) = args(rq.msg)?;
        let label = match properties.remove("org.freedesktop.Secret.Collection.Label") {
            Some(value) => String::try_from(value)
                .map_err(|_| Fault::InvalidArgs("the label has the wrong type".into()))?,
            None => String::new(),
        };
        let alias = match alias.as_str() {
            "" => None,
            "default" => Some(alias),
            _ => {
                return Err(Fault::NotSupported(
                    "the only alias a client can set is `default`".into(),
                ));
            }
        };
        // The specification: a collection that already has the alias is
        // returned instead of a new one being made.
        if let Some(alias) = &alias
            && let Ok(existing) = self.collection(&Named::Alias(alias.clone()))
        {
            self.reply(rq.msg, &(op(paths::collection(&existing.id)), none()));
            return Ok(());
        }
        let new = CreateCollection {
            label,
            metadata: MetadataMode::Private,
            alias,
        };
        match self.ask(rq.sender, Call::CreateCollection(clone_collection(&new))) {
            Ok(Reply::Collection(info)) => {
                self.reply(rq.msg, &(op(paths::collection(&info.id)), none()));
                Ok(())
            }
            Ok(other) => Err(unexpected(other)),
            Err(LinkError::Refused(body)) if body.code == ErrorCode::Locked => {
                let prompt =
                    self.prompt(rq.sender, ConsentWhat::Unlock, Job::CreateCollection(new))?;
                self.reply(rq.msg, &(none(), op(paths::prompt(&prompt))));
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    fn unlock(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let objects: Vec<OwnedObjectPath> = args(rq.msg)?;
        let mut unlocked = Vec::new();
        let mut waiting = Vec::new();
        let mut items = Vec::new();
        for object in &objects {
            match paths::parse(object.as_str()) {
                Some(Target::Collection(named)) => match self.collection(&named) {
                    Ok(info) if info.locked => waiting.push(object.to_string()),
                    Ok(_) => unlocked.push(object.clone()),
                    Err(Fault::NoSuchObject) => {}
                    Err(fault) => return Err(fault),
                },
                Some(Target::Item(named, id)) => match self.item(rq.sender, &named, &id) {
                    Ok(item) if item.access == Access::Granted => unlocked.push(object.clone()),
                    Ok(item) => {
                        if items.len() < MAX_BATCH && !items.contains(&item.id) {
                            items.push(item.id);
                            waiting.push(object.to_string());
                        }
                    }
                    Err(Fault::NoSuchObject) => {}
                    Err(fault) => return Err(fault),
                },
                _ => {}
            }
        }
        if waiting.is_empty() {
            self.reply(rq.msg, &(unlocked, none()));
            return Ok(());
        }
        // One request covers a locked store and the items: the password
        // that answers it opens the store as well.
        let what = if items.is_empty() {
            ConsentWhat::Unlock
        } else {
            ConsentWhat::Access(RequestAccess {
                items,
                ops: Ops::READ,
                lifetime: Lifetime::Persistent,
            })
        };
        let prompt = self.prompt(rq.sender, what, Job::Unlock(waiting))?;
        self.reply(rq.msg, &(unlocked, op(paths::prompt(&prompt))));
        Ok(())
    }

    fn lock(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let objects: Vec<OwnedObjectPath> = args(rq.msg)?;
        // The store locks as a whole. Asking to lock one item changes
        // nothing, so it is not reported as locked.
        let mut collections = Vec::new();
        for object in &objects {
            if let Some(Target::Collection(named)) = paths::parse(object.as_str())
                && self.collection(&named).is_ok()
            {
                collections.push(object.clone());
            }
        }
        if !collections.is_empty() {
            self.ask(rq.sender, Call::Lock)?;
        }
        self.reply(rq.msg, &(collections, none()));
        Ok(())
    }

    fn get_secrets(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let (items, session): (Vec<OwnedObjectPath>, OwnedObjectPath) = args(rq.msg)?;
        self.session(rq.sender, &session)?;
        let mut secrets: HashMap<OwnedObjectPath, Wire> = HashMap::new();
        for path in items.iter().take(MAX_BATCH) {
            let Some(Target::Item(named, id)) = paths::parse(path.as_str()) else {
                continue;
            };
            // Items that are locked or gone are left out, as the
            // specification has it.
            let Ok(item) = self.item(rq.sender, &named, &id) else {
                continue;
            };
            if item.access != Access::Granted {
                continue;
            }
            if let Ok(wire) = self.read(rq.sender, &id, session.clone()) {
                secrets.insert(path.clone(), wire);
            }
        }
        self.reply(rq.msg, &(secrets,));
        Ok(())
    }
}

fn clone_collection(new: &CreateCollection) -> CreateCollection {
    CreateCollection {
        label: new.label.clone(),
        metadata: new.metadata,
        alias: new.alias.clone(),
    }
}
