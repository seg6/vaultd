//! Introspection and properties. A direct object path has the same visibility as its folder.

use super::{
    COLLECTION, GENERIC_TYPE, ITEM, PORTAL_SECRET, Request, SCHEMA_ATTR, SERVICE, Service, Write,
    args, item_path, op, unexpected,
};
use crate::fault::Fault;
use crate::paths::{Folder, Target};
use crate::{fault, introspect, paths};
use std::collections::HashMap;
use vaultd_proto::{Access, Call, CollectionRef, ListItems, Reply, UpdateItem};
use zbus::zvariant::{OwnedValue, Value};

impl Service {
    pub(super) fn introspect(
        &mut self,
        rq: &Request<'_>,
        target: &Target,
    ) -> Result<String, Fault> {
        let (interface, properties, children) = match target {
            Target::Folder(Folder::Above) => {
                let next: &[&str] = match rq.path {
                    "/" if self.kwallet.is_some() => &["modules", "org"],
                    "/" => &["org"],
                    "/org" => &["freedesktop"],
                    _ => &["portal", "secrets"],
                };
                (None, false, next.iter().map(|s| s.to_string()).collect())
            }
            Target::Folder(Folder::Portal) => (None, false, vec!["desktop".to_owned()]),
            Target::Folder(Folder::Modules) => (
                None,
                false,
                ["kwalletd5", "kwalletd6"].map(String::from).to_vec(),
            ),
            Target::KWallet => (Some(introspect::KWALLET), false, Vec::new()),
            Target::Portal => (Some(introspect::PORTAL_SECRET), true, Vec::new()),
            Target::PortalRequest(handle) => {
                if !self.has_retrieval(rq.sender, handle) {
                    return Err(Fault::NoSuchObject);
                }
                (Some(introspect::PORTAL_REQUEST), false, Vec::new())
            }
            Target::Service => (
                Some(introspect::SERVICE),
                true,
                ["collection", "aliases", "session", "prompt"]
                    .map(String::from)
                    .to_vec(),
            ),
            Target::Folder(Folder::Collections) => {
                let all = self.collections()?;
                (None, false, all.iter().map(|c| c.id.to_string()).collect())
            }
            Target::Folder(Folder::Aliases) => {
                let mut aliases: Vec<String> = self
                    .collections()?
                    .into_iter()
                    .flat_map(|info| info.aliases)
                    .filter(|alias| {
                        paths::parse(&format!("{}/aliases/{alias}", paths::ROOT)).is_some()
                    })
                    .collect();
                aliases.sort();
                (None, false, aliases)
            }
            Target::Folder(Folder::Sessions) => {
                let mut names: Vec<_> = self
                    .peers
                    .get(rq.sender)
                    .into_iter()
                    .flat_map(|peer| peer.sessions.keys().cloned())
                    .collect();
                names.sort();
                (None, false, names)
            }
            Target::Folder(Folder::Prompts) => {
                let mut names: Vec<_> = self
                    .asking
                    .iter()
                    .filter(|(_, asking)| asking.visible_to(rq.sender))
                    .map(|(name, _)| name.clone())
                    .collect();
                names.sort();
                (None, false, names)
            }
            Target::Collection(named) => {
                let info = self.collection(named)?;
                let list = ListItems {
                    collection: CollectionRef::Id(info.id),
                };
                let items = match self.link.call(Call::ListItems(list), None)? {
                    Reply::Items(items) => items.iter().map(|item| item.id.to_string()).collect(),
                    other => return Err(unexpected(other)),
                };
                (Some(introspect::COLLECTION), true, items)
            }
            Target::Item(named, id) => {
                self.know(rq.sender)?;
                self.item(rq.sender, named, id)?;
                (Some(introspect::ITEM), true, Vec::new())
            }
            Target::Session(name) => {
                self.peers
                    .get(rq.sender)
                    .and_then(|peer| peer.sessions.get(name))
                    .ok_or(Fault::NoSuchObject)?;
                (Some(introspect::SESSION), false, Vec::new())
            }
            Target::Prompt(name) => {
                self.asking
                    .get(name)
                    .filter(|asking| asking.visible_to(rq.sender))
                    .ok_or(Fault::NoSuchObject)?;
                (Some(introspect::PROMPT), false, Vec::new())
            }
        };
        Ok(introspect::document(interface, properties, &children))
    }

    pub(super) fn properties(
        &mut self,
        rq: &Request<'_>,
        target: &Target,
        member: &str,
    ) -> Result<(), Fault> {
        let own = match target {
            Target::Service => SERVICE,
            Target::Collection(_) => COLLECTION,
            Target::Item(..) => ITEM,
            Target::Portal => PORTAL_SECRET,
            _ => return Err(Fault::UnknownInterface),
        };
        let check = |interface: &str| {
            if interface.is_empty() || interface == own {
                Ok(())
            } else {
                Err(Fault::UnknownInterface)
            }
        };
        match member {
            "Get" => {
                let (interface, name): (String, String) = args(rq.msg)?;
                check(&interface)?;
                let value = self
                    .read_properties(rq, target, Some(&name))?
                    .remove(name.as_str())
                    .ok_or(Fault::UnknownProperty)?;
                self.reply(rq.msg, &(value,));
                Ok(())
            }
            "GetAll" => {
                let interface: String = args(rq.msg)?;
                check(&interface)?;
                let all = self.read_properties(rq, target, None)?;
                self.reply(rq.msg, &(all,));
                Ok(())
            }
            "Set" => {
                let (interface, name, value): (String, String, OwnedValue) = args(rq.msg)?;
                check(&interface)?;
                self.set_property(rq, target, &name, value)
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    /// The properties of an object, or just the one named.
    fn read_properties(
        &mut self,
        rq: &Request<'_>,
        target: &Target,
        only: Option<&str>,
    ) -> Result<HashMap<&'static str, Value<'static>>, Fault> {
        let wanted = |name: &str| only.is_none_or(|only| only == name);
        let mut all = HashMap::new();
        match target {
            Target::Service => {
                let paths: Vec<_> = self
                    .collections()?
                    .iter()
                    .map(|info| op(paths::collection(&info.id)))
                    .collect();
                all.insert("Collections", Value::from(paths));
            }
            Target::Collection(named) => {
                let info = self.collection(named)?;
                if wanted("Items") {
                    let list = ListItems {
                        collection: CollectionRef::Id(info.id),
                    };
                    let items: Vec<_> = match self.ask(rq.sender, Call::ListItems(list))? {
                        Reply::Items(items) => items.iter().map(item_path).collect(),
                        other => return Err(unexpected(other)),
                    };
                    all.insert("Items", Value::from(items));
                }
                all.insert("Label", Value::from(info.label.unwrap_or_default()));
                all.insert("Locked", Value::from(info.locked));
                all.insert("Created", Value::from(info.created.max(0) as u64));
                all.insert("Modified", Value::from(info.modified.max(0) as u64));
            }
            Target::Item(named, id) => {
                let item = self.item(rq.sender, named, id)?;
                all.insert("Locked", Value::from(item.access != Access::Granted));
                // What the caller may not see yet reads as empty.
                let meta = item.meta;
                let attrs: HashMap<String, String> = meta
                    .as_ref()
                    .map(|meta| meta.attrs.clone().into_iter().collect())
                    .unwrap_or_default();
                let kind = attrs
                    .get(SCHEMA_ATTR)
                    .cloned()
                    .unwrap_or_else(|| GENERIC_TYPE.to_owned());
                all.insert("Type", Value::from(kind));
                all.insert("Attributes", Value::from(attrs));
                let (label, created, modified) = meta
                    .map(|meta| (meta.label, meta.created, meta.modified))
                    .unwrap_or_default();
                all.insert("Label", Value::from(label));
                all.insert("Created", Value::from(created.max(0) as u64));
                all.insert("Modified", Value::from(modified.max(0) as u64));
            }
            Target::Portal => {
                all.insert("version", Value::from(1u32));
            }
            _ => return Err(Fault::UnknownInterface),
        }
        Ok(all)
    }

    fn set_property(
        &mut self,
        rq: &Request<'_>,
        target: &Target,
        name: &str,
        value: OwnedValue,
    ) -> Result<(), Fault> {
        let bad = || Fault::InvalidArgs(format!("{name} has the wrong type"));
        match (target, name) {
            (Target::Item(named, id), "Label" | "Attributes" | "Type") => {
                let item = self.item(rq.sender, named, id)?;
                let mut update = UpdateItem {
                    id: *id,
                    label: None,
                    attrs: None,
                    secret: None,
                    content_type: None,
                };
                match name {
                    "Label" => update.label = Some(String::try_from(value).map_err(|_| bad())?),
                    "Attributes" => {
                        let attrs =
                            HashMap::<String, String>::try_from(value).map_err(|_| bad())?;
                        update.attrs = Some(attrs.into_iter().collect());
                    }
                    _ => {
                        // The type lives among the attributes, which the
                        // caller has to be able to see to change one.
                        let kind = String::try_from(value).map_err(|_| bad())?;
                        let mut attrs = match item.meta {
                            Some(meta) => meta.attrs,
                            None if item.access == Access::Locked => return Err(Fault::IsLocked),
                            None => return Err(Fault::NotAllowed(fault::NOT_ALLOWED_TO_READ)),
                        };
                        attrs.insert(SCHEMA_ATTR.to_owned(), kind);
                        update.attrs = Some(attrs);
                    }
                }
                self.write(rq, Write::Update(update))
            }
            (Target::Item(..), "Locked" | "Created" | "Modified") => Err(Fault::ReadOnly),
            (Target::Collection(_), "Label") => {
                Err(Fault::NotSupported("a collection cannot be renamed".into()))
            }
            (Target::Collection(_), "Items" | "Locked" | "Created" | "Modified") => {
                Err(Fault::ReadOnly)
            }
            (Target::Service, "Collections") | (Target::Portal, "version") => Err(Fault::ReadOnly),
            _ => Err(Fault::UnknownProperty),
        }
    }
}
