//! Item discovery, visibility, release and writes. Personal items have no creator grant.

use super::records::bare;
use super::{Cx, State, note};
use crate::app_keys;
use crate::error::{Error, Result};
use crate::grants::NewGrant;
use vaultd_proto::{
    Access, ById, CreateItem, Event, GrantInfo, Id, ItemEvent, ItemRef, Lifetime, ListItems,
    MetadataMode, ObjectMatch, Op, Ops, Origin, Reply, SSH_KEY_TYPE, Search, SecretReply,
    StoreState, UpdateItem, Written, is_private_key,
};

const NOT_HOW_KEYS_ARE_MADE: &str = "SSH keys are created and added with `vaultctl ssh`. Only the label of an SSH key can be changed.";

pub(super) enum Creation {
    Personal,
    Application,
    Registry,
}

impl State {
    pub(super) fn search(&mut self, cx: &Cx<'_>, search: &Search, wallet: bool) -> Result<Reply> {
        let collection = match &search.collection {
            Some(collection) => Some(self.vault.resolve(collection)?),
            None => None,
        };
        let mut found = self.vault.find(&search.attrs, collection.as_ref())?;
        let mut members = std::collections::HashMap::new();
        if wallet {
            if self.vault.state() == StoreState::Locked {
                let ids = self.vault.wallet_members(collection.as_ref())?;
                found.retain(|(id, _)| ids.contains(id));
            } else {
                for &(id, _) in &found {
                    let (meta, version) = self.vault.versioned_meta(&id)?;
                    if vaultd_proto::is_wallet_entry(&meta.attrs)
                        && search
                            .attrs
                            .iter()
                            .all(|(k, v)| meta.attrs.get(k) == Some(v))
                    {
                        members.insert(id, version);
                    }
                }
                found.retain(|(id, _)| members.contains_key(id));
            }
        }
        if !wallet || vaultd_proto::is_wallet_entry(&search.attrs) {
            self.lookups
                .route(&self.vault, cx, collection, &search.attrs, &mut found)?;
        }
        self.scope_keys(cx, &mut found, Some(&search.attrs))
            .inspect_err(|err| self.key_error(cx, "Search", err))?;
        if wallet {
            let mut entries = Vec::new();
            for (id, col) in found {
                let mut item = self.item_ref(cx, id, col)?;
                // A connected personal item may answer an exact read. It never
                // becomes a wallet member or a target for changes.
                item.revision = members
                    .get(&id)
                    .copied()
                    .filter(|_| item.access != Access::Denied);
                entries.push(item);
            }
            return Ok(Reply::Items(entries));
        }
        self.item_refs(cx, found)
    }

    pub(super) fn list_items(&self, cx: &Cx<'_>, list: &ListItems) -> Result<Reply> {
        let collection = self.vault.resolve(&list.collection)?;
        let mut items = self.vault.find(&Default::default(), Some(&collection))?;
        self.scope_keys(cx, &mut items, None)?;
        self.item_refs(cx, items)
    }

    pub(super) fn get_item(&self, cx: &Cx<'_>, by: ById) -> Result<Reply> {
        let collection = self.vault.item_collection(&by.id)?;
        Ok(Reply::Item(self.item_ref(cx, by.id, collection)?))
    }

    /// A new writer invalidates previous grants and can read back its
    /// own secret. The creator and the owner stay the same.
    fn wrote(&mut self, cx: &Cx<'_>, item: &Id) -> Result<()> {
        let by = cx.caller.subject.matcher();
        let made_it = |grant: &GrantInfo| {
            grant.origin == Origin::Creator
                && grant.object == ObjectMatch::Item(*item)
                && cx.caller.subject.matches(&grant.subject)
        };
        let at = match self.vault.item_meta(item)?.written {
            Some(written) if written.by == by => return Ok(()),
            // From before items noted whose they are, and written again
            // by the program that made it: its own all along, and every
            // grant given for it since still stands.
            None if self.grants.list().iter().any(made_it) => 0,
            _ => self.grants.clock(),
        };
        self.vault.mark_written(item, Written { by, at })?;
        self.grants.add(
            &self.vault,
            NewGrant {
                subject: cx.caller.subject,
                pidfd: cx.caller.pidfd,
                object: ObjectMatch::Item(*item),
                ops: Ops::READ,
                level: None,
                lifetime: Lifetime::Persistent,
                origin: Origin::Creator,
            },
        )?;
        Ok(())
    }

    pub(super) fn require_revision(&self, id: Id, expected: Option<u64>) -> Result<()> {
        if let Some(revision) = expected
            && self.vault.versioned_meta(&id)?.1 != revision
        {
            return Err(Error::invalid("The item changed. Refresh and retry."));
        }
        Ok(())
    }

    pub(super) fn delete_item(
        &mut self,
        cx: &Cx<'_>,
        id: Id,
        expected: Option<u64>,
    ) -> Result<Reply> {
        self.require_unlocked()?;
        let collection = self.vault.item_collection(&id)?;
        let verdict = self.authorize(cx, "DeleteItem", &id, &collection, Op::Delete)?;
        self.require_revision(id, expected)?;
        let record = self.allowed(
            cx,
            "DeleteItem",
            "ok",
            &id,
            &collection,
            Op::Delete,
            &verdict,
        );
        self.removing_items(&[id], |state| {
            state.vault.delete_item(&id)?;
            state.grants.forget(&state.vault, ObjectMatch::Item(id))?;
            state.record(record)
        })?;
        self.emit(Event::ItemDeleted(ItemEvent { id, collection }));
        Ok(Reply::Done)
    }

    /// Hands out a secret. `command` is what the caller says it reads it
    /// for, which the log repeats as the caller's word.
    pub(super) fn get_secret(
        &mut self,
        cx: &Cx<'_>,
        id: &Id,
        command: Option<&str>,
    ) -> Result<Reply> {
        self.require_unlocked()?;
        let collection = self.vault.item_collection(id)?;
        // Not for a grant either: whoever may read a key gets
        // signatures made with it, and the key stays.
        if self.is_ssh_key(id)? {
            let mut record = cx.record("GetSecret", "denied");
            record.items.push(*id);
            record.collection = Some(collection);
            record.op = Some(Op::Read);
            note(&mut record, "SSH key");
            self.log(record);
            return Err(Error::Denied(
                "this is an SSH private key. vaultd signs with it and never releases it.".into(),
            ));
        }
        let verdict = self.authorize(cx, "GetSecret", id, &collection, Op::Read)?;
        let (secret, content_type) = self.vault.read_secret(id)?;
        let mut record = self.allowed(
            cx,
            "GetSecret",
            "released",
            id,
            &collection,
            Op::Read,
            &verdict,
        );
        if let Some(command) = command {
            note(&mut record, format!("run {}", bare(command)));
        }
        // No record, no secret.
        self.record(record)?;
        if let Some(grant) = &verdict.grant {
            // A grant for once covers the client's next few reads of the
            // item, which are the same request (see `grants::ONCE_WINDOW`).
            // Not where a rule asks every time: there each read is what an
            // answer is for.
            if verdict.asks_every_time() {
                self.grants.used(&self.vault, grant, Op::Read);
            } else {
                self.grants.read_with(&self.vault, grant);
            }
        }
        self.lookups.released(cx, *id);
        Ok(Reply::Secret(SecretReply {
            secret,
            content_type,
        }))
    }

    fn item_refs(&self, cx: &Cx<'_>, items: Vec<(Id, Id)>) -> Result<Reply> {
        items
            .into_iter()
            .map(|(id, collection)| self.item_ref(cx, id, collection))
            .collect::<Result<Vec<_>>>()
            .map(Reply::Items)
    }

    pub(crate) fn item_ref(&self, cx: &Cx<'_>, id: Id, collection: Id) -> Result<ItemRef> {
        if self.vault.state() != StoreState::Unlocked {
            return Ok(ItemRef {
                id,
                collection,
                access: Access::Locked,
                revision: None,
                meta: None,
            });
        }
        let (mut meta, version) = self.vault.versioned_meta(&id)?;
        let access = self.read_access(cx, id, collection, &meta)?;
        let visible = match access {
            Access::Granted => true,
            Access::Ask => self.vault.collection_mode(&collection)? == MetadataMode::Open,
            _ => false,
        };
        let revision = (access == Access::Granted).then_some(version);
        let meta = if visible {
            if access == Access::Ask
                && is_private_key(&meta.attrs)
                && !app_keys::owns(&meta, &cx.caller.subject.matcher())
            {
                None
            } else {
                if access == Access::Ask {
                    // An open collection exposes public attributes only.
                    meta.portal = None;
                    meta.creator = None;
                    meta.owner = None;
                    meta.written = None;
                }
                Some(Box::new(meta))
            }
        } else {
            None
        };
        Ok(ItemRef {
            id,
            collection,
            access,
            revision,
            meta,
        })
    }

    // A caller whose identity changed needs an explanation even when
    // discovery stopped before a particular item could be identified.
    fn key_error(&self, cx: &Cx<'_>, event: &str, err: &Error) {
        if let Error::Denied(reason) | Error::Invalid(reason) = err {
            let mut record = cx.record(event, "denied");
            note(&mut record, reason);
            self.log(record);
        }
    }

    pub(super) fn create_item(
        &mut self,
        cx: &Cx<'_>,
        new: CreateItem,
        creation: Creation,
    ) -> Result<Reply> {
        if matches!(creation, Creation::Personal) {
            self.lookup_manager(cx)?;
            if new.replace
                || is_private_key(&new.attrs)
                || new.secret.is_empty()
                || new.label.trim().is_empty()
            {
                return Err(Error::invalid(
                    "Expected a new personal credential with a name and a value",
                ));
            }
        }
        self.require_unlocked()?;
        let collection = self.vault.resolve(&new.collection)?;
        // An item of that type is one the core signs with. What goes
        // into one is checked where keys come in, which is not here.
        if new.content_type == SSH_KEY_TYPE {
            return Err(Error::invalid(NOT_HOW_KEYS_ARE_MADE));
        }

        if app_keys::portal_key(cx, &new.attrs) {
            // Search and creation are separate requests. Recheck under
            // the creation lock in case the portal or its grants changed.
            let mut candidates = self.vault.find(&new.attrs, None)?;
            self.scope_keys(cx, &mut candidates, Some(&new.attrs))
                .inspect_err(|err| self.key_error(cx, "CreateItem", err))?;
            if !candidates.is_empty() {
                return Err(Error::Exists("portal key"));
            }
        }
        let obsolete = if matches!(creation, Creation::Registry) {
            self.registry_entries(cx, &new)?
        } else {
            Vec::new()
        };
        let existing = if matches!(creation, Creation::Registry) {
            None
        } else if is_private_key(&new.attrs) {
            let found = self
                .private_target(cx, &collection, &new.attrs)
                .inspect_err(|err| self.key_error(cx, "CreateItem", err))?;
            if !new.replace && found.is_some() {
                return Err(Error::Exists("application key"));
            }
            found
        } else if new.replace {
            self.vault.find_exact(&collection, &new.attrs)?
        } else {
            None
        };
        if let Some(existing) = existing {
            if self.is_ssh_key(&existing)? {
                return Err(Error::invalid(NOT_HOW_KEYS_ARE_MADE));
            }
            let verdict = self.authorize(cx, "CreateItem", &existing, &collection, Op::Write)?;
            let record = self.allowed(
                cx,
                "CreateItem",
                "replaced",
                &existing,
                &collection,
                Op::Write,
                &verdict,
            );
            self.atomically(|state| {
                state.vault.update_item(
                    &existing,
                    Some(&new.label),
                    None,
                    Some(&new.secret),
                    Some(&new.content_type),
                )?;
                state.wrote(cx, &existing)?;
                state.record(record)
            })?;
            if let Some(grant) = &verdict.grant {
                self.grants.used(&self.vault, grant, Op::Write);
            }
            self.emit(Event::ItemChanged(ItemEvent {
                id: existing,
                collection,
            }));
            return Ok(Reply::Item(self.item_ref(cx, existing, collection)?));
        }

        self.authorize_creation(cx, collection)?;
        let mut record = cx.record("CreateItem", "ok");
        record.collection = Some(collection);
        record.op = Some(Op::Write);
        // The item, the grant that makes it its creator's, and the record
        // of both. An item without that grant would make the program that
        // stored it ask to read it back.
        let retired: Vec<_> = obsolete.iter().map(|(event, _)| event.id).collect();
        let id = self.removing_items(&retired, |state| {
            for (event, record) in &obsolete {
                state.vault.delete_item(&event.id)?;
                state
                    .grants
                    .forget(&state.vault, ObjectMatch::Item(event.id))?;
                state.record(record.clone())?;
            }
            let id = state.vault.create_item(
                &collection,
                &new.label,
                &new.attrs,
                &new.secret,
                &new.content_type,
            )?;
            // Its creator's, from the first: noted before the grant that
            // says so is given, which is then one given after.
            let written = Written {
                by: cx.caller.subject.matcher(),
                at: state.grants.clock(),
            };
            if matches!(creation, Creation::Personal) {
                // A desktop manager must not get a standing creator grant.
                state.vault.mark_written(&id, written)?;
                record.event = "CreatePersonal".into();
                record.items.push(id);
                state.record(record)?;
                return Ok(id);
            }
            let portal = cx
                .caller
                .portal_app
                .filter(|_| {
                    cx.caller.portal_owner
                        && app_keys::portal_key(cx, &new.attrs)
                        && vaultd_proto::application::broker(&written.by)
                })
                .map(str::to_owned);
            state.vault.mark_created(&id, written, portal)?;
            let grant = state.grants.add(
                &state.vault,
                NewGrant {
                    subject: cx.caller.subject,
                    pidfd: cx.caller.pidfd,
                    object: ObjectMatch::Item(id),
                    ops: Ops::ALL,
                    level: None,
                    lifetime: Lifetime::Persistent,
                    origin: Origin::Creator,
                },
            )?;
            record.items.push(id);
            record.grant = Some(grant.id);
            state.record(record)?;
            Ok(id)
        })?;
        for (event, _) in obsolete {
            self.emit(Event::ItemDeleted(event));
        }
        self.emit(Event::ItemCreated(ItemEvent { id, collection }));
        Ok(Reply::Item(self.item_ref(cx, id, collection)?))
    }

    pub(super) fn update_item(
        &mut self,
        cx: &Cx<'_>,
        update: UpdateItem,
        expected: Option<u64>,
    ) -> Result<Reply> {
        self.require_unlocked()?;
        let collection = self.vault.item_collection(&update.id)?;
        // A key keeps what makes it one; its label is free to change.
        let is_key = self.is_ssh_key(&update.id)?;
        let becomes_key = update.content_type.as_deref() == Some(SSH_KEY_TYPE);
        let remade =
            update.secret.is_some() || update.attrs.is_some() || update.content_type.is_some();
        if (is_key && remade) || (!is_key && becomes_key) {
            return Err(Error::invalid(NOT_HOW_KEYS_ARE_MADE));
        }
        if let Some(attrs) = &update.attrs {
            let before = self.vault.item_meta(&update.id)?.attrs;
            if *attrs != before && (is_private_key(&before) || is_private_key(attrs)) {
                return Err(Error::invalid(
                    "Private key attributes cannot be changed in place",
                ));
            }
        }
        let verdict = self.authorize(cx, "UpdateItem", &update.id, &collection, Op::Write)?;
        self.require_revision(update.id, expected)?;
        let record = self.allowed(
            cx,
            "UpdateItem",
            "ok",
            &update.id,
            &collection,
            Op::Write,
            &verdict,
        );
        self.atomically(|state| {
            state.vault.update_item(
                &update.id,
                update.label.as_deref(),
                update.attrs.as_ref(),
                update.secret.as_ref(),
                update.content_type.as_deref(),
            )?;
            if update.secret.is_some() {
                state.wrote(cx, &update.id)?;
            }
            state.record(record)
        })?;
        if let Some(grant) = &verdict.grant {
            self.grants.used(&self.vault, grant, Op::Write);
        }
        self.emit(Event::ItemChanged(ItemEvent {
            id: update.id,
            collection,
        }));
        Ok(Reply::Item(self.item_ref(cx, update.id, collection)?))
    }
}
