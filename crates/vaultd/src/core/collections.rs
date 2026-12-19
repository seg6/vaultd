//! Collection mutations. Publish events only after the change and its audit record commit.

use super::{Cx, State, note};
use crate::error::Result;
use vaultd_proto::{ById, CreateCollection, Event, ObjectMatch, Reply, SetAlias};

impl State {
    pub(super) fn create_collection(
        &mut self,
        cx: &Cx<'_>,
        new: &CreateCollection,
    ) -> Result<Reply> {
        self.require_unlocked()?;
        // Taking an alias away from another collection is an
        // administrative change, like SetAlias.
        if let Some(alias) = &new.alias
            && self.vault.alias(alias)?.is_some()
        {
            cx.require_fresh()?;
        }
        let mut record = cx.record("CreateCollection", "ok");
        let info = self.atomically(|state| {
            let info =
                state
                    .vault
                    .create_collection(&new.label, new.metadata, new.alias.as_deref())?;
            record.collection = Some(info.id);
            state.record(record)?;
            Ok(info)
        })?;
        self.emit(Event::CollectionCreated(ById { id: info.id }));
        Ok(Reply::Collection(info))
    }

    pub(super) fn delete_collection(&mut self, cx: &Cx<'_>, by: ById) -> Result<Reply> {
        self.require_unlocked()?;
        cx.require_fresh()?;
        let items = self.vault.list_items(&by.id)?;
        let mut record = cx.record("DeleteCollection", "ok");
        record.collection = Some(by.id);
        note(&mut record, format!("{} items", items.len()));
        self.removing_items(&items, |state| {
            state.vault.delete_collection(&by.id)?;
            let objects: std::collections::HashSet<_> = items
                .iter()
                .copied()
                .map(ObjectMatch::Item)
                .chain([ObjectMatch::Collection(by.id)])
                .collect();
            state
                .grants
                .forget_matching(&state.vault, |obj| objects.contains(&obj))?;
            state.record(record)
        })?;
        self.emit(Event::CollectionDeleted(by));
        Ok(Reply::Done)
    }

    pub(super) fn set_alias(&mut self, cx: &Cx<'_>, alias: &SetAlias) -> Result<Reply> {
        self.require_unlocked()?;
        cx.require_fresh()?;
        let previous = self.vault.alias(&alias.name)?;
        let mut record = cx.record("SetAlias", "ok");
        record.collection = alias.collection;
        note(&mut record, format!("alias {}", alias.name));
        self.atomically(|state| {
            state.vault.set_alias(&alias.name, alias.collection)?;
            state.record(record)
        })?;
        if let Some(id) = alias.collection.or(previous) {
            self.emit(Event::CollectionChanged(ById { id }));
        }
        Ok(Reply::Done)
    }
}
