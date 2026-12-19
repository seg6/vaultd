//! Export, validation, atomic restore and integrity checking.

use super::*;

impl Vault {
    /// Everything the store holds, decrypted.
    pub fn export(&self) -> Result<Vec<BackupCollection>> {
        self.keys()?;
        let mut collections = Vec::new();
        for row in self.db.collections()? {
            let meta = self.collection_meta(&row)?;
            let mut items = Vec::new();
            for id in self.db.item_ids(&row.id)? {
                let item = self.db.item(&id)?.ok_or(Error::NotFound("item"))?;
                let about = self.open_meta(&item)?;
                items.push(BackupItem {
                    id,
                    secret: self.open_secret(&item)?,
                    label: about.label,
                    attrs: about.attrs,
                    content_type: about.content_type,
                    created: about.created,
                    modified: about.modified,
                    owner: about.owner,
                    creator: about.creator,
                    written: about.written,
                });
            }
            collections.push(BackupCollection {
                id: row.id,
                label: meta.label,
                aliases: meta.aliases,
                protection: protection_from(row.protection)?,
                metadata: metadata_from(row.metadata)?,
                created: meta.created,
                modified: meta.modified,
                items,
            });
        }
        Ok(collections)
    }

    /// Says why the store would not take what a backup holds, if it would
    /// not. Asked before a restore begins: a refusal for such a reason is
    /// an answer and changes nothing, where a restore that fails halfway
    /// has to be undone.
    pub fn restorable(collections: &[BackupCollection]) -> Result<()> {
        for collection in collections {
            if collection.protection != Protection::Login {
                return Err(Error::Unsupported(
                    "the backup contains a collection that requires a hardware key".into(),
                ));
            }
            if collection.label.len() > 1024 {
                return Err(Error::invalid("a collection label is too long"));
            }
            if collection
                .aliases
                .iter()
                .any(|alias| alias.is_empty() || alias.len() > 64)
            {
                return Err(Error::invalid("an alias must be 1 to 64 characters long"));
            }
            for item in &collection.items {
                // Which one, or the whole file is suspect.
                Self::check_item_input(
                    &item.label,
                    &item.attrs,
                    &item.content_type,
                    Some(&item.secret),
                )
                .map_err(|err| match err {
                    Error::Invalid(why) => {
                        let label: String = item.label.chars().take(80).collect();
                        Error::invalid(format!("the item {label:?} cannot be stored: {why}"))
                    }
                    other => other,
                })?;
            }
        }
        Ok(())
    }

    /// Adds the collections and items the store does not have, by id, and
    /// changes none it has. Aliases move to the collections given; one that
    /// is left empty and nameless by that is removed. All of it or none.
    pub fn restore(&mut self, collections: &[BackupCollection]) -> Result<Restored> {
        self.keys()?;
        self.atomic(|vault| {
            let mut done = Restored::default();
            for collection in collections {
                if collection.protection != Protection::Login {
                    return Err(Error::Unsupported(
                        "the backup contains a collection that requires a hardware key".into(),
                    ));
                }
                if vault.db.collection(&collection.id)?.is_none() {
                    vault.create_collection_as(
                        collection.id,
                        &collection.label,
                        collection.metadata,
                        (collection.created, collection.modified),
                        None,
                    )?;
                    done.collections_added.push(collection.id);
                } else {
                    done.collections_kept += 1;
                }
                for item in &collection.items {
                    // Wherever it is now: an item that was moved is not
                    // brought back a second time.
                    if vault.db.item(&item.id)?.is_some() {
                        done.items_kept += 1;
                        continue;
                    }
                    let about = ItemMeta {
                        portal: None,
                        label: item.label.clone(),
                        attrs: item.attrs.clone(),
                        content_type: item.content_type.clone(),
                        created: item.created,
                        modified: item.modified,
                        // With the grants of the same backup, which keep
                        // their numbers, this says what it said there.
                        owner: item.owner.clone(),
                        creator: item.creator.clone(),
                        written: item.written.clone(),
                    };
                    vault.create_item_as(&collection.id, item.id, &about, &item.secret)?;
                    done.items_added.push((item.id, collection.id));
                }
            }

            let mut lost = Vec::new();
            for collection in collections {
                for alias in &collection.aliases {
                    let had = vault.alias(alias)?;
                    if had != Some(collection.id) {
                        vault.set_alias(alias, Some(collection.id))?;
                        lost.extend(had);
                    }
                }
            }
            // Getting its aliases back is not a change to a collection that
            // was just restored: it keeps the times it had.
            for collection in collections {
                if !done.collections_added.contains(&collection.id) {
                    continue;
                }
                let mut row = vault
                    .db
                    .collection(&collection.id)?
                    .ok_or(Error::NotFound("collection"))?;
                let mut meta = vault.collection_meta(&row)?;
                if meta.modified != collection.modified {
                    meta.modified = collection.modified;
                    vault.write_collection(&mut row, &meta)?;
                }
            }
            for id in lost {
                if vault.db.item_count(Some(&id))? == 0 && vault.aliases_of(&id)?.is_empty() {
                    vault.delete_collection(&id)?;
                    done.collections_removed.push(id);
                }
            }
            Ok(done)
        })
    }

    /// Reads every row the way a request would and says what does not hold
    /// up. Changes nothing.
    pub fn check(&self) -> Result<Checked> {
        let keys = self.keys()?;
        let mut problems = self.db.self_check()?;

        let slots = self.db.keyslots(db::TARGET_STORE)?;
        if !slots.iter().any(|slot| slot.kind == db::SLOT_PASSWORD) {
            problems.push("the store has no password keyslot".into());
        }

        let rows = self.db.collections()?;
        let mut aliases = Vec::new();
        for row in &rows {
            match self.collection_meta(row) {
                Ok(meta) => aliases.extend(meta.aliases.into_iter().map(|alias| (alias, row.id))),
                Err(_) => problems.push(format!(
                    "collection {}: its metadata cannot be decrypted",
                    row.id
                )),
            }
            if !keys.collections.contains_key(&row.id) {
                problems.push(format!("collection {}: its key is missing", row.id));
            }
        }
        aliases.sort();
        if aliases != self.db.aliases()? {
            problems.push("the alias table does not match the collections".into());
        }

        let items = self.db.all_items(None)?;
        for (id, _) in &items {
            let Some(row) = self.db.item(id)? else {
                continue;
            };
            match self.open_meta(&row) {
                Ok(about) => {
                    let mut tags: Vec<Vec<u8>> = self
                        .item_tags(&about)?
                        .iter()
                        .map(|tag| tag.to_vec())
                        .collect();
                    tags.sort();
                    tags.dedup();
                    if tags != self.db.item_tags(id)? {
                        problems.push(format!(
                            "item {id}: the search index does not match its attributes"
                        ));
                    }
                }
                Err(_) => problems.push(format!("item {id}: its metadata cannot be decrypted")),
            }
            if keys.collections.contains_key(&row.collection) && self.open_secret(&row).is_err() {
                problems.push(format!("item {id}: its secret cannot be decrypted"));
            }
        }
        Ok(Checked {
            collections: rows.len() as u64,
            items: items.len() as u64,
            problems,
        })
    }
}
