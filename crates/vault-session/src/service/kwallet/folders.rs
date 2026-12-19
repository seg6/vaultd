//! Resolve entries and manage folders. Failed searches must stay distinct from empty results.

use super::codec::Stored;
use super::{FOLDER_ATTR, KEY_ATTR, KIND_ATTR, Kind, MAX_BATCH, Service, pairs};
use crate::fault::Fault;
use crate::service::unexpected;
use std::collections::BTreeSet;
use vaultd_proto::{
    Access, Call, CollectionRef, Id, ItemRef, ItemRevision, MAX_ATTR_VALUE, Reply, Search,
};

/// Folders one client may have made that hold nothing yet.
const MAX_EMPTY_FOLDERS: usize = 256;

impl Service {
    /// The items of a collection that carry these attributes, as the
    /// caller may see them. Nothing, where a value is longer than the
    /// vault takes one.
    pub(super) fn find(
        &mut self,
        sender: &str,
        collection: Id,
        attrs: &[(&str, &str)],
    ) -> Result<Vec<ItemRef>, Fault> {
        if attrs.iter().any(|(_, value)| value.len() > MAX_ATTR_VALUE) {
            return Ok(Vec::new());
        }
        let search = Search {
            attrs: pairs(attrs),
            collection: Some(CollectionRef::Id(collection)),
        };
        match self.ask(sender, Call::WalletEntries(search))? {
            Reply::Items(items) => Ok(items),
            other => Err(unexpected(other)),
        }
    }

    /// The item behind a folder and key. Where there is more than one,
    /// the one the caller can use already.
    pub(super) fn entry(
        &mut self,
        sender: &str,
        collection: Id,
        folder: &str,
        key: &str,
    ) -> Result<Option<ItemRef>, Fault> {
        let mut found = self.find(
            sender,
            collection,
            &[(FOLDER_ATTR, folder), (KEY_ATTR, key)],
        )?;
        let at = found
            .iter()
            .position(|item| item.access == Access::Granted)
            .unwrap_or(0);
        Ok((!found.is_empty()).then(|| found.swap_remove(at)))
    }

    /// The entries of a collection the caller may see the names of, as
    /// folder, key and item: all of them, or those of one folder. In a
    /// collection that keeps names private those are the caller's own.
    pub(super) fn named(
        &mut self,
        sender: &str,
        collection: Id,
        folder: Option<&str>,
    ) -> Result<Vec<(String, String, ItemRef)>, Fault> {
        let items = match folder {
            Some(folder) => self.find(sender, collection, &[(FOLDER_ATTR, folder)])?,
            None => self.find(sender, collection, &[])?,
        };
        Ok(items
            .into_iter()
            .filter_map(|item| {
                let attrs = &item.meta.as_ref()?.attrs;
                let folder = attrs.get(FOLDER_ATTR)?.clone();
                let key = attrs.get(KEY_ATTR)?.clone();
                Some((folder, key, item))
            })
            .collect())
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

    pub(super) fn folders(&mut self, sender: &str, handle: i32) -> Result<Vec<String>, Fault> {
        let Some(place) = self.held(sender, handle) else {
            return Ok(Vec::new());
        };
        let mut folders: BTreeSet<String> = self
            .empty_folders(sender, place.collection)
            .into_iter()
            .collect();
        for (folder, _, _) in self.named(sender, place.collection, None)? {
            folders.insert(folder);
        }
        Ok(folders.into_iter().collect())
    }

    /// Whether a folder is there. One that holds another program's
    /// entries is, though its name is in no list: an entry is never
    /// hidden from a program that names it.
    pub(super) fn has_folder(
        &mut self,
        sender: &str,
        collection: Id,
        folder: &str,
    ) -> Result<bool, Fault> {
        Ok(self
            .empty_folders(sender, collection)
            .iter()
            .any(|known| known == folder)
            || !self
                .find(sender, collection, &[(FOLDER_ATTR, folder)])?
                .is_empty())
    }

    pub(super) fn create_folder(&mut self, sender: &str, handle: i32, folder: String) -> bool {
        let Some(place) = self.held(sender, handle) else {
            return false;
        };
        if folder.len() > MAX_ATTR_VALUE {
            return false;
        }
        match self.has_folder(sender, place.collection, &folder) {
            Ok(true) => return true,
            Err(_) => return false,
            Ok(false) => {}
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
    pub(super) fn remove_folder(&mut self, sender: &str, handle: i32, folder: &str) -> bool {
        let Some(place) = self.held(sender, handle) else {
            return false;
        };
        let Ok(items) = self.find(sender, place.collection, &[(FOLDER_ATTR, folder)]) else {
            return false;
        };
        let was_empty = self
            .kw()
            .empty
            .get_mut(sender)
            .is_some_and(|own| own.remove(&(place.collection, folder.to_owned())));
        let mut left = false;
        for item in items.iter().take(MAX_BATCH) {
            let removed = item.access == Access::Granted
                && item.revision.is_some_and(|revision| {
                    self.ask(
                        sender,
                        Call::DeleteIfCurrent(ItemRevision {
                            id: item.id,
                            revision,
                        }),
                    )
                    .is_ok()
                });
            left |= !removed;
        }
        left |= items.len() > MAX_BATCH;
        if was_empty || !items.is_empty() {
            self.kw_signal(None, "folderListUpdated", &(place.wallet.as_str(),));
        }
        (was_empty || !items.is_empty()) && !left
    }

    pub(super) fn keys(
        &mut self,
        sender: &str,
        handle: i32,
        folder: &str,
    ) -> Result<Vec<String>, Fault> {
        let Some(place) = self.held(sender, handle) else {
            return Ok(Vec::new());
        };
        let keys: BTreeSet<String> = self
            .named(sender, place.collection, Some(folder))?
            .into_iter()
            .map(|(_, key, _)| key)
            .collect();
        Ok(keys.into_iter().collect())
    }

    /// The kind of an entry in KWallet's numbers; zero when there is none.
    pub(super) fn entry_type(
        &mut self,
        sender: &str,
        handle: i32,
        folder: &str,
        key: &str,
    ) -> Result<i32, Fault> {
        let Some(place) = self.held(sender, handle) else {
            return Ok(0);
        };
        let Some(item) = self.entry(sender, place.collection, folder, key)? else {
            return Ok(0);
        };
        if let Some(meta) = &item.meta {
            return Ok(Stored::of(&meta.attrs).kind().number());
        }
        // The attributes are not the caller's to read, but an item can be
        // found by them, and the kind is one of few.
        for (word, kind) in [
            ("map", Kind::Map),
            ("base64", Kind::Stream),
            ("binary", Kind::Stream),
        ] {
            let attrs = [(FOLDER_ATTR, folder), (KEY_ATTR, key), (KIND_ATTR, word)];
            let of_kind = self.find(sender, place.collection, &attrs)?;
            if of_kind.iter().any(|found| found.id == item.id) {
                return Ok(kind.number());
            }
        }
        Ok(Kind::Password.number())
    }
}
