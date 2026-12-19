//! Prepare changes before requesting consent. Only signal committed operations.

use super::codec::to_stored;
use super::{
    CONTENT_TYPE, FOLDER_ATTR, Job, KEY_ATTR, KIND_ATTR, Kind, Place, Request, SCHEMA, SCHEMA_ATTR,
    Service, Waiting, Write, consent_refused, pairs,
};
use vaultd_proto::{
    Access, Call, CollectionRef, ConsentWhat, CreateItem, ItemRevision, Lifetime, MAX_ATTR_VALUE,
    MAX_LABEL, MAX_SECRET, Ops, Reply, RequestAccess, Search, Secret, UpdateItem,
};
use zbus::message::Message;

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

impl Service {
    /// Where the entries a call is about are, if the handle is the
    /// caller's and the names are ones the vault can keep.
    fn place(&mut self, sender: &str, handle: i32, folder: String, keys: &[&str]) -> Option<Place> {
        let fit =
            folder.len() <= MAX_ATTR_VALUE && keys.iter().all(|key| key.len() <= MAX_ATTR_VALUE);
        let place = self.held(sender, handle).filter(|_| fit)?;
        Some(Place { folder, ..place })
    }

    pub(super) fn write_entry(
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
        let Ok(existing) = self.entry(rq.sender, place.collection, &place.folder, &key) else {
            return self.reply(rq.msg, &(-1,));
        };
        if existing.as_ref().is_some_and(|e| e.revision.is_none()) {
            return self.reply(rq.msg, &(-1,));
        }
        let own = existing
            .filter(|item| item.access == Access::Granted)
            .and_then(|item| Some((item.id, item.revision?, item.meta?.attrs)));
        let label = label(&place.folder, &key);
        let write = match own {
            Some((id, revision, mut attrs)) => {
                attrs.insert(KIND_ATTR.to_owned(), kind.stored().to_owned());
                Write::Conditional(
                    UpdateItem {
                        id,
                        label: Some(label),
                        attrs: Some(attrs),
                        secret: Some(secret),
                        content_type: Some(CONTENT_TYPE.to_owned()),
                    },
                    revision,
                )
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

    pub(super) fn rename_entry(
        &mut self,
        rq: &Request<'_>,
        handle: i32,
        folder: String,
        old: &str,
        new: &str,
    ) {
        let Some(place) = self.place(rq.sender, handle, folder, &[old, new]) else {
            return self.reply(rq.msg, &(-1,));
        };
        let Ok(Some(item)) = self.entry(rq.sender, place.collection, &place.folder, old) else {
            return self.reply(rq.msg, &(-1,));
        };
        // Require an explicit negative lookup before claiming the new key.
        let Ok(None) = self.entry(rq.sender, place.collection, &place.folder, new) else {
            return self.reply(rq.msg, &(-1,));
        };
        let (Some(meta), Some(revision)) = (item.meta, item.revision) else {
            return self.reply(rq.msg, &(-1,));
        };
        let mut attrs = meta.attrs;
        attrs.insert(KEY_ATTR.to_owned(), new.to_owned());
        let update = UpdateItem {
            id: item.id,
            label: Some(label(&place.folder, new)),
            attrs: Some(attrs),
            secret: None,
            content_type: None,
        };
        self.change(rq, Write::Conditional(update, revision), place);
    }

    /// Makes a change to an entry. Where the vault wants the user's
    /// consent first, the call is answered once the user has decided.
    fn change(&mut self, rq: &Request<'_>, write: Write, place: Place) {
        let Ok(exists) = self.has_folder(rq.sender, place.collection, &place.folder) else {
            return self.reply(rq.msg, &(-1,));
        };
        let new_folder = !exists;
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

    pub(super) fn changed(&mut self, msg: &Message, place: &Place, new_folder: bool) {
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

    pub(super) fn remove_entry(
        &mut self,
        rq: &Request<'_>,
        handle: i32,
        folder: String,
        key: &str,
    ) {
        let Some(place) = self.place(rq.sender, handle, folder, &[key]) else {
            return self.reply(rq.msg, &(-1,));
        };
        let Ok(Some(entry)) = self.entry(rq.sender, place.collection, &place.folder, key) else {
            return self.reply(rq.msg, &(-1,));
        };
        let item = entry.id;
        let Some(revision) = entry.revision else {
            return self.reply(rq.msg, &(-1,));
        };
        let target = ItemRevision { id: item, revision };
        match self.ask(rq.sender, Call::DeleteIfCurrent(target)) {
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
                    target,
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

    pub(super) fn removed(&mut self, msg: &Message, place: &Place) {
        self.reply(msg, &(0,));
        // Only the service itself can say whether the folder went with
        // its last entry: other programs' entries count.
        let search = Search {
            attrs: pairs(&[(FOLDER_ATTR, &place.folder)]),
            collection: Some(CollectionRef::Id(place.collection)),
        };
        let left = self.link.call(Call::WalletEntries(search), None);
        if matches!(left, Ok(Reply::Items(left)) if left.is_empty()) {
            self.kw_signal(None, "folderListUpdated", &(place.wallet.as_str(),));
        }
        self.kw_signal(
            None,
            "folderUpdated",
            &(place.wallet.as_str(), place.folder.as_str()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_label_is_cut_where_a_character_ends() {
        assert_eq!(label("Passwords", "ada"), "Passwords/ada");
        let long = label(&"é".repeat(MAX_LABEL), "key");
        assert!(long.len() <= MAX_LABEL);
        assert!(long.chars().all(|c| c == 'é'));
    }
}
