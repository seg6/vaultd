//! Translate store changes and link loss to client notifications.

use super::{COLLECTION, ITEM, PROPERTIES, SERVICE, Service, item_path, op};
use crate::paths;
use std::collections::HashMap;
use vaultd_proto::{ById, Call, Event, Id, Reply};
use zbus::zvariant::Value;

impl Service {
    /// Tells one client, or everyone, that an object's lock state changed.
    pub(super) fn locked_changed(
        &self,
        to: Option<&str>,
        path: &str,
        interface: &str,
        locked: bool,
    ) {
        let changed = HashMap::from([("Locked", Value::from(locked))]);
        self.signal(
            to,
            path,
            PROPERTIES,
            "PropertiesChanged",
            &(interface, changed, Vec::<&str>::new()),
        );
    }

    pub(super) fn core_lost(&mut self) {
        self.dismiss_started();
        self.store_locked(true);
    }

    pub(super) fn event(&mut self, event: Event) {
        let collection_signal = |service: &Service, name: &str, id: &Id| {
            let path = op(paths::collection(id));
            service.signal(None, paths::ROOT, SERVICE, name, &(path,));
        };
        let item_signal = |service: &Service, name: &str, event: &vaultd_proto::ItemEvent| {
            let path = op(paths::item(&event.collection, &event.id));
            let collection = paths::collection(&event.collection);
            service.signal(None, &collection, COLLECTION, name, &(path,));
        };
        match event {
            Event::ConsentCompleted(info) => self.consent_ended(info.id, info.state),
            Event::Locked => self.store_locked(true),
            Event::Unlocked => self.store_locked(false),
            Event::ItemCreated(event) => item_signal(self, "ItemCreated", &event),
            Event::ItemChanged(event) => item_signal(self, "ItemChanged", &event),
            Event::ItemDeleted(event) => {
                for peer in self.peers.values_mut() {
                    peer.unlocked.remove(&event.id);
                }
                item_signal(self, "ItemDeleted", &event);
            }
            Event::CollectionCreated(by) => {
                collection_signal(self, "CollectionCreated", &by.id);
                self.kwallet_collections(Some(&by.id));
            }
            Event::CollectionChanged(by) => collection_signal(self, "CollectionChanged", &by.id),
            Event::CollectionDeleted(by) => {
                collection_signal(self, "CollectionDeleted", &by.id);
                self.kwallet_collections(None);
            }
            Event::PromptWanted => self.show_prompt(),
            Event::Alert(alert) => crate::notify::show(&self.bus, &alert),
        }
    }

    /// The store locked or opened: every collection changes for everyone,
    /// and on locking each client's unlocked items change for that client.
    fn store_locked(&mut self, locked: bool) {
        if let Ok(collections) = self.collections() {
            for info in &collections {
                let path = paths::collection(&info.id);
                self.locked_changed(None, &path, COLLECTION, locked);
                self.signal(
                    None,
                    paths::ROOT,
                    SERVICE,
                    "CollectionChanged",
                    &(op(path),),
                );
            }
        }
        if !locked {
            return;
        }
        self.kwallet_locked();
        let told: Vec<(String, Vec<Id>)> = self
            .peers
            .iter_mut()
            .map(|(name, peer)| (name.clone(), peer.unlocked.drain().collect()))
            .collect();
        for (name, items) in told {
            for id in items {
                // The collection is not known here, and the path with it.
                // The core still knows the item while locked.
                if let Ok(Reply::Item(item)) = self.link.call(Call::GetItem(ById { id }), None) {
                    self.locked_changed(Some(&name), item_path(&item).as_str(), ITEM, true);
                }
            }
        }
    }
}
