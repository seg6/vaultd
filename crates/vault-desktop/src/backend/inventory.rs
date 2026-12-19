//! Publish complete snapshots. Pending item changes are coalesced by ID,
//! and a full refresh replaces the previous snapshot only after its last page.

use super::{Inventory, VisibleItem, unexpected};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use vaultd_proto::{ById, Call, Client, ClientError, ErrorCode, Event, Id, Reply};

#[derive(Default)]
pub(super) struct InventoryCache {
    current: Option<(Instant, Arc<Inventory>)>,
    changed: BTreeSet<Id>,
    rebuild: bool,
    revision: Option<u64>,
}

impl InventoryCache {
    pub(super) fn note(&mut self, event: &Event) {
        match event {
            Event::ItemCreated(item) | Event::ItemChanged(item) | Event::ItemDeleted(item) => {
                if !self.rebuild {
                    self.changed.insert(item.id);
                }
                if self.changed.len() > 32 {
                    self.rebuild = true;
                }
            }
            Event::Locked | Event::Unlocked => *self = Self::default(),
            Event::CollectionCreated(_)
            | Event::CollectionChanged(_)
            | Event::CollectionDeleted(_) => self.rebuild = true,
            Event::ConsentCompleted(_) | Event::PromptWanted | Event::Alert(_) => {}
        }
    }

    pub(super) fn snapshot(
        &mut self,
        client: &mut Client,
        refresh: bool,
        revision: u64,
    ) -> Result<Arc<Inventory>, ClientError> {
        let expired = self
            .current
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(10));
        if self.revision != Some(revision)
            || self.rebuild
            || expired
            || (refresh && self.changed.is_empty())
        {
            self.rebuild = true;
            for _ in 0..3 {
                let Reply::Collections(collections) = client.call(Call::ListCollections)? else {
                    return Err(unexpected());
                };
                if let Some(items) = client.inventory()? {
                    let items = items
                        .into_iter()
                        .filter_map(VisibleItem::from_wire)
                        .collect();
                    let mut inventory = Inventory { collections, items };
                    inventory.sort();
                    self.revision = Some(revision);
                    self.current = Some((Instant::now(), Arc::new(inventory)));
                    self.changed.clear();
                    self.rebuild = false;
                    break;
                }
                // During continuous writes retain the last complete view for
                // one poll. All actions still require the observed revision.
                if self.current.is_some() && self.revision == Some(revision) {
                    break;
                }
            }
        } else if !self.changed.is_empty() {
            let mut rows = Vec::new();
            for &id in &self.changed {
                match client.call(Call::GetItem(ById { id })) {
                    Ok(Reply::Item(item)) => {
                        if let Some(item) = VisibleItem::from_wire(item) {
                            rows.push(item);
                        }
                    }
                    Ok(_) => return Err(unexpected()),
                    Err(ClientError::Server(body)) if body.code == ErrorCode::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
            if let Some((_, snapshot)) = &mut self.current {
                let inventory = Arc::make_mut(snapshot);
                inventory.items.retain(|i| !self.changed.contains(&i.id));
                inventory.items.extend(rows);
                inventory.sort();
                self.changed.clear();
            }
        }
        if self.revision != Some(revision) {
            return Err(ClientError::Protocol("Vault changed during refresh".into()));
        }
        self.current
            .as_ref()
            .map(|(_, snapshot)| snapshot.clone())
            .ok_or_else(|| {
                ClientError::Protocol("Inventory changed during every refresh attempt".into())
            })
    }
}

impl Inventory {
    fn sort(&mut self) {
        self.items
            .sort_by(|a, b| a.meta.label.cmp(&b.meta.label).then(a.id.cmp(&b.id)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultd_proto::ItemEvent;
    #[test]
    fn private_metadata_never_reaches_a_view() {
        let item = vaultd_proto::ItemRef {
            id: Id::random(),
            collection: Id::random(),
            access: vaultd_proto::Access::Granted,
            revision: Some(1),
            meta: None,
        };
        assert!(VisibleItem::from_wire(item).is_none());
    }

    #[test]
    fn changes_are_bounded_and_lock_discards_the_snapshot() {
        let mut cache = InventoryCache::default();
        let event = || ItemEvent {
            id: Id::random(),
            collection: Id::random(),
        };
        let item = event();
        cache.note(&Event::ItemChanged(item));
        cache.note(&Event::ItemDeleted(item));
        assert_eq!(cache.changed.len(), 1);
        for _ in 0..64 {
            cache.note(&Event::ItemCreated(event()));
        }
        assert!(cache.rebuild);
        cache.current = Some((
            Instant::now(),
            Arc::new(Inventory {
                collections: vec![],
                items: vec![],
            }),
        ));
        cache.note(&Event::Locked);
        assert!(cache.current.is_none() && cache.changed.is_empty());
    }
}
