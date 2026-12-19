//! A page holds at most 64 items even when every attribute is at its limit.
//! Never keep the state mutex or a read transaction between pages.

use super::{Cx, State};
use crate::error::{Error, Result};
use vaultd_proto::{InventoryPage, InventoryQuery, Reply};

impl State {
    pub(super) fn inventory(&self, cx: &Cx<'_>, query: &InventoryQuery) -> Result<Reply> {
        const LIMIT: usize = 64;
        self.lookup_manager(cx)?;
        let revision = self.inventory_revision.wrapping_add(self.grants.generation);
        if query.after.is_some() != query.revision.is_some() {
            return Err(Error::invalid(
                "An inventory cursor requires both revision and item ID",
            ));
        }
        if query.revision.is_some_and(|expected| expected != revision) {
            return Ok(Reply::InventoryChanged);
        }
        let rows = self.vault.db().item_page(query.after, LIMIT + 1)?;
        let more = rows.len() > LIMIT;
        let items = rows
            .into_iter()
            .take(LIMIT)
            .map(|(id, col)| self.item_ref(cx, id, col))
            .collect::<Result<_>>()?;
        Ok(Reply::Inventory(InventoryPage {
            revision,
            items,
            more,
        }))
    }
}
