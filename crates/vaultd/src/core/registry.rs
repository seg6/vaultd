//! Docker has one login per server. Resolve the writer's previous entries
//! and check every permission before the transaction that replaces them.

use super::{Cx, State};
use crate::error::{Error, Result};
use vaultd_proto::{Access, AuditRecord, CreateItem, ItemEvent, Op};

impl State {
    pub(super) fn registry_entries(
        &mut self,
        cx: &Cx<'_>,
        new: &CreateItem,
    ) -> Result<Vec<(ItemEvent, AuditRecord)>> {
        let mut attrs = new.attrs.clone();
        if attrs.remove("username").is_none()
            || attrs.len() != 2
            || attrs.get("service").is_none_or(|s| s != "docker")
            || attrs.get("server").is_none_or(|s| s.trim().is_empty())
        {
            return Err(Error::invalid("Expected a registry login"));
        }
        let mut entries = Vec::new();
        for (id, collection) in self.vault.find(&attrs, None)? {
            let meta = self.vault.item_meta(&id)?;
            if meta.attrs.len() != 3
                || !meta.attrs.contains_key("username")
                || !meta
                    .creator
                    .as_ref()
                    .is_some_and(|by| cx.caller.subject.matches(by))
                || self.read_access(cx, id, collection, &meta)? != Access::Granted
            {
                continue;
            }
            let verdict = self.authorize(cx, "DeleteItem", &id, &collection, Op::Delete)?;
            let record = self.allowed(
                cx,
                "DeleteItem",
                "ok",
                &id,
                &collection,
                Op::Delete,
                &verdict,
            );
            entries.push((ItemEvent { id, collection }, record));
        }
        Ok(entries)
    }
}
