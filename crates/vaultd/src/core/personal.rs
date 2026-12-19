//! Revision checks and grant changes for personal credentials.

use super::{Cx, State};
use crate::error::{Error, Result};
use crate::lookups::{MAX_CONNECTIONS, check_owner};
use vaultd_proto::{ObjectMatch, Ops, Reply, SubjectMatch};

impl State {
    pub(crate) fn check_personal(
        &self,
        cx: &Cx<'_>,
        target: vaultd_proto::PersonalTarget,
    ) -> Result<vaultd_proto::ItemMeta> {
        self.lookup_manager(cx)?;
        let (meta, revision) = self.vault.versioned_meta(&target.id)?;
        check_owner(&meta)?;
        if revision != target.revision {
            return Err(Error::invalid(
                "This secret changed. Review the current version and try again.",
            ));
        }
        Ok(meta)
    }

    pub(crate) fn edit_personal(
        &mut self,
        cx: &Cx<'_>,
        edit: vaultd_proto::EditPersonal,
    ) -> Result<Reply> {
        use vaultd_proto::{Event, ItemEvent, Op, Written};
        let mut meta = self.check_personal(cx, edit.target)?;
        let id = edit.target.id;
        let attrs = if let Some(detail) = edit.detail {
            let key = match meta.attrs.get("vaultd:kind").map(String::as_str) {
                Some("token") => "vaultd:service",
                Some("password") => "vaultd:username",
                _ => return Err(Error::invalid("This item has no service or username")),
            };
            if detail.is_empty() {
                meta.attrs.remove(key);
            } else {
                meta.attrs.insert(key.into(), detail);
            }
            Some(&meta.attrs)
        } else {
            None
        };
        let collection = self.vault.item_collection(&id)?;
        let verdict = self.authorize(cx, "EditPersonal", &id, &collection, Op::Write)?;
        let record = self.allowed(
            cx,
            "EditPersonal",
            "ok",
            &id,
            &collection,
            Op::Write,
            &verdict,
        );
        if edit.label.trim().is_empty() || edit.value.as_ref().is_some_and(|s| s.is_empty()) {
            return Err(Error::invalid(
                "Enter a name and a nonempty replacement value",
            ));
        }
        let mut keep = std::collections::BTreeMap::new();
        if !edit.keep.is_empty() {
            if edit.value.is_none() || edit.keep.len() > MAX_CONNECTIONS {
                return Err(Error::invalid("Invalid selection of permissions"));
            }
            self.may_assign(cx)?;
            for gid in &edit.keep {
                let Some(g) = self.grants.list().iter().find(|g| {
                    g.id == *gid
                        && g.object == ObjectMatch::Item(id)
                        && g.ops == Ops::READ
                        && !matches!(g.subject, SubjectMatch::Instance(_))
                        && meta
                            .written
                            .as_ref()
                            .is_none_or(|w| w.by == g.subject || g.seq > w.at)
                }) else {
                    return Err(Error::invalid("Read grant changed. Refresh and retry."));
                };
                if keep.insert(g.subject.clone(), g.lifetime).is_some() {
                    return Err(Error::invalid("Choose one grant per application"));
                }
            }
        }
        self.atomically(|state| {
            state
                .vault
                .update_item(&id, Some(&edit.label), attrs, edit.value.as_ref(), None)?;
            if edit.value.is_some() {
                state.grants.forget(&state.vault, ObjectMatch::Item(id))?;
                state.vault.mark_written(
                    &id,
                    Written {
                        by: cx.caller.subject.matcher(),
                        at: state.grants.clock(),
                    },
                )?;
                for (subject, life) in keep {
                    let grant = state.grants.assign_read(&state.vault, subject, id, life)?;
                    let mut granted = cx.record("GrantLookup", "ok");
                    granted.items.push(id);
                    granted.grant = Some(grant.id);
                    state.record(granted)?;
                }
            }
            state.record(record)
        })?;
        if edit.value.is_some() {
            self.lookups.rotated(id);
        }
        self.emit(Event::ItemChanged(ItemEvent { id, collection }));
        Ok(Reply::Item(self.item_ref(cx, id, collection)?))
    }
}
