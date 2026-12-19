//! The core assigns application ownership using the connecting subject.
//! Public labels, application attributes and arguments are never authority.

use crate::core::{Cx, State};
use crate::error::{Error, Result};
use crate::subject::Subject;
use vaultd_proto::{Attrs, Channel, Id, ItemMeta, StoreState, SubjectMatch, is_private_key};

pub(crate) fn stable(subject: &Subject) -> Result<SubjectMatch> {
    match subject.matcher() {
        SubjectMatch::Instance(_) => Err(Error::Denied(
            "cannot identify this application reliably. Restart it after updates or use an application-specific portal.".into(),
        )),
        identity => Ok(identity),
    }
}

pub(crate) fn portal_key(cx: &Cx<'_>, attrs: &Attrs) -> bool {
    cx.caller.portal_app.is_some_and(|app| {
        attrs
            .get("xdg:schema")
            .is_some_and(|s| s == vaultd_proto::PORTAL_KEY_SCHEMA)
            && attrs.get("app_id").is_some_and(|id| id == app)
    })
}

fn executable(identity: &SubjectMatch) -> Option<&str> {
    match identity {
        SubjectMatch::Package { exe, .. } | SubjectMatch::Digest { exe, .. } => Some(exe),
        _ => None,
    }
}

/// A changed binary at the same path may still need its old key.
/// Asking it to start over silently would strand its existing profile.
fn changed(old: &SubjectMatch, current: &SubjectMatch) -> bool {
    old != current && executable(old).is_some() && executable(old) == executable(current)
}

pub(crate) fn owns(meta: &ItemMeta, identity: &SubjectMatch) -> bool {
    !matches!(identity, SubjectMatch::Instance(_)) && meta.owner.as_ref() == Some(identity)
}

fn check_identity(meta: &ItemMeta, identity: &SubjectMatch) -> Result<()> {
    if let Some(owner) = &meta.owner {
        if changed(owner, identity) {
            return Err(Error::Denied("application identity changed at this path. Review its existing key with vaultctl apps.".into()));
        }
    } else if meta
        .written
        .as_ref()
        .is_some_and(|w| &w.by == identity || changed(&w.by, identity))
    {
        return Err(Error::Denied(
            "existing application key has no verified owner. Assign it explicitly before retrying."
                .into(),
        ));
    }
    Ok(())
}

impl State {
    /// Scope both exact and subset queries, including enumeration. A direct
    /// authenticated operator can inspect all bindings. Relays never inherit
    /// that exception. The locked index is only a routing hint.
    pub(crate) fn scope_keys(
        &self,
        cx: &Cx<'_>,
        items: &mut Vec<(Id, Id)>,
        attrs: Option<&Attrs>,
    ) -> Result<()> {
        let subject = cx.caller.subject;
        let identity = subject.matcher();
        let targeted = attrs.is_some_and(is_private_key);
        let portal = attrs.is_some_and(|a| portal_key(cx, a));
        let direct = cx.session.channel() == Channel::Direct;
        let generic = matches!(identity, SubjectMatch::Instance(_));
        if direct && cx.is_fresh() && (!targeted || generic) {
            return Ok(());
        }
        if targeted && direct && generic {
            cx.require_fresh()?;
        }
        if targeted || portal {
            stable(subject)?;
        }
        if items.is_empty() {
            return Ok(());
        }
        let private = self.vault.private_ids()?;
        if direct && generic && items.iter().any(|(id, _)| private.contains(id)) {
            cx.require_fresh()?;
        }
        if self.vault.state() == StoreState::Locked {
            let mine = self.vault.locked_private_ids(&identity)?;
            items.retain(|(id, _)| !private.contains(id) || mine.contains(id));
            return Ok(());
        }
        let mut visible = Vec::with_capacity(items.len());
        let mut unavailable = false;
        let mut exact = 0;
        for &(id, col) in items.iter() {
            if private.contains(&id) || portal {
                let meta = self.vault.item_meta(&id)?;
                if targeted || portal {
                    check_identity(&meta, &identity)?;
                }
                if !owns(&meta, &identity) {
                    // A distinct application's key cannot shadow the portal.
                    // An unassigned import may be its only existing key.
                    unavailable |= portal && meta.owner.is_none();
                    continue;
                }
                if portal && self.item_ref(cx, id, col)?.access != vaultd_proto::Access::Granted {
                    return Err(Error::Denied(
                        "portal key permission was revoked. Restore access before retrying.".into(),
                    ));
                }
                if attrs == Some(&meta.attrs) {
                    exact += 1;
                }
            }
            visible.push((id, col));
        }
        if portal && visible.is_empty() && unavailable {
            return Err(Error::Denied(
                "an existing portal key is inaccessible. Restore its permission before retrying."
                    .into(),
            ));
        }
        if (portal && visible.len() > 1) || (targeted && exact > 1) {
            return Err(Error::invalid(
                "several keys match this application. Review them by item ID.",
            ));
        }
        *items = visible;
        Ok(())
    }

    /// An assignment must not leave the caller with two indistinguishable
    /// keys, even when they live in different collections.
    pub(crate) fn ensure_unique_binding(
        &self,
        id: Id,
        attrs: &Attrs,
        owner: &SubjectMatch,
    ) -> Result<()> {
        for (other, _) in self.vault.find(attrs, None)? {
            if other != id {
                let meta = self.vault.item_meta(&other)?;
                if meta.attrs == *attrs && owns(&meta, owner) {
                    return Err(Error::Exists("application key for this identity"));
                }
            }
        }
        Ok(())
    }

    /// Called while holding the same state lock as creation. A matching
    /// key in another application's namespace is never a replacement target.
    pub(crate) fn private_target(
        &self,
        cx: &Cx<'_>,
        collection: &Id,
        attrs: &Attrs,
    ) -> Result<Option<Id>> {
        let identity = stable(cx.caller.subject)?;
        let mut found = None;
        for (id, col) in self.vault.find(attrs, None)? {
            let meta = self.vault.item_meta(&id)?;
            if meta.attrs != *attrs {
                continue;
            }
            check_identity(&meta, &identity)?;
            if owns(&meta, &identity) && (col != *collection || found.replace(id).is_some()) {
                return Err(Error::invalid(
                    "a matching application key already exists. Review it by item ID.",
                ));
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::tests::subject;
    use vaultd_proto::Class;

    #[test]
    fn ambiguous_executables_never_acquire_a_private_namespace() {
        for class in [Class::Opaque, Class::Interpreter] {
            assert!(stable(&subject(class, 42)).is_err());
        }
        let old = SubjectMatch::Digest {
            exe: "/opt/app".into(),
            sha256: "before".into(),
        };
        let new = SubjectMatch::Digest {
            exe: "/opt/app".into(),
            sha256: "after".into(),
        };
        assert!(changed(&old, &new));
        assert!(!changed(&old, &old));
    }
}
