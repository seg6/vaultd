//! Display identities and recorded permissions. Never a source of authorization.

use super::*;
use std::path::Path;
use vaultd_proto::{ConnectionInfo, ObjectMatch, Ops, shown::short};
use vaultd_proto::{GrantInfo, Lookup, Op, SubjectMatch};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub(super) enum Section {
    #[default]
    Secrets,
    Apps,
    All,
    Collection(Id),
    Requests,
    Activity,
    Security,
    Settings,
}

pub fn safe(s: &str) -> String {
    s.chars().flat_map(char::escape_default).collect()
}

pub fn personal(it: &VisibleItem) -> bool {
    let meta = &it.meta;
    it.revision.is_some()
        && it.access == vaultd_proto::Access::Granted
        && meta.owner.is_none()
        && !vaultd_proto::is_private_key(&meta.attrs)
        && meta.content_type != vaultd_proto::SSH_KEY_TYPE
}

pub fn label(it: &VisibleItem) -> String {
    if it.meta.label.is_empty() {
        "Untitled".into()
    } else {
        safe(&it.meta.label)
    }
}

pub fn collection(inv: &Inventory, id: Id) -> String {
    inv.collections
        .iter()
        .find(|c| c.id == id)
        .and_then(|c| c.label.as_deref())
        .map(safe)
        .unwrap_or_else(|| short(&id))
}

pub fn app_name(s: &SubjectMatch) -> String {
    safe(&vaultd_proto::application::subject_name(s))
}

pub fn path(s: &SubjectMatch) -> String {
    match s {
        SubjectMatch::Package { exe, .. } | SubjectMatch::Digest { exe, .. } => safe(exe),
        SubjectMatch::Sandbox { engine, app_id } => format!("{} / {}", safe(engine), safe(app_id)),
        SubjectMatch::Instance(_) => "Process only".into(),
    }
}

pub fn apps(d: &Snapshot) -> Vec<vaultd_proto::application::Application> {
    let mut list = d.applications.keys().cloned().collect::<Vec<_>>();
    list.sort_by_cached_key(|a| d.applications[a].name.to_lowercase());
    list
}

pub fn period(life: Option<Lifetime>) -> &'static str {
    match life {
        None => "Use existing policy",
        Some(Lifetime::Once) => "One read",
        Some(Lifetime::Process) => "Until process exits",
        Some(Lifetime::Session) => "Until vault locks",
        Some(Lifetime::Persistent) => "Until revoked",
    }
}

pub fn resolve(input: &str) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let input = input.trim();
    let path = Path::new(input);
    let p = if path.is_absolute() {
        path.to_owned()
    } else if input.is_empty() || input.contains('/') {
        return None;
    } else {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .filter(|d| d.is_absolute())
            .map(|dir| dir.join(input))
            .find(|p| {
                p.metadata()
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })?
    };
    let meta = p.metadata().ok()?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return None;
    }
    p.canonicalize().ok()?.to_str().map(String::from)
}

pub fn covers(it: &VisibleItem, g: &GrantInfo, op: Op) -> bool {
    g.covers(it.id, it.collection, it.meta.written.as_ref(), op)
}

pub fn grants_for<'a>(it: &VisibleItem, d: &'a Snapshot) -> impl Iterator<Item = &'a GrantInfo> {
    d.grants.iter().filter(|g| {
        vaultd_proto::application::restriction(&it.meta, &g.subject, Op::Read).is_none()
            && covers(it, g, Op::Read)
    })
}

pub fn matching<'a>(d: &'a Snapshot, it: &VisibleItem, q: &Lookup) -> Option<&'a GrantInfo> {
    grants_for(it, d)
        .filter(|g| g.subject == q.subject)
        .max_by_key(|g| g.lifetime)
}

impl Inventory {
    pub fn item(&self, id: Id) -> Option<&VisibleItem> {
        self.items.iter().find(|it| it.id == id)
    }

    pub fn target(&self, id: Id) -> Option<PersonalTarget> {
        let it = self.item(id).filter(|it| personal(it))?;
        Some(PersonalTarget {
            id,
            revision: it.revision?,
        })
    }
}

pub fn removable<'a>(d: &'a Snapshot, c: &ConnectionInfo) -> Option<&'a GrantInfo> {
    let item = d.inventory.item(c.item)?;
    grants_for(item, d).find(|g| {
        g.subject == c.lookup.subject && g.object == ObjectMatch::Item(c.item) && g.ops == Ops::READ
    })
}

pub fn owner_label(it: &VisibleItem) -> String {
    let meta = &it.meta;
    if let Some(owner) = &meta.owner {
        if let Some(app) = vaultd_proto::application::Application::of(meta)
            && let Some(id) = app.client
        {
            return format!("{} ({})", safe(&id), app.source.label());
        }
        return app_name(owner);
    }
    if it.access != vaultd_proto::Access::Granted {
        return "Unavailable".into();
    }
    if personal(it) && meta.attrs.contains_key("vaultd:personal") {
        "You".into()
    } else {
        "Unassigned".into()
    }
}

pub fn grant_scope(g: &GrantInfo) -> &'static str {
    match g.object {
        ObjectMatch::Item(_) => "This item",
        ObjectMatch::Collection(_) => "Entire collection",
    }
}
