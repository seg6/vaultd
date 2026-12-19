//! Display attribution and permission evidence for management clients.
//! Only SubjectMatch participates in authorization.

use crate::{
    AuditEntry, GrantInfo, Id, ItemMeta, LookupStatus, ObjectMatch, Op, PORTAL_KEY_SCHEMA,
    SSH_KEY_TYPE, SubjectMatch, is_browser_key, is_private_key, shown,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Application {
    pub holder: SubjectMatch,
    pub client: Option<String>,
    pub source: Source,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Native,
    Sandbox,
    Process,
    Portal,
    Reported,
    Broker,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Sandbox => "sandbox",
            Self::Process => "process",
            Self::Portal => "portal",
            Self::Reported => "reported",
            Self::Broker => "broker",
        }
    }
}

pub fn broker(subject: &SubjectMatch) -> bool {
    match subject {
        SubjectMatch::Package { exe, .. } | SubjectMatch::Digest { exe, .. } => matches!(
            exe.as_str(),
            "/usr/lib/xdg-desktop-portal"
                | "/usr/libexec/xdg-desktop-portal"
                | "/usr/lib/xdg-desktop-portal/xdg-desktop-portal"
        ),
        _ => false,
    }
}

/// Account for each native broker across all reported client IDs.
pub fn actor(subject: &crate::SubjectSummary) -> &str {
    if subject.engine.is_some() {
        subject.app_id.as_deref().unwrap_or(&subject.exe)
    } else {
        &subject.exe
    }
}

pub fn actor_name(record: &crate::AuditRecord) -> String {
    if let Some(portal) = record.portal.as_ref().filter(|p| p.service_owner) {
        return portal.app_id.clone();
    }
    let Some(subject) = &record.subject else {
        return "vaultd".into();
    };
    if subject.engine.is_some() {
        return shown::program(Some(subject)).to_owned();
    }
    if subject.exe.is_empty() {
        format!("process {}", subject.pid)
    } else {
        shown::file_name(&subject.exe).to_owned()
    }
}

pub fn subject_name(s: &SubjectMatch) -> String {
    match s {
        SubjectMatch::Package { exe, .. } | SubjectMatch::Digest { exe, .. } => {
            shown::file_name(exe).to_owned()
        }
        SubjectMatch::Sandbox { app_id, .. } => app_id.clone(),
        SubjectMatch::Instance(i) => format!("Process {i}"),
    }
}

pub fn kind(m: &ItemMeta) -> &'static str {
    if m.content_type == SSH_KEY_TYPE {
        "SSH key"
    } else if is_browser_key(&m.attrs) {
        "browser key"
    } else if m
        .attrs
        .get("xdg:schema")
        .is_some_and(|s| s == PORTAL_KEY_SCHEMA)
    {
        "portal key"
    } else if m.attrs.contains_key("vaultd:personal") && m.owner.is_none() {
        "personal"
    } else {
        "credential"
    }
}

impl Application {
    pub fn direct(holder: &SubjectMatch) -> Self {
        let source = match holder {
            SubjectMatch::Instance(_) => Source::Process,
            SubjectMatch::Sandbox { .. } => Source::Sandbox,
            _ if broker(holder) => Source::Broker,
            _ => Source::Native,
        };
        Self {
            holder: holder.clone(),
            client: None,
            source,
        }
    }

    pub fn of(m: &ItemMeta) -> Option<Self> {
        let owner = m.owner.as_ref()?;
        let mut app = Self::direct(owner);
        if broker(owner)
            && m.attrs
                .get("xdg:schema")
                .is_some_and(|schema| schema == PORTAL_KEY_SCHEMA)
            && let Some(id) = m.attrs.get("app_id").filter(|s| valid_id(s))
        {
            app.client = Some(id.clone());
            app.source = if m.portal.as_ref() == Some(id) && m.creator.as_ref() == Some(owner) {
                Source::Portal
            } else {
                Source::Reported
            };
        }
        Some(app)
    }

    pub fn name(&self) -> String {
        match (&self.client, self.source) {
            (Some(id), Source::Portal) => desktop_name(id).unwrap_or_else(|| id.clone()),
            (Some(id), _) => id.clone(),
            _ => subject_name(&self.holder),
        }
    }

    pub fn matches(&self, text: &str) -> bool {
        if self.name().eq_ignore_ascii_case(text) || self.client.as_deref() == Some(text) {
            return true;
        }
        if self.client.is_some() {
            return false;
        }
        match &self.holder {
            SubjectMatch::Package { exe, name } => exe == text || name == text,
            SubjectMatch::Digest { exe, .. } => exe == text,
            _ => false,
        }
    }

    pub fn related(&self, entry: &AuditEntry) -> bool {
        let Some(s) = &entry.record.subject else {
            return false;
        };
        if !s.identifies(&self.holder) {
            return false;
        }
        if broker(&self.holder) {
            let id = entry
                .record
                .portal
                .as_ref()
                .map(|p| &p.app_id)
                .or(s.app_id.as_ref());
            let observed = entry
                .record
                .portal
                .as_ref()
                .is_some_and(|p| p.service_owner);
            return id == self.client.as_ref() && observed == (self.source == Source::Portal);
        }
        true
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

// Read names only from regular desktop files for the exact ID. Never launch
// anything or use the name in place of the ID when reviewing a permission.
fn desktop_name(id: &str) -> Option<String> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt, path::PathBuf, sync::Mutex};
    if !valid_id(id) {
        return None;
    }
    static NAMES: Mutex<BTreeMap<String, Option<String>>> = Mutex::new(BTreeMap::new());
    if let Some(name) = NAMES.lock().ok()?.get(id) {
        return name.clone();
    }
    let mut roots = vec![
        PathBuf::from("/var/lib/flatpak/exports/share"),
        PathBuf::from("/usr/share"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join(".local/share/flatpak/exports/share"));
    }
    let names = roots
        .into_iter()
        .filter_map(|root| {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
                .open(root.join("applications").join(format!("{id}.desktop")))
                .ok()?;
            if !file.metadata().ok()?.is_file() {
                return None;
            }
            let mut text = String::new();
            file.take(65536).read_to_string(&mut text).ok()?;
            text.lines()
                .skip_while(|line| *line != "[Desktop Entry]")
                .skip(1)
                .take_while(|line| !line.starts_with('['))
                .find_map(|line| line.strip_prefix("Name="))
                .filter(|n| !n.is_empty() && n.len() <= 120 && !n.chars().any(char::is_control))
                .map(str::to_owned)
        })
        .collect::<BTreeSet<_>>();
    let name = if names.len() == 1 {
        names.into_iter().next()
    } else {
        None
    };
    let mut cache = NAMES.lock().ok()?;
    if cache.len() < 1024 {
        cache.insert(id.to_owned(), name.clone());
    }
    name
}

#[derive(Default, Debug, Serialize)]
pub struct Associations {
    pub name: String,
    pub items: BTreeSet<Id>,
    pub grants: BTreeSet<Id>,
    pub connections: BTreeSet<Id>,
    #[serde(skip)]
    collections: BTreeSet<Id>,
}

impl Associations {
    /// Other holders and inherited permissions are relevant at inspection
    /// time, but must never increase the application's own grant count.
    pub fn relevant(&self, g: &GrantInfo) -> bool {
        self.grants.contains(&g.id)
            || match g.object {
                ObjectMatch::Item(id) => self.items.contains(&id),
                ObjectMatch::Collection(id) => self.collections.contains(&id),
            }
    }

    pub fn activity(&self, app: &Application, entry: &AuditEntry) -> bool {
        app.related(entry)
            || entry.record.items.iter().any(|id| self.items.contains(id))
            || entry
                .record
                .grant
                .is_some_and(|id| self.grants.contains(&id))
    }
}

pub fn applications<'a>(
    items: impl Iterator<Item = (Id, Id, &'a ItemMeta)>,
    grants: &[GrantInfo],
    lookups: &LookupStatus,
    brokers: bool,
) -> BTreeMap<Application, Associations> {
    let mut groups = BTreeMap::<Application, Associations>::new();
    let mut owners = BTreeMap::new();
    for (id, collection, m) in items {
        if let Some(mut app) = Application::of(m) {
            if brokers {
                app = Application::direct(&app.holder)
            }
            let group = groups.entry(app.clone()).or_default();
            group.items.insert(id);
            group.collections.insert(collection);
            owners.insert(id, app);
        }
    }
    for g in grants {
        let app = match g.object {
            ObjectMatch::Item(id) => owners.get(&id).filter(|a| a.holder == g.subject).cloned(),
            ObjectMatch::Collection(_) => None,
        }
        .unwrap_or_else(|| Application::direct(&g.subject));
        groups.entry(app).or_default().grants.insert(g.id);
    }
    for c in &lookups.connections {
        groups
            .entry(Application::direct(&c.lookup.subject))
            .or_default()
            .connections
            .insert(c.lookup.id);
    }
    for (app, group) in &mut groups {
        group.name = app.name();
    }
    groups
}

#[derive(Clone, Copy, Debug)]
pub enum Evidence<'a> {
    Private,
    Signing,
    Recorded(&'a GrantInfo),
    EarlierValue,
    None,
}

pub fn restriction(m: &ItemMeta, s: &SubjectMatch, op: Op) -> Option<Evidence<'static>> {
    if is_private_key(&m.attrs)
        && (matches!(s, SubjectMatch::Instance(_)) || m.owner.as_ref() != Some(s))
    {
        Some(Evidence::Private)
    } else if m.content_type == SSH_KEY_TYPE && op == Op::Read {
        Some(Evidence::Signing)
    } else {
        None
    }
}

pub fn explain<'a>(
    id: Id,
    collection: Id,
    m: &ItemMeta,
    grants: &'a [GrantInfo],
    s: &SubjectMatch,
    op: Op,
) -> Evidence<'a> {
    if let Some(reason) = restriction(m, s, op) {
        return reason;
    }
    let mut matched = Evidence::None;
    for g in grants.iter().filter(|g| &g.subject == s) {
        if g.covers(id, collection, m.written.as_ref(), op) {
            return Evidence::Recorded(g);
        }
        if g.covers(id, collection, None, op) {
            matched = Evidence::EarlierValue
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConnectionInfo, Lifetime, Lookup, Ops, Origin, Written};

    fn package(exe: &str) -> SubjectMatch {
        SubjectMatch::Package {
            name: shown::file_name(exe).to_owned(),
            exe: exe.into(),
        }
    }

    fn key(owner: &SubjectMatch, app: &str) -> ItemMeta {
        ItemMeta {
            label: "Same label".into(),
            content_type: "application/octet-stream".into(),
            created: 1,
            modified: 1,
            owner: Some(owner.clone()),
            creator: Some(owner.clone()),
            written: None,
            portal: Some(app.into()),
            attrs: [
                ("xdg:schema".into(), PORTAL_KEY_SCHEMA.into()),
                ("app_id".into(), app.into()),
            ]
            .into(),
        }
    }

    fn grant(subject: &SubjectMatch, object: ObjectMatch) -> GrantInfo {
        GrantInfo {
            id: Id::random(),
            subject: subject.clone(),
            object,
            ops: Ops::READ,
            level: None,
            lifetime: Lifetime::Persistent,
            origin: Origin::Admin,
            created: 1,
            last_used: 0,
            uses: 0,
            seq: 2,
        }
    }

    #[test]
    fn broker_clients_and_reported_ids_remain_distinct() {
        let broker = package("/usr/lib/xdg-desktop-portal");
        let native = package("/opt/xdg-desktop-portal");
        let mut old = key(&broker, "org.example.One");
        old.portal = None;
        let items = [
            key(&broker, "org.example.One"),
            key(&broker, "org.example.Two"),
            old,
            key(&native, "org.example.One"),
        ];
        let col = Id::random();
        let data = || {
            items
                .iter()
                .enumerate()
                .map(|(i, m)| (Id([i as u8; 16]), col, m))
        };
        let own = grant(&broker, ObjectMatch::Item(Id([0; 16])));
        let broad = grant(&broker, ObjectMatch::Collection(col));
        let other = grant(&package("/usr/bin/other"), ObjectMatch::Item(Id([0; 16])));
        let grants = [own, broad, other];
        let lookup = package("/usr/bin/reader");
        let status = LookupStatus {
            listening: None,
            remaining: 0,
            observed: vec![],
            connections: vec![ConnectionInfo {
                lookup: Lookup {
                    id: Id::random(),
                    subject: lookup.clone(),
                    collection: None,
                    attrs: Default::default(),
                },
                item: Id::random(),
                matches: 0,
                releases: 0,
                last_release: None,
                conflict: false,
            }],
        };
        let apps = applications(data(), &grants, &status, false);
        let app = |index: usize| Application::of(&items[index]).unwrap();
        assert_eq!(app(0).source, Source::Portal);
        assert_eq!(app(2).source, Source::Reported);
        assert_eq!(app(3).source, Source::Native);
        assert_eq!(apps[&app(0)].grants, BTreeSet::from([grants[0].id]));
        assert!(grants.iter().all(|g| apps[&app(0)].relevant(g)));
        for i in 1..items.len() {
            assert_eq!(apps[&app(i)].items.len(), 1);
            assert!(apps[&app(i)].grants.is_empty());
        }
        assert_eq!(apps[&Application::direct(&lookup)].connections.len(), 1);
        assert_eq!(
            apps[&Application::direct(&broker)].grants,
            BTreeSet::from([grants[1].id])
        );
        let grouped = applications(data(), &grants, &status, true);
        assert_eq!(grouped[&Application::direct(&broker)].items.len(), 3);
    }

    #[test]
    fn private_ownership_and_writer_cutoff_are_distinct_from_scope() {
        let col = Id::random();
        let id = Id::random();
        let app = package("/usr/bin/app");
        let other = package("/usr/bin/writer");
        let mut m = key(&other, "org.example.One");
        let grants = [grant(&app, ObjectMatch::Collection(col))];
        let reason = |m: &ItemMeta| explain(id, col, m, &grants, &app, Op::Read);
        assert!(matches!(reason(&m), Evidence::Private));
        m.attrs.clear();
        assert!(matches!(reason(&m), Evidence::Recorded(_)));
        m.written = Some(Written { by: other, at: 2 });
        assert!(matches!(reason(&m), Evidence::EarlierValue));
        assert!(matches!(
            explain(id, col, &m, &grants, &app, Op::Write),
            Evidence::None
        ));
    }
}
