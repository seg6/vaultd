//! Exact, caller-specific aliases for otherwise unsuccessful searches.
//! An alias only selects an item. Every read still goes through get_secret.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use vaultd_proto::frame::{decode, encode_large};
use vaultd_proto::{
    Attrs, Channel, ConnectionInfo, Id, Lifetime, Lookup, LookupCall, LookupStatus, ObjectMatch,
    Ops, Reply, SSH_KEY_TYPE, StoreState, SubjectMatch, is_private_key,
};

use crate::core::{Cx, State, note};
use crate::error::{Error, Result};
use crate::vault::{Vault, now};

const SEALED: &str = "lookup-connections-v1";
const WINDOW: Duration = Duration::from_secs(60);
const MAX_OBSERVATIONS: usize = 16;
pub(crate) const MAX_CONNECTIONS: usize = 256;

struct Watch {
    subject: SubjectMatch,
    start: Instant,
    observed: Vec<Lookup>,
}

struct Pending {
    instance: u64,
    item: Id,
    connection: Id,
    at: Instant,
}

#[derive(Default)]
pub(crate) struct Lookups {
    watches: HashMap<u64, Watch>,
    routes: Vec<ConnectionInfo>,
    // Most recent matching search per (process, item). Advisory only.
    pending: VecDeque<Pending>,
}

fn eligible(attrs: &Attrs) -> bool {
    !attrs.is_empty()
        && !is_private_key(attrs)
        && attrs.len() <= 32
        && attrs.iter().all(|(k, v)| {
            !k.trim().is_empty()
                && k.len() <= 256
                && v.len() <= 1024
                && !k.chars().chain(v.chars()).any(char::is_control)
        })
        && attrs.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() <= 3072
}

fn target(vault: &Vault, lookup: &Lookup, item: Id) -> Result<Id> {
    let col = vault.item_collection(&item)?;
    if lookup.collection.is_some_and(|id| id != col) {
        return Err(Error::invalid(
            "Choose a secret in the requested collection",
        ));
    }
    personal(vault, item)?;
    Ok(col)
}

fn personal(vault: &Vault, item: Id) -> Result<()> {
    check_owner(&vault.item_meta(&item)?)
}

pub(crate) fn check_owner(meta: &vaultd_proto::ItemMeta) -> Result<()> {
    if meta.owner.is_some() || is_private_key(&meta.attrs) || meta.content_type == SSH_KEY_TYPE {
        return Err(Error::Denied(
            "Only personal credentials can be connected".into(),
        ));
    }
    Ok(())
}

fn connection(lookup: Lookup, item: Id) -> ConnectionInfo {
    ConnectionInfo {
        lookup,
        item,
        matches: 0,
        releases: 0,
        last_release: None,
        conflict: false,
    }
}

impl Lookups {
    pub(crate) fn rotated(&mut self, id: Id) {
        self.pending.retain(|p| p.item != id);
        for r in self.routes.iter_mut().filter(|r| r.item == id) {
            r.matches = 0;
            r.releases = 0;
            r.last_release = None;
        }
    }

    /// Read the persisted table even if a cached table is already live.
    pub(crate) fn read(vault: &Vault) -> Result<Self> {
        let Some(data) = vault.sealed_get(SEALED)? else {
            return Ok(Self::default());
        };
        let saved: Vec<(Lookup, Id)> = decode(&data).map_err(|_| Error::Corrupt("lookups"))?;
        if saved.len() > MAX_CONNECTIONS {
            return Err(Error::Corrupt("lookup count"));
        }
        let mut ids = std::collections::HashSet::new();
        let mut keys = std::collections::BTreeSet::new();
        for (q, item) in &saved {
            if !eligible(&q.attrs)
                || matches!(q.subject, SubjectMatch::Instance(_))
                || !ids.insert(q.id)
                || !keys.insert((&q.subject, q.collection, &q.attrs))
            {
                return Err(Error::Corrupt("lookup binding"));
            }
            target(vault, q, *item).map_err(|_| Error::Corrupt("lookup target"))?;
        }
        Ok(Self {
            routes: saved
                .into_iter()
                .map(|(q, item)| connection(q, item))
                .collect(),
            ..Self::default()
        })
    }

    fn save(vault: &Vault, routes: &[ConnectionInfo]) -> Result<()> {
        let saved: Vec<_> = routes.iter().map(|r| (&r.lookup, r.item)).collect();
        vault.sealed_put(SEALED, &encode_large(&saved)?)
    }

    pub(crate) fn listen(&mut self, id: u64, subject: SubjectMatch) -> Result<Reply> {
        self.sweep();
        if self.watches.len() >= 16 && !self.watches.contains_key(&id) {
            return Err(Error::RateLimited(
                "Too many active lookup listeners".into(),
            ));
        }
        self.watches.insert(
            id,
            Watch {
                subject,
                start: Instant::now(),
                observed: Vec::new(),
            },
        );
        Ok(Reply::Done)
    }

    pub(crate) fn sweep(&mut self) {
        // Leave time after listening for review and another authentication.
        self.watches.retain(|_, w| w.start.elapsed() < WINDOW * 5);
        self.pending.retain(|p| p.at.elapsed() < WINDOW);
    }

    pub(crate) fn stop(&mut self, id: u64) {
        self.watches.remove(&id);
    }

    fn status(&self, id: u64) -> Reply {
        let w = self.watches.get(&id);
        Reply::Lookups(LookupStatus {
            listening: w.map(|w| w.subject.clone()),
            remaining: w.map_or(0, |w| {
                WINDOW.as_secs().saturating_sub(w.start.elapsed().as_secs())
            }),
            observed: w.map(|w| w.observed.clone()).unwrap_or_default(),
            connections: self.routes.clone(),
        })
    }

    pub(crate) fn route(
        &mut self,
        vault: &Vault,
        cx: &Cx<'_>,
        collection: Option<Id>,
        attrs: &Attrs,
        found: &mut Vec<(Id, Id)>,
    ) -> Result<()> {
        if cx.session.channel() != Channel::Relayed
            || cx.caller.portal_app.is_some()
            || vault.state() != StoreState::Unlocked
            || !eligible(attrs)
        {
            return Ok(());
        }
        let subject = cx.caller.subject;
        if let Some(r) = self.routes.iter_mut().find(|r| {
            r.lookup.collection == collection
                && r.lookup.attrs == *attrs
                && subject.matches(&r.lookup.subject)
        }) {
            self.pending
                .retain(|p| p.instance != subject.instance || p.item != r.item);
            // Never replace an application's own credential or let it silently shadow an alias.
            r.conflict = !found.is_empty();
            if r.conflict {
                return Err(Error::Denied(
                    "A stored credential conflicts with this connected lookup".into(),
                ));
            }
            let col = target(vault, &r.lookup, r.item)?;
            found.push((r.item, col));
            r.matches = r.matches.saturating_add(1);
            if self.pending.len() >= 256 {
                self.pending.pop_front();
            }
            self.pending.push_back(Pending {
                instance: subject.instance,
                item: r.item,
                connection: r.lookup.id,
                at: Instant::now(),
            });
        } else if found.is_empty() {
            for w in self.watches.values_mut() {
                if w.start.elapsed() < WINDOW
                    && subject.matches(&w.subject)
                    && w.observed.len() < MAX_OBSERVATIONS
                    && !w
                        .observed
                        .iter()
                        .any(|q| q.collection == collection && q.attrs == *attrs)
                {
                    w.observed.push(Lookup {
                        id: Id::random(),
                        subject: w.subject.clone(),
                        collection,
                        attrs: attrs.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    pub(crate) fn released(&mut self, cx: &Cx<'_>, item: Id) {
        if cx.session.channel() != Channel::Relayed || cx.caller.portal_app.is_some() {
            return;
        }
        let subject = cx.caller.subject;
        for n in (0..self.pending.len()).rev() {
            let p = &self.pending[n];
            if p.instance == subject.instance
                && p.item == item
                && p.at.elapsed() < WINDOW
                && let Some(r) = self.routes.iter_mut().find(|r| {
                    r.lookup.id == p.connection
                        && r.item == item
                        && subject.matches(&r.lookup.subject)
                })
            {
                r.releases = r.releases.saturating_add(1);
                r.last_release = Some(now());
                self.pending.remove(n);
                break;
            }
        }
    }
}

impl State {
    /// Stage changes separately. A failure on the very first SQL statement
    /// leaves SQLite's change counter unchanged.
    fn change_routes<T>(
        &mut self,
        routes: Vec<ConnectionInfo>,
        work: impl FnOnce(&mut State) -> Result<T>,
    ) -> Result<T> {
        let result = self.atomically(|state| {
            Lookups::save(&state.vault, &routes)?;
            work(state)
        })?;
        self.lookups
            .pending
            .retain(|p| routes.iter().any(|r| r.lookup.id == p.connection));
        self.lookups.routes = routes;
        self.invalidate_inventory();
        Ok(result)
    }

    pub(crate) fn removing_items<T>(
        &mut self,
        items: &[Id],
        work: impl FnOnce(&mut State) -> Result<T>,
    ) -> Result<T> {
        if self.lookups.routes.iter().all(|r| !items.contains(&r.item)) {
            return self.atomically(work);
        }
        let mut routes = self.lookups.routes.clone();
        routes.retain(|r| !items.contains(&r.item));
        self.change_routes(routes, work)
    }

    pub(crate) fn lookup_manager(&self, cx: &Cx<'_>) -> Result<()> {
        if cx.session.channel() != Channel::Direct {
            return Err(Error::Denied(
                "Lookup management requires a direct connection".into(),
            ));
        }
        self.require_unlocked()?;
        cx.require_fresh()
    }

    pub(crate) fn lookup(&mut self, cx: &Cx<'_>, call: LookupCall) -> Result<Reply> {
        self.lookup_manager(cx)?;
        let client = cx.session.sink.id();
        match call {
            LookupCall::Listen { .. } => Err(Error::invalid("Lookup identity was not resolved")),
            LookupCall::Stop => {
                self.lookups.stop(client);
                Ok(Reply::Done)
            }
            LookupCall::Status => Ok(self.lookups.status(client)),
            LookupCall::Connect {
                observation,
                target,
                read,
            } => {
                self.check_personal(cx, target)?;
                let item = target.id;
                let q = self
                    .lookups
                    .watches
                    .get(&client)
                    .and_then(|w| w.observed.iter().find(|q| q.id == observation))
                    .ok_or(Error::NotFound("Observed lookup (detect again)"))?
                    .clone();
                if self.lookups.routes.len() >= MAX_CONNECTIONS {
                    return Err(Error::invalid("Too many lookup connections"));
                }
                if self.lookups.routes.iter().any(|r| {
                    r.lookup.subject == q.subject
                        && r.lookup.collection == q.collection
                        && r.lookup.attrs == q.attrs
                }) {
                    return Err(Error::Exists("Lookup connection"));
                }
                self.save_connection(cx, q, item, read, true)?;
                self.lookups.stop(client);
                Ok(Reply::Done)
            }
            LookupCall::Grant {
                connection,
                target,
                read,
            } => {
                self.check_personal(cx, target)?;
                let r = self.lookup_by_id(connection)?;
                if target.id != r.item {
                    return Err(Error::invalid("Connection target changed"));
                }
                self.save_connection(cx, r.lookup.clone(), r.item, Some(read), false)?;
                Ok(Reply::Done)
            }
            LookupCall::Disconnect { connection, revoke } => {
                let r = self.lookup_by_id(connection)?;
                if let Some(id) = revoke
                    && !self.grants.list().iter().any(|g| {
                        g.id == id
                            && g.subject == r.lookup.subject
                            && g.object == ObjectMatch::Item(r.item)
                            && g.ops == Ops::READ
                    })
                {
                    return Err(Error::invalid("Grant does not match the connection"));
                }
                let mut record = cx.record("DisconnectLookup", "ok");
                record.items.push(r.item);
                note(&mut record, format!("lookup {connection}"));
                let mut routes = self.lookups.routes.clone();
                routes.retain(|r| r.lookup.id != connection);
                self.change_routes(routes, |state| {
                    if let Some(id) = revoke {
                        state.grants.revoke(&state.vault, &id)?;
                        record.grant = Some(id);
                    }
                    state.record(record)
                })?;
                Ok(Reply::Done)
            }
        }
    }

    fn lookup_by_id(&self, id: Id) -> Result<&ConnectionInfo> {
        self.lookups
            .routes
            .iter()
            .find(|r| r.lookup.id == id)
            .ok_or(Error::NotFound("Lookup connection"))
    }

    fn save_connection(
        &mut self,
        cx: &Cx<'_>,
        q: Lookup,
        item: Id,
        read: Option<Lifetime>,
        create: bool,
    ) -> Result<()> {
        let col = target(&self.vault, &q, item)?;
        if !self.vault.find(&q.attrs, q.collection.as_ref())?.is_empty() {
            return Err(Error::Exists("Matching credential"));
        }
        if let Some(life) = read {
            self.may_assign(cx)?;
            if life == Lifetime::Process {
                return Err(Error::invalid(
                    "Choose one read, session, or persistent access",
                ));
            }
            let written = self.vault.item_meta(&item)?.written;
            if self.grants.list().iter().any(|g| {
                g.subject == q.subject
                    && g.covers(item, col, written.as_ref(), vaultd_proto::Op::Read)
            }) {
                return Err(Error::Exists(
                    "Read grant (review existing permissions first)",
                ));
            }
        }
        let mut record = cx.record(
            if create {
                "ConnectLookup"
            } else {
                "GrantLookup"
            },
            "ok",
        );
        record.items.push(item);
        note(&mut record, format!("lookup {}", q.id));
        let subject = q.subject.clone();
        let grant = |state: &mut State| {
            if let Some(lifetime) = read {
                let grant = state
                    .grants
                    .assign_read(&state.vault, subject, item, lifetime)?;
                record.grant = Some(grant.id);
            }
            state.record(record)
        };
        if create {
            let mut routes = self.lookups.routes.clone();
            routes.push(connection(q, item));
            self.change_routes(routes, grant)
        } else {
            self.atomically(grant)
        }
    }
}
