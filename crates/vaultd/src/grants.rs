//! Standing permissions: this subject may do these things to that object.
//!
//! Persistent grants are stored encrypted, one row each. Everything shorter
//! lives only here and is gone when the store locks. Grants for a single
//! process are keyed on its pidfs instance id, and a pidfd is kept for each
//! such process so its grants can be dropped when it exits.

use std::collections::HashMap;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

use vaultd_proto::frame::{decode, encode};
use vaultd_proto::{GrantInfo, Id, Level, Lifetime, ObjectMatch, Op, Ops, Origin, SubjectMatch};

use crate::error::{Error, Result};
use crate::subject::Subject;
use crate::vault::{Vault, now};

/// How long a single-use grant goes on covering reads of its item, by its
/// process, after the first one.
///
/// "Once" is what the person allowed one request, and a Secret Service
/// client makes one request in more than one call: libsecret reads the
/// secrets with `Service.GetSecrets` and then reads the same item again
/// with `Item.GetSecret`, a few milliseconds apart. A grant spent by the
/// first call refuses the second, right after the person said yes. There
/// is no end of a request the core could wait for (a D-Bus client has no
/// such thing), so the grant lasts a few seconds instead: long enough for
/// one client's sequence of calls, too short to serve a later request.
/// It stays the grant of that process instance, for that item and for
/// reading only, and goes when the process does.
pub const ONCE_WINDOW: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Grants {
    list: Vec<GrantInfo>,
    by_id: HashMap<Id, usize>,
    index: HashMap<ObjectMatch, std::collections::BTreeMap<SubjectMatch, Vec<usize>>>,
    pub(crate) generation: u64,
    watched: HashMap<u64, OwnedFd>,
    /// Single-use grants that have been read with once, and until when
    /// they go on covering reads.
    spent: HashMap<Id, Instant>,
    /// The number of the last grant given. An item that changes hands
    /// notes it, and a grant with a number up to it was given before.
    clock: u64,
}

pub struct NewGrant<'a> {
    pub subject: &'a Subject,
    pub pidfd: BorrowedFd<'a>,
    pub object: ObjectMatch,
    pub ops: Ops,
    pub level: Option<Level>,
    /// Longest lifetime wanted. The subject's class may shorten it.
    pub lifetime: Lifetime,
    pub origin: Origin,
}

fn exited(pidfd: BorrowedFd<'_>) -> bool {
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd, zero timeout. A pidfd becomes readable on exit.
    let ready = unsafe { libc::poll(&mut poll, 1, 0) };
    ready > 0 && poll.revents != 0
}

impl Grants {
    fn push(&mut self, grant: GrantInfo) {
        self.by_id.insert(grant.id, self.list.len());
        self.index
            .entry(grant.object)
            .or_default()
            .entry(grant.subject.clone())
            .or_default()
            .push(self.list.len());
        self.list.push(grant);
        self.generation = self.generation.wrapping_add(1);
    }

    fn reindex(&mut self) {
        self.index.clear();
        self.by_id.clear();
        for (i, g) in self.list.iter().enumerate() {
            self.by_id.insert(g.id, i);
            self.index
                .entry(g.object)
                .or_default()
                .entry(g.subject.clone())
                .or_default()
                .push(i);
        }
        self.spent.retain(|id, _| self.by_id.contains_key(id));
        self.generation = self.generation.wrapping_add(1);
    }

    fn positions(&self, object: ObjectMatch, subject: &SubjectMatch) -> &[usize] {
        self.index
            .get(&object)
            .and_then(|by_subject| by_subject.get(subject))
            .map_or(&[], Vec::as_slice)
    }

    fn candidates<'a>(
        &'a self,
        item: Option<&Id>,
        collection: &Id,
        subject: &SubjectMatch,
    ) -> impl Iterator<Item = &'a GrantInfo> + use<'a> {
        let own = item.map_or(&[][..], |id| {
            self.positions(ObjectMatch::Item(*id), subject)
        });
        own.iter()
            .chain(self.positions(ObjectMatch::Collection(*collection), subject))
            .map(|&i| &self.list[i])
    }

    /// Replaces the table with the stored persistent grants.
    pub fn load(&mut self, vault: &Vault) -> Result<()> {
        self.clear();
        for stored in vault.grants_load()? {
            let Ok(mut grant) = decode::<GrantInfo>(&stored.plain) else {
                eprintln!("vaultd: ignoring grant {} that cannot be parsed", stored.id);
                continue;
            };
            // The row id is what the ciphertext is bound to.
            if grant.id != stored.id || grant.lifetime != Lifetime::Persistent {
                continue;
            }
            grant.last_used = stored.last_used;
            grant.uses = stored.uses;
            self.push(grant);
        }
        // The count in the file is one anybody who can write the file can
        // set. The grants are sealed, so it is never taken to be behind
        // the newest of them: set back, it would number the next change
        // of hands before a grant that was given earlier.
        // Never under 1 either, which is the number of every grant from
        // before they were numbered.
        let newest = self.list.iter().map(|grant| grant.seq).max().unwrap_or(1);
        self.clock = self.clock.max(vault.grant_clock()?).max(newest).max(1);
        Ok(())
    }

    /// The number of the last grant given.
    pub fn clock(&self) -> u64 {
        self.clock
    }

    /// The number of the grant being given now.
    fn tick(&mut self, vault: &Vault) -> Result<u64> {
        let next = self
            .clock
            .checked_add(1)
            .ok_or(Error::Corrupt("grant clock"))?;
        self.advance(vault, next)?;
        Ok(next)
    }

    /// Imported items carry writer sequence numbers even without their grants.
    pub(crate) fn advance(&mut self, vault: &Vault, seq: u64) -> Result<()> {
        if seq == u64::MAX {
            return Err(Error::invalid("grant sequence out of range"));
        }
        if seq > self.clock {
            vault.set_grant_clock(seq)?;
            self.clock = seq;
        }
        Ok(())
    }

    /// Never widen a grant for the previous contents of an item. Giving
    /// it a new sequence would also renew operations nobody approved.
    fn discard_stale(
        &mut self,
        vault: &Vault,
        subject: &SubjectMatch,
        object: ObjectMatch,
        lifetime: Lifetime,
    ) -> Result<()> {
        let ObjectMatch::Item(id) = object else {
            return Ok(());
        };
        let Some(old) = self
            .positions(object, subject)
            .iter()
            .map(|&i| &self.list[i])
            .find(|g| {
                g.object == object
                    && g.subject == *subject
                    && g.lifetime == lifetime
                    && !self.spent.contains_key(&g.id)
            })
        else {
            return Ok(());
        };
        let meta = match vault.item_meta(&id) {
            Ok(meta) => meta,
            Err(Error::NotFound(_)) => return Ok(()),
            Err(err) => return Err(err),
        };
        if let Some(written) = meta.written
            && written.by != *subject
            && old.seq <= written.at
        {
            let stale = old.id;
            self.advance(vault, written.at)?;
            self.revoke(vault, &stale)?;
        }
        Ok(())
    }

    /// Forgets every grant. Persistent ones stay on disk.
    pub fn clear(&mut self) {
        self.list.clear();
        self.reindex();
        self.watched.clear();
        self.spent.clear();
    }

    /// Whether `grant` still covers `op`: a single-use grant that was read
    /// with covers further reads only, and only until its window closes.
    fn live(&self, grant: &GrantInfo, op: Op, now: Instant) -> bool {
        match self.spent.get(&grant.id) {
            Some(until) => op == Op::Read && now < *until,
            None => true,
        }
    }

    pub fn list(&self) -> &[GrantInfo] {
        &self.list
    }

    /// Drops the grants of processes that have exited, and single-use
    /// grants whose window has closed.
    pub fn sweep(&mut self) {
        let now = Instant::now();
        let before = self.list.len();
        let spent = &mut self.spent;
        let list = &mut self.list;
        spent.retain(|id, until| {
            let open = now < *until;
            if !open {
                list.retain(|grant| grant.id != *id);
            }
            open
        });
        self.watched.retain(|instance, pidfd| {
            let subject = SubjectMatch::Instance(*instance);
            if exited(pidfd.as_fd()) {
                list.retain(|grant| grant.subject != subject);
                spent.retain(|id, _| list.iter().any(|grant| grant.id == *id));
                return false;
            }
            list.iter().any(|grant| grant.subject == subject)
        });
        if self.list.len() != before {
            self.reindex();
        }
    }

    /// A grant letting `subject` perform `op`, preferring the longest-lived
    /// so a single-use grant is not spent when a standing one would do.
    ///
    /// With `after`, only a grant given after the one of that number: what
    /// a read of an item that has since become another program's goes by.
    pub fn find(
        &self,
        subject: &Subject,
        item: Option<&Id>,
        collection: &Id,
        op: Op,
        after: Option<u64>,
    ) -> Option<&GrantInfo> {
        let identity = subject.matcher();
        let instance = SubjectMatch::Instance(subject.instance);
        let now = Instant::now();
        self.candidates(item, collection, &identity)
            .chain(self.candidates(item, collection, &instance))
            .filter(|grant| grant.ops.allows(op) && self.live(grant, op, now))
            .filter(|grant| after.is_none_or(|at| grant.seq > at))
            .max_by_key(|grant| (grant.lifetime, self.by_id[&grant.id]))
    }

    /// A grant for one use by this very process, which is what an answer
    /// to a prompt leaves when nothing longer may be given. One that was
    /// read with already does not count here: this is what a rule that
    /// asks every time goes by, and there one answer is one read.
    pub fn find_once(
        &self,
        subject: &Subject,
        item: Option<&Id>,
        collection: &Id,
        op: Op,
        after: Option<u64>,
    ) -> Option<&GrantInfo> {
        let instance = SubjectMatch::Instance(subject.instance);
        self.candidates(item, collection, &instance).find(|grant| {
            grant.lifetime == Lifetime::Once
                && grant.ops.allows(op)
                && !self.spent.contains_key(&grant.id)
                && after.is_none_or(|at| grant.seq > at)
        })
    }

    pub fn add(&mut self, vault: &Vault, new: NewGrant<'_>) -> Result<GrantInfo> {
        let lifetime = new.lifetime.min(new.subject.max_lifetime());
        // Anything that ends with the process is tied to the process.
        let subject = if lifetime <= Lifetime::Process {
            SubjectMatch::Instance(new.subject.instance)
        } else {
            new.subject.matcher()
        };

        self.discard_stale(vault, &subject, new.object, lifetime)?;
        // A single-use grant that was read with is left to its window. One
        // given since is a grant of its own, for whatever it allows.
        let spent = &self.spent;
        if let Some(index) = self
            .positions(new.object, &subject)
            .iter()
            .copied()
            .find(|&i| {
                let grant = &self.list[i];
                grant.subject == subject
                    && grant.object == new.object
                    && grant.lifetime == lifetime
                    && !spent.contains_key(&grant.id)
            })
        {
            let existing = &self.list[index];
            let merged = Ops {
                read: existing.ops.read || new.ops.read,
                write: existing.ops.write || new.ops.write,
                delete: existing.ops.delete || new.ops.delete,
            };
            if merged != existing.ops {
                let mut widened = existing.clone();
                // Reading is given now, whatever else the grant allowed
                // before.
                if merged.read && !widened.ops.read {
                    widened.seq = self.tick(vault)?;
                }
                widened.ops = merged;
                if lifetime == Lifetime::Persistent {
                    vault.grant_put(&widened.id, &encode(&widened)?)?;
                }
                self.list[index] = widened;
                self.generation = self.generation.wrapping_add(1);
            }
            return Ok(self.list[index].clone());
        }

        let grant = GrantInfo {
            id: Id::random(),
            subject,
            object: new.object,
            ops: new.ops,
            level: new.level,
            lifetime,
            origin: new.origin,
            created: now(),
            last_used: 0,
            uses: 0,
            seq: self.tick(vault)?,
        };
        if lifetime == Lifetime::Persistent {
            vault.grant_put(&grant.id, &encode(&grant)?)?;
        }
        if let SubjectMatch::Instance(instance) = grant.subject
            && !self.watched.contains_key(&instance)
        {
            self.watched
                .insert(instance, new.pidfd.try_clone_to_owned()?);
        }
        self.push(grant.clone());
        Ok(grant)
    }

    /// A pre-approved read for a stable identity, possibly a future process.
    /// No pidfd is attached. Once is consumed strictly on first release.
    pub(crate) fn assign_read(
        &mut self,
        vault: &Vault,
        subject: SubjectMatch,
        item: Id,
        lifetime: Lifetime,
    ) -> Result<GrantInfo> {
        if lifetime == Lifetime::Persistent {
            return self.assign(vault, subject, ObjectMatch::Item(item), Ops::READ);
        }
        let grant = GrantInfo {
            id: Id::random(),
            subject,
            object: ObjectMatch::Item(item),
            ops: Ops::READ,
            level: None,
            lifetime,
            origin: Origin::Admin,
            created: now(),
            last_used: 0,
            uses: 0,
            seq: self.tick(vault)?,
        };
        self.push(grant.clone());
        Ok(grant)
    }

    /// A standing grant the user hands out ahead of time, to a program
    /// named by what its processes are matched on. One that exists for the
    /// same program and object is widened.
    pub fn assign(
        &mut self,
        vault: &Vault,
        subject: SubjectMatch,
        object: ObjectMatch,
        ops: Ops,
    ) -> Result<GrantInfo> {
        self.discard_stale(vault, &subject, object, Lifetime::Persistent)?;
        if let Some(index) = self.positions(object, &subject).iter().copied().find(|&i| {
            let grant = &self.list[i];
            grant.lifetime == Lifetime::Persistent
                && grant.subject == subject
                && grant.object == object
        }) {
            let existing = &self.list[index];
            let mut widened = existing.clone();
            widened.ops = Ops {
                read: existing.ops.read || ops.read,
                write: existing.ops.write || ops.write,
                delete: existing.ops.delete || ops.delete,
            };
            if widened.ops != existing.ops {
                if widened.ops.read && !existing.ops.read {
                    widened.seq = self.tick(vault)?;
                }
                vault.grant_put(&widened.id, &encode(&widened)?)?;
                self.list[index] = widened;
                self.generation = self.generation.wrapping_add(1);
            }
            return Ok(self.list[index].clone());
        }
        let grant = GrantInfo {
            id: Id::random(),
            subject,
            object,
            ops,
            level: None,
            lifetime: Lifetime::Persistent,
            origin: Origin::Admin,
            created: now(),
            last_used: 0,
            uses: 0,
            seq: self.tick(vault)?,
        };
        vault.grant_put(&grant.id, &encode(&grant)?)?;
        self.push(grant.clone());
        Ok(grant)
    }

    /// Puts back a standing grant that was read from a backup. Says whether
    /// it was added: one that is not standing, is tied to a single process,
    /// or matches one the store has (the same subject on the same object)
    /// is left out, so nothing the store holds is changed.
    pub fn insert(&mut self, vault: &Vault, grant: &GrantInfo) -> Result<bool> {
        if grant.lifetime != Lifetime::Persistent
            || matches!(grant.subject, SubjectMatch::Instance(_))
        {
            return Ok(false);
        }
        if self.by_id.contains_key(&grant.id)
            || self
                .positions(grant.object, &grant.subject)
                .iter()
                .any(|&i| self.list[i].lifetime == Lifetime::Persistent)
        {
            return Ok(false);
        }
        let mut grant = grant.clone();
        // Counted from here on: the uses were another installation's.
        grant.last_used = 0;
        grant.uses = 0;
        // Its number stays: the items of the same backup say whose they
        // are by it. The count goes on from the highest there is.
        self.advance(vault, grant.seq)?;
        vault.grant_put(&grant.id, &encode(&grant)?)?;
        self.push(grant);
        Ok(true)
    }

    /// Records a use. A single-use grant is spent by a read or, when it
    /// does not cover reading, by its first use.
    pub fn used(&mut self, vault: &Vault, id: &Id, op: Op) {
        self.record_use(vault, id, op, false);
    }

    /// Records that a secret was read with a grant. A single-use grant
    /// goes on covering reads of its item by its process for
    /// [`ONCE_WINDOW`] after the first, which is what a client's sequence
    /// of calls for one request takes.
    pub fn read_with(&mut self, vault: &Vault, id: &Id) {
        self.record_use(vault, id, Op::Read, true);
    }

    fn record_use(&mut self, vault: &Vault, id: &Id, op: Op, window: bool) {
        let Some(index) = self.by_id.get(id).copied() else {
            return;
        };
        let grant = &mut self.list[index];
        grant.last_used = now();
        grant.uses += 1;
        match grant.lifetime {
            Lifetime::Persistent => {
                if let Err(err) = vault.grant_touch(id) {
                    eprintln!("vaultd: cannot record the use of grant {id}: {err}");
                }
            }
            Lifetime::Once
                if window
                    && op == Op::Read
                    && matches!(grant.subject, SubjectMatch::Instance(_)) =>
            {
                self.generation = self.generation.wrapping_add(1);
                self.spent
                    .entry(*id)
                    .or_insert_with(|| Instant::now() + ONCE_WINDOW);
            }
            Lifetime::Once if op == Op::Read || !grant.ops.read => {
                self.list.remove(index);
                self.reindex();
                self.spent.remove(id);
            }
            _ => {}
        }
    }

    pub fn revoke(&mut self, vault: &Vault, id: &Id) -> Result<Option<GrantInfo>> {
        let Some(index) = self.by_id.get(id).copied() else {
            return Ok(None);
        };
        if self.list[index].lifetime == Lifetime::Persistent {
            vault.grant_delete(id)?;
        }
        self.spent.remove(id);
        let removed = self.list.remove(index);
        self.reindex();
        Ok(Some(removed))
    }

    /// Removes every grant on an object that no longer exists.
    pub fn forget(&mut self, vault: &Vault, object: ObjectMatch) -> Result<()> {
        if !self.index.contains_key(&object) {
            return Ok(());
        }
        self.forget_matching(vault, |o| o == object)
    }

    pub(crate) fn forget_matching(
        &mut self,
        vault: &Vault,
        removed: impl Fn(ObjectMatch) -> bool,
    ) -> Result<()> {
        for grant in self
            .list
            .iter()
            .filter(|g| removed(g.object) && g.lifetime == Lifetime::Persistent)
        {
            vault.grant_delete(&grant.id)?;
        }
        let before = self.list.len();
        self.list.retain(|grant| !removed(grant.object));
        if self.list.len() != before {
            self.reindex();
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
