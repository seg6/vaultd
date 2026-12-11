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

use crate::error::Result;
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
            self.list.push(grant);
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
        let next = self.clock + 1;
        vault.set_grant_clock(next)?;
        self.clock = next;
        Ok(next)
    }

    /// Forgets every grant. Persistent ones stay on disk.
    pub fn clear(&mut self) {
        self.list.clear();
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
        self.list
            .iter()
            .filter(|grant| grant.ops.allows(op) && self.live(grant, op, now))
            .filter(|grant| after.is_none_or(|at| grant.seq > at))
            .filter(|grant| match grant.object {
                ObjectMatch::Item(id) => Some(&id) == item,
                ObjectMatch::Collection(id) => id == *collection,
            })
            .filter(|grant| grant.subject == identity || grant.subject == instance)
            .max_by_key(|grant| grant.lifetime)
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
        self.list
            .iter()
            .filter(|grant| {
                grant.lifetime == Lifetime::Once
                    && grant.ops.allows(op)
                    && !self.spent.contains_key(&grant.id)
                    && after.is_none_or(|at| grant.seq > at)
            })
            .filter(|grant| match grant.object {
                ObjectMatch::Item(id) => Some(&id) == item,
                ObjectMatch::Collection(id) => id == *collection,
            })
            .find(|grant| grant.subject == instance)
    }

    pub fn add(&mut self, vault: &Vault, new: NewGrant<'_>) -> Result<GrantInfo> {
        let lifetime = new.lifetime.min(new.subject.max_lifetime());
        // Anything that ends with the process is tied to the process.
        let subject = if lifetime <= Lifetime::Process {
            SubjectMatch::Instance(new.subject.instance)
        } else {
            new.subject.matcher()
        };

        // A single-use grant that was read with is left to its window. One
        // given since is a grant of its own, for whatever it allows.
        let spent = &self.spent;
        if let Some(index) = self.list.iter().position(|grant| {
            grant.subject == subject
                && grant.object == new.object
                && grant.lifetime == lifetime
                && !spent.contains_key(&grant.id)
        }) {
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
        self.list.push(grant.clone());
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
        if let Some(index) = self.list.iter().position(|grant| {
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
        self.list.push(grant.clone());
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
        let known = |held: &&GrantInfo| {
            held.id == grant.id
                || (held.lifetime == Lifetime::Persistent
                    && held.subject == grant.subject
                    && held.object == grant.object)
        };
        if self.list.iter().find(known).is_some() {
            return Ok(false);
        }
        let mut grant = grant.clone();
        // Counted from here on: the uses were another installation's.
        grant.last_used = 0;
        grant.uses = 0;
        // Its number stays: the items of the same backup say whose they
        // are by it. The count goes on from the highest there is.
        if grant.seq > self.clock {
            vault.set_grant_clock(grant.seq)?;
            self.clock = grant.seq;
        }
        vault.grant_put(&grant.id, &encode(&grant)?)?;
        self.list.push(grant);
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
        let Some(index) = self.list.iter().position(|grant| grant.id == *id) else {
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
            Lifetime::Once if window && op == Op::Read => {
                self.spent
                    .entry(*id)
                    .or_insert_with(|| Instant::now() + ONCE_WINDOW);
            }
            Lifetime::Once if op == Op::Read || !grant.ops.read => {
                self.list.remove(index);
                self.spent.remove(id);
            }
            _ => {}
        }
    }

    pub fn revoke(&mut self, vault: &Vault, id: &Id) -> Result<Option<GrantInfo>> {
        let Some(index) = self.list.iter().position(|grant| grant.id == *id) else {
            return Ok(None);
        };
        if self.list[index].lifetime == Lifetime::Persistent {
            vault.grant_delete(id)?;
        }
        self.spent.remove(id);
        Ok(Some(self.list.remove(index)))
    }

    /// Removes every grant on an object that no longer exists.
    pub fn forget(&mut self, vault: &Vault, object: ObjectMatch) -> Result<()> {
        let mut failed = None;
        self.list.retain(|grant| {
            if grant.object != object {
                return true;
            }
            if grant.lifetime == Lifetime::Persistent
                && let Err(err) = vault.grant_delete(&grant.id)
            {
                failed = Some(err);
            }
            false
        });
        failed.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use vaultd_proto::Class;

    use super::*;
    use crate::subject::pidfd_open;
    use crate::vault::tests::new_vault;

    pub(crate) fn subject(class: Class, instance: u64) -> Subject {
        Subject {
            instance,
            pid: 4242,
            uid: 1000,
            exe: "/usr/lib/chromium/chromium".into(),
            sha256: Some([7; 32]),
            package: (class == Class::Package).then(|| "chromium".to_owned()),
            sandbox: (class == Class::Sandboxed)
                .then(|| ("flatpak".to_owned(), "org.example.App".to_owned())),
            class,
            flags: Vec::new(),
            unit: None,
            ancestry: Vec::new(),
            script: None,
        }
    }

    fn new_grant<'a>(
        subject: &'a Subject,
        pidfd: &'a OwnedFd,
        object: ObjectMatch,
        lifetime: Lifetime,
    ) -> NewGrant<'a> {
        NewGrant {
            subject,
            pidfd: pidfd.as_fd(),
            object,
            ops: Ops::ALL,
            level: None,
            lifetime,
            origin: Origin::Creator,
        }
    }

    #[test]
    fn a_package_grant_survives_a_new_process_and_a_reload() {
        let (_dir, vault, _code, collection) = new_vault("grants-package");
        let me = pidfd_open(std::process::id()).unwrap();
        let item = Id::random();
        let mut grants = Grants::default();

        let first = subject(Class::Package, 1);
        let grant = grants
            .add(
                &vault,
                new_grant(&first, &me, ObjectMatch::Item(item), Lifetime::Persistent),
            )
            .unwrap();
        assert_eq!(grant.lifetime, Lifetime::Persistent);
        assert!(matches!(grant.subject, SubjectMatch::Package { .. }));

        // A later process of the same package, after the store was reloaded.
        let later = subject(Class::Package, 2);
        grants.load(&vault).unwrap();
        assert!(
            grants
                .find(&later, Some(&item), &collection, Op::Read, None)
                .is_some()
        );
        assert!(
            grants
                .find(&later, Some(&Id::random()), &collection, Op::Read, None)
                .is_none()
        );

        // Another program does not inherit it, nor does the same path once
        // it stops being the packaged file.
        let mut other = subject(Class::Package, 3);
        other.package = Some("not-chromium".into());
        assert!(
            grants
                .find(&other, Some(&item), &collection, Op::Read, None)
                .is_none()
        );
        let copy = subject(Class::UserBinary, 4);
        assert!(
            grants
                .find(&copy, Some(&item), &collection, Op::Read, None)
                .is_none()
        );

        grants.used(&vault, &grant.id, Op::Read);
        grants.load(&vault).unwrap();
        assert_eq!(grants.list()[0].uses, 1);

        assert!(grants.revoke(&vault, &grant.id).unwrap().is_some());
        grants.load(&vault).unwrap();
        assert!(grants.list().is_empty());
    }

    #[test]
    fn class_caps_the_lifetime_and_short_grants_stay_in_memory() {
        let (_dir, vault, _code, collection) = new_vault("grants-caps");
        let me = pidfd_open(std::process::id()).unwrap();
        let item = Id::random();
        let mut grants = Grants::default();

        let script = subject(Class::Interpreter, 10);
        let grant = grants
            .add(
                &vault,
                new_grant(&script, &me, ObjectMatch::Item(item), Lifetime::Persistent),
            )
            .unwrap();
        assert_eq!(grant.lifetime, Lifetime::Process);
        assert_eq!(grant.subject, SubjectMatch::Instance(10));

        // Another run of the same interpreter is another process.
        let rerun = subject(Class::Interpreter, 11);
        assert!(
            grants
                .find(&rerun, Some(&item), &collection, Op::Read, None)
                .is_none()
        );
        assert!(
            grants
                .find(&script, Some(&item), &collection, Op::Read, None)
                .is_some()
        );

        let opaque = subject(Class::Opaque, 12);
        let once = grants
            .add(
                &vault,
                new_grant(&opaque, &me, ObjectMatch::Item(item), Lifetime::Persistent),
            )
            .unwrap();
        assert_eq!(once.lifetime, Lifetime::Once);
        grants.used(&vault, &once.id, Op::Read);
        assert!(
            grants
                .find(&opaque, Some(&item), &collection, Op::Read, None)
                .is_none()
        );

        // One that does not cover reading is spent by its first use.
        let mut write_only = new_grant(&opaque, &me, ObjectMatch::Item(item), Lifetime::Once);
        write_only.ops = Ops {
            read: false,
            write: true,
            delete: false,
        };
        let once = grants.add(&vault, write_only).unwrap();
        grants.used(&vault, &once.id, Op::Write);
        assert!(
            grants
                .find(&opaque, Some(&item), &collection, Op::Write, None)
                .is_none()
        );

        // Nothing above reached the database.
        grants.load(&vault).unwrap();
        assert!(grants.list().is_empty());
    }

    #[test]
    fn a_grant_for_once_covers_the_reads_of_one_request_and_then_ends() {
        let (_dir, vault, _code, collection) = new_vault("grants-once-window");
        let me = pidfd_open(std::process::id()).unwrap();
        let item = Id::random();
        let mut grants = Grants::default();

        let opaque = subject(Class::Opaque, 40);
        let once = grants
            .add(
                &vault,
                new_grant(&opaque, &me, ObjectMatch::Item(item), Lifetime::Once),
            )
            .unwrap();
        let found = grants.find_once(&opaque, Some(&item), &collection, Op::Read, None);
        assert_eq!(found.map(|grant| grant.id), Some(once.id));
        // GetSecrets, and right after it GetSecret for the same item.
        for _ in 0..3 {
            let found = grants.find(&opaque, Some(&item), &collection, Op::Read, None);
            assert_eq!(found.map(|grant| grant.id), Some(once.id));
            grants.read_with(&vault, &once.id);
            grants.sweep();
        }
        // Where a rule asks every time, one answer was one read.
        assert!(
            grants
                .find_once(&opaque, Some(&item), &collection, Op::Read, None)
                .is_none()
        );
        // Reading only, of that item only, by that process only.
        assert!(
            grants
                .find(&opaque, Some(&item), &collection, Op::Write, None)
                .is_none()
        );
        assert!(
            grants
                .find(&opaque, Some(&Id::random()), &collection, Op::Read, None)
                .is_none()
        );
        let another = subject(Class::Opaque, 41);
        assert!(
            grants
                .find(&another, Some(&item), &collection, Op::Read, None)
                .is_none()
        );

        // A grant for once given meanwhile, to delete, is one of its own
        // and is not held to reading by the window of the first.
        let mut delete = new_grant(&opaque, &me, ObjectMatch::Item(item), Lifetime::Once);
        delete.ops = Ops {
            read: false,
            write: false,
            delete: true,
        };
        let delete = grants.add(&vault, delete).unwrap();
        assert_ne!(delete.id, once.id);
        let found = grants.find(&opaque, Some(&item), &collection, Op::Delete, None);
        assert_eq!(found.map(|grant| grant.id), Some(delete.id));
        grants.used(&vault, &delete.id, Op::Delete);
        assert!(
            grants
                .find(&opaque, Some(&item), &collection, Op::Delete, None)
                .is_none()
        );

        // When the window has closed it covers nothing, and goes.
        grants
            .spent
            .insert(once.id, Instant::now() - Duration::from_millis(1));
        assert!(
            grants
                .find(&opaque, Some(&item), &collection, Op::Read, None)
                .is_none()
        );
        grants.sweep();
        assert!(grants.list().is_empty());
        assert!(grants.spent.is_empty());

        // It ends with its process too, window or not.
        let mut child = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pidfd = pidfd_open(child.id()).unwrap();
        let script = subject(Class::Opaque, 42);
        let once = grants
            .add(
                &vault,
                new_grant(&script, &pidfd, ObjectMatch::Item(item), Lifetime::Once),
            )
            .unwrap();
        grants.read_with(&vault, &once.id);
        child.kill().unwrap();
        child.wait().unwrap();
        grants.sweep();
        assert!(grants.list().is_empty());
        assert!(grants.spent.is_empty());
    }

    #[test]
    fn grants_merge_cover_collections_and_follow_their_object() {
        let (_dir, vault, _code, collection) = new_vault("grants-merge");
        let me = pidfd_open(std::process::id()).unwrap();
        let item = Id::random();
        let mut grants = Grants::default();
        let app = subject(Class::Sandboxed, 20);

        let mut read_only = new_grant(&app, &me, ObjectMatch::Item(item), Lifetime::Session);
        read_only.ops = Ops::READ;
        let first = grants.add(&vault, read_only).unwrap();
        assert!(
            grants
                .find(&app, Some(&item), &collection, Op::Write, None)
                .is_none()
        );
        let second = grants
            .add(
                &vault,
                new_grant(&app, &me, ObjectMatch::Item(item), Lifetime::Session),
            )
            .unwrap();
        assert_eq!(first.id, second.id);
        assert!(
            grants
                .find(&app, Some(&item), &collection, Op::Write, None)
                .is_some()
        );

        grants
            .add(
                &vault,
                new_grant(
                    &app,
                    &me,
                    ObjectMatch::Collection(collection),
                    Lifetime::Persistent,
                ),
            )
            .unwrap();
        let elsewhere = Id::random();
        assert!(
            grants
                .find(&app, Some(&elsewhere), &collection, Op::Read, None)
                .is_some()
        );
        assert!(
            grants
                .find(&app, None, &collection, Op::Write, None)
                .is_some()
        );
        assert!(
            grants
                .find(&app, Some(&elsewhere), &Id::random(), Op::Read, None)
                .is_none()
        );

        grants
            .forget(&vault, ObjectMatch::Collection(collection))
            .unwrap();
        grants.forget(&vault, ObjectMatch::Item(item)).unwrap();
        assert!(grants.list().is_empty());
        grants.load(&vault).unwrap();
        assert!(grants.list().is_empty());
    }

    #[test]
    fn grants_of_an_exited_process_are_swept() {
        let (_dir, vault, _code, collection) = new_vault("grants-sweep");
        let mut child = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pidfd = pidfd_open(child.id()).unwrap();
        let item = Id::random();
        let mut grants = Grants::default();
        let script = subject(Class::Interpreter, 30);

        grants
            .add(
                &vault,
                new_grant(&script, &pidfd, ObjectMatch::Item(item), Lifetime::Process),
            )
            .unwrap();
        grants.sweep();
        assert!(
            grants
                .find(&script, Some(&item), &collection, Op::Read, None)
                .is_some()
        );

        child.kill().unwrap();
        child.wait().unwrap();
        grants.sweep();
        assert!(grants.list().is_empty());
    }
}
