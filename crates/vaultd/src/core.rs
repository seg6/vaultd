//! Shared state, connection context and the transaction boundary for the daemon.

use crate::alarm::{Repeats, Sweeps};
use crate::audit::Audit;
use crate::consent::{Consents, Settings};
use crate::crypto::KdfParams;
use crate::error::{Error, Result};
use crate::events::Sink;
use crate::grants::Grants;
use crate::subject::{Inspector, Subject};
use crate::vault::{KeyRecords, Vault};
use crate::{consent, policy};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use vaultd_proto::{Call, Channel, Event, Id, Level, Mode, Policy, Reply, StoreState};

mod access;
mod authentication;
mod collections;
mod desktop;
mod dispatch;
mod inventory;
mod items;
mod permissions;
mod personal;
mod records;
mod registry;
mod selection;

use access::Refusals;
use authentication::{Proof, Verification};
pub(crate) use records::{note, relayed_by};

pub struct Config {
    /// Fixed password-hashing cost. `None` measures the machine on first use.
    pub kdf: Option<KdfParams>,
    /// The socket of the journal, to copy audit records to it.
    pub journal: Option<PathBuf>,
    /// How long audit records are kept. `None` keeps them for ever.
    pub audit_keep: Option<Duration>,
    /// How the user is asked for consent.
    pub consent: Settings,
    /// The programs that may pass on requests of others: the session front
    /// end, by the path of its executable. Whoever relays says which
    /// process a request is from, and is believed.
    pub relayers: Vec<PathBuf>,
}

/// Per-connection state.
pub struct Session {
    polkit_prompt: Option<Arc<Id>>,
    selection: Option<Arc<Mutex<selection::Selection>>>,
    hello: bool,
    pub(crate) channel: Channel,
    client: String,
    /// Last credential presented on this connection, valid only in its lock epoch.
    proof: Option<Proof>,
    desktop: Option<desktop::Lease>,
    /// The connection came in on the socket that answers root.
    admin: bool,
    /// Where events for this connection go.
    pub(crate) sink: Sink,
}

impl Session {
    pub fn new(sink: Sink) -> Self {
        Session {
            hello: false,
            polkit_prompt: None,
            selection: None,
            channel: Channel::Direct,
            client: String::new(),
            proof: None,
            desktop: None,
            admin: false,
            sink,
        }
    }

    /// A session for a connection on the socket that answers root.
    pub fn admin(sink: Sink) -> Self {
        Session {
            admin: true,
            ..Session::new(sink)
        }
    }

    pub fn is_admin(&self) -> bool {
        self.admin
    }

    /// A session for requests that reach the core by another way than
    /// its own protocol, which has nothing to say hello with.
    pub(crate) fn internal(sink: Sink, client: &str) -> Self {
        Session {
            hello: true,
            client: client.to_owned(),
            ..Session::new(sink)
        }
    }

    pub fn sink(&self) -> &Sink {
        &self.sink
    }

    pub fn channel(&self) -> Channel {
        self.channel
    }

    pub fn client(&self) -> &str {
        &self.client
    }
}

/// The process a request is made for.
pub struct Caller<'a> {
    pub subject: &'a Subject,
    pub pidfd: BorrowedFd<'a>,
    /// The connection's own peer, when it forwards for someone else.
    pub relayer: Option<&'a Subject>,
    /// A descriptor that came with the request on the direct channel: the
    /// file a backup is written to or read from.
    pub file: Option<BorrowedFd<'a>>,
    /// The Flatpak or snap app that xdg-desktop-portal asked for, as the
    /// relaying front end passed it on. The portal's word, and the front
    /// end's: it names the app in the log and gives it nothing.
    pub portal_app: Option<&'a str>,
    pub portal_owner: bool,
}

pub struct Core {
    inner: Arc<Inner>,
}

/// What the core's threads share: connections and the one showing prompts.
pub(crate) struct Inner {
    state: Mutex<State>,
    kdf: OnceLock<KdfParams>,
    pub(crate) inspector: Inspector,
    /// Signalled when the queue of consent requests changes.
    pub(crate) wake: Condvar,
    pub(crate) consent: Settings,
    relayers: Vec<PathBuf>,
    /// Held while a password is tried. One at a time: each try takes the
    /// memory the hashing was set to, and the limit on wrong ones has to
    /// have seen every earlier try before it lets the next one start.
    guessing: Mutex<()>,
    polkit_prompts: selection::Prompts,
    selections: selection::Registry,
}

pub(crate) struct State {
    pub(crate) vault: Vault,
    pub(crate) grants: Grants,
    inventory_revision: u64,
    desktop_generation: u64,
    pub(crate) lookups: crate::lookups::Lookups,
    pub(crate) policy: Policy,
    pub(crate) audit: Audit,
    pub(crate) failures: VecDeque<Instant>,
    /// Bumped on every lock, so a password presented before it stops counting.
    pub(crate) epoch: u64,
    pub(crate) consents: Consents,
    /// What a requester waits after being turned down for the first time.
    pub(crate) consents_cooldown: Duration,
    refusals: RefCell<Refusals>,
    /// Connections that asked to hear about changes to the store.
    subscribers: Vec<Sink>,
    audit_keep: Option<Duration>,
    /// When old audit records were last looked for.
    pruned: Option<Instant>,
    /// The core keeps the store for another user (system mode).
    mode: Mode,
    /// Who read which secrets lately. Written while records are, which
    /// is behind a shared borrow.
    sweeps: RefCell<Sweeps>,
    /// Alerts told lately, so a marked script that reads every minute is
    /// one notification.
    repeats: RefCell<Repeats>,
    /// The store's security keys, while it is unlocked.
    pub(crate) keys: KeyRecords,
}

/// One request as the handlers see it.
pub(crate) struct Cx<'a> {
    pub(crate) session: &'a Session,
    pub(crate) caller: &'a Caller<'a>,
    /// What was presented on the connection lately, if anything.
    verification: Option<Verification>,
    /// What the store takes for consent.
    level: Level,
}

/// Who a decision is about.
pub(crate) struct Who<'a> {
    pub(crate) subject: &'a Subject,
    pub(crate) channel: Channel,
    /// The password, or a key, was just presented on the subject's own
    /// connection.
    pub(crate) fresh: Option<Level>,
}

impl Cx<'_> {
    pub(crate) fn who(&self) -> Who<'_> {
        Who {
            subject: self.caller.subject,
            channel: self.session.channel,
            fresh: self.verification.map(|v| v.level),
        }
    }

    pub(crate) fn require_fresh(&self) -> Result<()> {
        if self.is_fresh() {
            Ok(())
        } else {
            Err(Error::NeedsConsent(self.level))
        }
    }

    fn verified(&self) -> Option<Verification> {
        self.verification.filter(|v| v.level >= self.level)
    }

    pub(crate) fn is_fresh(&self) -> bool {
        self.verified().is_some()
    }
}

impl Core {
    /// Opens the store in `dir` for the user this process runs as.
    pub fn open(dir: &Path, config: Config) -> Result<Core> {
        Core::open_with(dir, config, Inspector::default())
    }

    /// Opens the store in `dir` for the user `inspector` was made for.
    pub fn open_with(dir: &Path, config: Config, inspector: Inspector) -> Result<Core> {
        let kdf = OnceLock::new();
        if let Some(params) = config.kdf {
            let _ = kdf.set(params);
        }
        let mut state = State {
            vault: Vault::open(dir)?,
            grants: Grants::default(),
            inventory_revision: 1,
            lookups: Default::default(),
            policy: policy::default_policy(),
            audit: Audit::new(config.journal),
            failures: VecDeque::new(),
            desktop_generation: 0,
            epoch: 0,
            consents: Consents::default(),
            consents_cooldown: config.consent.cooldown,
            refusals: RefCell::default(),
            subscribers: Vec::new(),
            audit_keep: config.audit_keep,
            pruned: None,
            mode: if inspector.apart() {
                Mode::System
            } else {
                Mode::User
            },
            sweeps: RefCell::default(),
            repeats: RefCell::default(),
            keys: KeyRecords::default(),
        };
        // Once now, and then about daily while requests come in.
        state.prune_audit();
        let inner = Arc::new(Inner {
            state: Mutex::new(state),
            kdf,
            inspector,
            wake: Condvar::new(),
            consent: config.consent,
            relayers: config.relayers,
            guessing: Mutex::new(()),
            polkit_prompts: Default::default(),
            selections: Default::default(),
        });
        consent::spawn(Arc::clone(&inner))?;
        Ok(Core { inner })
    }

    pub fn inspector(&self) -> &Inspector {
        &self.inner.inspector
    }

    /// Takes the connection of a prompt whose `ShowConsent` was accepted.
    pub fn attach_prompt(&self, prompt: std::os::unix::net::UnixStream) {
        self.inner.lock().consents.attach(prompt);
        self.inner.wake.notify_all();
    }

    pub fn store_state(&self) -> StoreState {
        self.inner.lock().vault.state()
    }

    /// Does something with the store for a thread of the core's own that
    /// is not answering one of its protocol's requests, and wakes whoever
    /// waits for the queue of consent requests to change.
    pub(crate) fn with_state<T>(&self, work: impl FnOnce(&mut State) -> T) -> T {
        let done = work(&mut self.inner.lock());
        self.inner.wake.notify_all();
        done
    }

    pub fn dispatch(
        &self,
        session: &mut Session,
        caller: &Caller<'_>,
        call: Call,
    ) -> Result<Reply> {
        self.inner.dispatch(session, caller, call)
    }

    /// Forgets a connection that has closed: its subscription, and any
    /// consent request it was still waiting for.
    pub fn disconnect(&self, session: &Session) {
        self.inner.lock().drop_connection(session.sink.id());
        self.inner.wake.notify_all();
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // Lets the thread that shows prompts end.
        self.inner.lock().consents.shut_down();
        self.inner.wake.notify_all();
    }
}

impl Inner {
    /// Keep the same poison policy as lock(). A failed core transition
    /// leaves the in-memory state unsuitable for further requests.
    pub(crate) fn wait_for_change<'a>(
        &self,
        state: MutexGuard<'a, State>,
        timeout: Duration,
    ) -> MutexGuard<'a, State> {
        self.wake
            .wait_timeout(state, timeout)
            .expect("core state lock")
            .0
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        // A panic aborts the process, so the lock is never left poisoned.
        self.state.lock().expect("core state lock")
    }
}

impl State {
    pub(crate) fn cx<'a>(&self, session: &'a Session, caller: &'a Caller<'a>) -> Cx<'a> {
        Cx {
            session,
            caller,
            verification: session
                .proof
                .and_then(|proof| proof.current(self.epoch, Instant::now())),
            level: self.consent_level(),
        }
    }

    /// Makes `work` one change to the store: every row it writes is kept,
    /// or none is. A request that has to write several rows (an item, the
    /// grant of whoever stored it, the record of both) would otherwise
    /// leave some of them behind when the core is killed halfway.
    ///
    /// `work` does what must hold together and nothing that may be refused
    /// for an ordinary reason: deciding comes before, telling subscribers
    /// after.
    pub(crate) fn atomically<T>(
        &mut self,
        work: impl FnOnce(&mut State) -> Result<T>,
    ) -> Result<T> {
        let generation = self.grants.generation;
        crate::db::transaction_on(
            self,
            |state| state.vault.db(),
            |state| work(state),
            |state, undone| {
                if undone || state.grants.generation != generation {
                    state.out_of_step();
                }
            },
        )
    }

    /// Rows were written and then taken back, so what this process
    /// remembers of the store (grants, keys of collections, the policy) may
    /// be ahead of the file. Locking drops all of it, and the next unlock
    /// reads the file again.
    fn out_of_step(&mut self) {
        eprintln!(
            "vaultd: a change to the store failed partway and was rolled back. Locking the store."
        );
        if self.vault.state() == StoreState::Unlocked {
            self.relock();
        }
    }

    pub(crate) fn invalidate_inventory(&mut self) {
        self.inventory_revision = self.inventory_revision.wrapping_add(1);
    }

    /// Tells every subscribed connection. Never blocks.
    pub(crate) fn emit(&mut self, event: Event) {
        if !matches!(
            event,
            Event::ConsentCompleted(_) | Event::Alert(_) | Event::PromptWanted
        ) {
            self.invalidate_inventory();
        }
        self.subscribers.retain(|sink| !sink.overflowed());
        if let Some((last, others)) = self.subscribers.split_last() {
            for sink in others {
                sink.push(event.clone());
            }
            last.push(event);
        }
    }

    pub(crate) fn unsubscribe(&mut self, connection: u64) {
        self.lookups.stop(connection);
        self.subscribers.retain(|sink| sink.id() != connection);
    }

    pub(crate) fn require_unlocked(&self) -> Result<()> {
        match self.vault.state() {
            StoreState::Unlocked => Ok(()),
            StoreState::Locked => Err(Error::Locked),
            StoreState::Uninitialised => Err(Error::Uninitialised),
        }
    }
}
