//! Request handling: who may do what, and the record of it.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use vaultd_proto::frame::{decode, encode};
use vaultd_proto::{
    Access, AccessReply, Action, AddGrant, Alert, AuditEntry, AuditRecord, ById, Call, Channel,
    Class, CreateItem, Credential, Event, GrantInfo, HelloReply, Id, InitReply, ItemEvent, ItemRef,
    Level, Lifetime, LockReason, MetadataMode, Mode, ObjectMatch, Op, Ops, Origin,
    PROTOCOL_VERSION, Policy, Reply, RequestAccess, SSH_KEY_TYPE, Secret, SecretReply, StatusReply,
    StoreState, SubjectMatch, UpdateItem, Written,
};

use crate::alarm::{self, Repeats, Sweeps};
use crate::audit::Audit;
use crate::consent::{self, Consents, Settings};
use crate::crypto::{self, KdfParams};
use crate::error::{Error, Result};
use crate::events::Sink;
use crate::grants::{Grants, NewGrant};
use crate::policy::{self, Decision, Query};
use crate::subject::{Inspector, Subject};
use crate::token;
use crate::vault::{KeyRecords, Vault};
use vaultd_proto::token::TokenRequest;

/// How long a password stays good for on the connection that presented it.
const FRESH: Duration = Duration::from_secs(60);
/// Wrong passwords tolerated within [`FAILURE_WINDOW`].
const FAILURE_LIMIT: usize = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(300);
/// Time one password check should take on this machine.
const KDF_TARGET_MS: u64 = 500;
const MAX_BATCH: usize = 256;
const NOT_HOW_KEYS_ARE_MADE: &str = "SSH keys are created and added with `vaultctl ssh`. Only the label of an SSH key can be changed.";
/// How often old audit records are looked for.
const PRUNE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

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
    hello: bool,
    pub(crate) channel: Channel,
    client: String,
    /// When the password, or a key, was last presented here, the lock
    /// epoch then, and which of the two it was.
    authenticated: Option<(Instant, u64, Level)>,
    /// The connection came in on the socket that answers root.
    admin: bool,
    /// Where events for this connection go.
    pub(crate) sink: Sink,
}

impl Session {
    pub fn new(sink: Sink) -> Self {
        Session {
            hello: false,
            channel: Channel::Direct,
            client: String::new(),
            authenticated: None,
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

    fn fresh(&self, epoch: u64) -> Option<Level> {
        self.authenticated
            .filter(|(at, then, _)| *then == epoch && at.elapsed() < FRESH)
            .map(|(_, _, level)| level)
    }

    pub(crate) fn authenticate(&mut self, epoch: u64, level: Level) {
        self.authenticated = Some((Instant::now(), epoch, level));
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
}

pub(crate) struct State {
    pub(crate) vault: Vault,
    pub(crate) grants: Grants,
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
    apart: bool,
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
    pub(crate) fresh: Option<Level>,
    /// What the store takes for consent.
    pub(crate) level: Level,
}

/// Who a decision is about.
pub(crate) struct Who<'a> {
    pub(crate) subject: &'a Subject,
    pub(crate) channel: Channel,
    /// The password, or a key, was just presented on the subject's own
    /// connection.
    pub(crate) fresh: Option<Level>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Allow,
    Ask,
    Deny,
}

pub(crate) struct Verdict {
    outcome: Outcome,
    /// The grant that allows it, if one does.
    pub(crate) grant: Option<Id>,
    /// Allowed because the password was just presented on this connection.
    inline: bool,
    decision: Decision,
}

/// What to do with each item of an access request.
pub(crate) struct Plan {
    /// Usable already.
    pub(crate) granted: Vec<Id>,
    /// Consent is present; a grant of at most this lifetime is due.
    pub(crate) to_grant: Vec<(Id, Lifetime)>,
    pub(crate) refused: Vec<Id>,
    /// Items the user has yet to be asked about.
    pub(crate) ask: Vec<Id>,
    /// The consent level still missing, if any.
    pub(crate) needs: Option<Level>,
    /// The longest lifetime policy allows for every item that needs asking.
    pub(crate) cap: Lifetime,
}

/// Words a program supplied, as they go into the log: one line, of a
/// length, with nothing in it that moves or hides what stands around it.
pub(crate) fn said(text: &str) -> String {
    const LONGEST: usize = 200;
    let mut shown: String = text
        .chars()
        .map(|c| {
            let hidden = matches!(
                c,
                '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            );
            if c.is_control() || hidden { '?' } else { c }
        })
        .take(LONGEST)
        .collect();
    if text.chars().count() > LONGEST {
        shown.push('…');
    }
    format!("{shown:?}")
}

/// Words a program supplied, as one tag of a record: [`said`] without
/// the quotes, and with nothing in it that reads as the end of the tag.
pub(crate) fn bare(text: &str) -> String {
    let quoted = said(text);
    let inner = quoted
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(&quoted);
    inner.replace(';', "?").replace("\\\"", "\"")
}

/// Refusals of one kind that are written down in [`REFUSALS_WITHIN`]:
/// those a person and a program that asks again a few times make. A
/// program that asks in a loop would otherwise fill the log, and the disk
/// under it, with one record over and over.
const REFUSALS_RECORDED: u32 = 5;
const REFUSALS_WITHIN: Duration = Duration::from_secs(60);
/// Kinds of refusal kept count of at once.
const REFUSALS_KNOWN: usize = 4096;

/// What tells one kind of refusal from another: the process, what it
/// tried, on which item, and how it was turned away.
type Refusal = (u64, String, Id, &'static str);

/// Refusals lately written down, by kind: since when, and how many came.
#[derive(Default)]
pub(crate) struct Refusals(HashMap<Refusal, (Instant, u32)>);

/// What to do with a refusal.
#[derive(Debug, PartialEq, Eq)]
enum Noted {
    Record,
    /// Record it, as the last of its kind for now.
    RecordLast,
    /// Record it, with how many of its kind went unrecorded before it.
    RecordAfter(u32),
    Count,
}

impl Refusals {
    fn note(&mut self, kind: Refusal, now: Instant) -> Noted {
        if self.0.len() >= REFUSALS_KNOWN {
            self.0
                .retain(|_, (since, _)| now.duration_since(*since) < REFUSALS_WITHIN);
            if self.0.len() >= REFUSALS_KNOWN {
                self.0.clear();
            }
        }
        let (since, count) = self.0.entry(kind).or_insert((now, 0));
        if now.duration_since(*since) >= REFUSALS_WITHIN {
            let unrecorded = count.saturating_sub(REFUSALS_RECORDED);
            (*since, *count) = (now, 1);
            return match unrecorded {
                0 => Noted::Record,
                unrecorded => Noted::RecordAfter(unrecorded),
            };
        }
        *count = count.saturating_add(1);
        match (*count).cmp(&REFUSALS_RECORDED) {
            std::cmp::Ordering::Less => Noted::Record,
            std::cmp::Ordering::Equal => Noted::RecordLast,
            std::cmp::Ordering::Greater => Noted::Count,
        }
    }
}

pub(crate) fn note(record: &mut AuditRecord, text: impl AsRef<str>) {
    match &mut record.detail {
        Some(detail) => {
            detail.push_str("; ");
            detail.push_str(text.as_ref());
        }
        None => record.detail = Some(text.as_ref().to_owned()),
    }
}

impl Cx<'_> {
    pub(crate) fn who(&self) -> Who<'_> {
        Who {
            subject: self.caller.subject,
            channel: self.session.channel,
            fresh: self.fresh,
        }
    }

    pub(crate) fn record(&self, event: &str, outcome: &str) -> AuditRecord {
        let mut record = AuditRecord {
            event: event.to_owned(),
            outcome: outcome.to_owned(),
            subject: Some(self.caller.subject.summary()),
            channel: Some(self.session.channel),
            items: Vec::new(),
            collection: None,
            op: None,
            level: None,
            grant: None,
            detail: None,
            notify: false,
        };
        if let Some(app) = self.caller.portal_app {
            if let Some(subject) = &mut record.subject {
                subject.app_id = Some(app.to_owned());
            }
            note(&mut record, "via portal");
        }
        if let Some(relayer) = self.caller.relayer {
            note(&mut record, relayed_by(&relayer.exe));
        }
        record
    }

    pub(crate) fn require_fresh(&self) -> Result<()> {
        if self.is_fresh() {
            Ok(())
        } else {
            Err(Error::NeedsConsent(self.level))
        }
    }

    pub(crate) fn is_fresh(&self) -> bool {
        self.fresh >= Some(self.level)
    }
}

/// How an audit record names the program that passed a request on: by
/// the path of its executable, the same in every record.
pub(crate) fn relayed_by(exe: &str) -> String {
    format!("relayed by {exe}")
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
            policy: policy::default_policy(),
            audit: Audit::new(config.journal),
            failures: VecDeque::new(),
            epoch: 0,
            consents: Consents::default(),
            consents_cooldown: config.consent.cooldown,
            refusals: RefCell::default(),
            subscribers: Vec::new(),
            audit_keep: config.audit_keep,
            pruned: None,
            apart: inspector.apart(),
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
    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        // A panic aborts the process, so the lock is never left poisoned.
        self.state.lock().expect("core state lock")
    }

    /// The turn to try a password. Taken before the state is looked at
    /// and kept until the outcome is counted.
    pub(crate) fn turn_to_guess(&self) -> MutexGuard<'_, ()> {
        self.guessing.lock().expect("password turn lock")
    }

    /// Measured outside the state lock: it runs the KDF a few times.
    pub(crate) fn kdf(&self) -> KdfParams {
        *self.kdf.get_or_init(|| crypto::calibrate(KDF_TARGET_MS))
    }

    /// Whether `subject` is a front end this core takes relayed requests
    /// from. It has to be the program at one of the configured paths, and
    /// it has to be known to be: a process whose executable cannot be
    /// established, or that lives in a file system of its own making, is
    /// not, whatever its path says.
    fn may_relay(&self, subject: &Subject) -> bool {
        matches!(
            subject.class,
            Class::Package | Class::System | Class::UserBinary
        ) && self
            .relayers
            .iter()
            .any(|relayer| relayer == Path::new(&subject.exe))
    }

    /// Whether `subject` is the prompt this core has its requests shown
    /// by, where the prompt connects by itself. Known to be that program,
    /// as a front end has to be. What this keeps out is a program that
    /// gets in the prompt's way by accident; one that sets out to pass for
    /// the prompt learns what the prompt shows, which is on screen for
    /// every program to read, and can answer nothing without the password.
    fn may_prompt(&self, subject: &Subject) -> bool {
        matches!(
            subject.class,
            Class::Package | Class::System | Class::UserBinary
        ) && matches!(
            &self.consent.prompter,
            consent::Prompter::Attached { program, .. } if program == Path::new(&subject.exe)
        )
    }

    fn dispatch(&self, session: &mut Session, caller: &Caller<'_>, call: Call) -> Result<Reply> {
        if !session.hello && !matches!(call, Call::Hello(_)) {
            return Err(Error::invalid("the first request must be Hello"));
        }
        // Asked again with every request: the front end may have become
        // another program since it said hello.
        let relays = session.channel == Channel::Relayed
            || matches!(&call, Call::Hello(hello) if hello.channel == Channel::Relayed);
        if relays && !self.may_relay(caller.relayer.unwrap_or(caller.subject)) {
            return Err(Error::Denied(
                "only the session front end installed with this vaultd may relay \
                 requests from other programs"
                    .into(),
            ));
        }
        if let Some(app) = caller.portal_app {
            if caller.relayer.is_none() {
                return Err(Error::Denied(
                    "only the session front end installed with this vaultd may name a portal app"
                        .into(),
                ));
            }
            let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
            if app.is_empty() || app.len() > 255 || !app.chars().all(plain) {
                return Err(Error::invalid("the portal app id is not an app id"));
            }
        }
        match call {
            Call::Hello(hello) => {
                if session.hello {
                    return Err(Error::invalid("Hello was already sent"));
                }
                if hello.version != PROTOCOL_VERSION {
                    return Err(Error::Unsupported(format!(
                        "unsupported protocol version {}. This vaultd supports version \
                         {PROTOCOL_VERSION}.",
                        hello.version
                    )));
                }
                session.hello = true;
                session.channel = hello.channel;
                session.client = hello.client.chars().take(64).collect();
                Ok(Reply::Hello(HelloReply {
                    version: PROTOCOL_VERSION,
                    mode: self.mode(),
                    state: self.lock().vault.state(),
                    // The connection's own thread puts it in.
                    token: String::new(),
                }))
            }
            Call::Init(init) => {
                let kdf = self.kdf();
                self.lock().init(session, caller, &init.password, kdf)
            }
            Call::SetPassword(new) => {
                let kdf = self.kdf();
                self.lock()
                    .set_password(session, caller, &new.password, kdf)
            }
            Call::NewRecoveryCode => self.lock().new_recovery_code(session, caller),
            Call::Unlock(unlock) => self.present(session, caller, unlock.credential, true),
            Call::Authenticate(auth) => {
                self.present(session, caller, Credential::Password(auth.password), false)
            }
            Call::AnswerConsent(answer) => self.answer_consent(session, caller, answer),
            Call::ShowConsent => {
                if session.channel != Channel::Direct || !self.may_prompt(caller.subject) {
                    return Err(Error::Denied(
                        "only the prompt program installed with this vaultd may show consent requests".into(),
                    ));
                }
                if !self.lock().consents.wants_prompt() {
                    return Err(Error::NotFound("pending consent request"));
                }
                // The connection is the prompt's from here on: the server
                // hands it over once this answer is sent.
                Ok(Reply::Done)
            }
            Call::AddGrant(new) => self.add_grant(session, caller, new),
            Call::KeyAdd(add) => self.key_add(session, caller, add),
            Call::AuthenticateKey(auth) => self.authenticate_key(session, caller, auth.pin),
            Call::Export(export) => self.export(session, caller, export),
            Call::Import(import) => self.import(session, caller, import),
            other => {
                let mut reply = self.lock().handle(session, caller, other);
                // The queue of consent requests may have changed.
                self.wake.notify_all();
                // The store does not know whose process keeps it.
                if let Ok(Reply::Status(status)) = &mut reply {
                    status.mode = self.mode();
                }
                reply
            }
        }
    }

    /// Whether this core is the owner's own process or the system's.
    fn mode(&self) -> Mode {
        if self.inspector.apart() {
            Mode::System
        } else {
            Mode::User
        }
    }

    /// The user gives a program a standing permission without the program
    /// having asked. What the program is, is worked out here from its
    /// file, the way it is for a process that connects. Reading the file
    /// can take a while and happens without the state lock.
    fn add_grant(&self, session: &Session, caller: &Caller<'_>, new: AddGrant) -> Result<Reply> {
        {
            let state = self.lock();
            state.may_assign(&state.cx(session, caller))?;
        }
        let subject = match self.inspector.matcher_for(Path::new(&new.exe)) {
            Ok(Some(subject)) => subject,
            Ok(None) => {
                return Err(Error::invalid(format!(
                    "{} runs whatever script it is given, so it cannot have a grant and is \
                     asked each time",
                    vaultd_proto::shown::file_name(&new.exe)
                )));
            }
            Err(err) => {
                return Err(Error::invalid(format!(
                    "{}: {}",
                    new.exe,
                    vaultd_proto::os_error(&err)
                )));
            }
        };
        let mut state = self.lock();
        let cx = state.cx(session, caller);
        state.add_grant(&cx, new, subject).map(Reply::Grant)
    }

    /// Checks a credential. The slow part runs without the state lock, so a
    /// password check never stalls other connections.
    ///
    /// Where the store takes a key for consent, the password still unlocks
    /// it but proves nothing else: only a key, or the recovery code, makes
    /// the connection fresh.
    fn present(
        &self,
        session: &mut Session,
        caller: &Caller<'_>,
        credential: Credential,
        unlock: bool,
    ) -> Result<Reply> {
        let event = if unlock { "Unlock" } else { "Authenticate" };
        // Guesses at a password are made one at a time. A key cannot be
        // guessed at, and waits for a touch, so it does not hold the turn.
        let is_key = matches!(credential, Credential::Key(_));
        let _turn = (!is_key).then(|| self.turn_to_guess());
        let material = {
            let mut state = self.lock();
            if !unlock {
                if session.channel != Channel::Direct {
                    return Err(Error::Unsupported(
                        "cannot authenticate over a relayed connection".into(),
                    ));
                }
                match state.vault.state() {
                    StoreState::Unlocked => {}
                    StoreState::Locked => return Err(Error::Locked),
                    StoreState::Uninitialised => return Err(Error::Uninitialised),
                }
                if state.consent_level() == Level::Touch
                    && matches!(credential, Credential::Password(_))
                {
                    return Err(Error::NeedsConsent(Level::Touch));
                }
            }
            state.throttle()?;
            state.vault.unlock_material()?
        };

        let master = match &credential {
            Credential::Key(key) => {
                let credentials = material.key_credentials();
                if credentials.is_empty() {
                    return Err(Error::invalid("the store has no security key"));
                }
                let asserted = self
                    .consent
                    .tokens
                    .assert(
                        TokenRequest::Assert {
                            rp: token::rp(material.store_id()),
                            credentials,
                            challenge: token::challenge(material.store_id(), "unlock").to_vec(),
                            salt: Some(token::unlock_salt(material.store_id()).to_vec()),
                            pin: key
                                .pin
                                .as_ref()
                                .map(|pin| Secret::new(pin.expose().to_vec())),
                        },
                        &mut |_| {},
                        &|| false,
                    )
                    .map_err(Error::Token)?;
                asserted
                    .hmac
                    .as_ref()
                    .and_then(|hmac| material.try_key(&asserted.credential, hmac.expose()))
            }
            other => material.try_credential(other),
        };

        let mut state = self.lock();
        let cx = state.cx(session, caller);
        let accepted = match master {
            None => false,
            Some(master) => match state.vault.state() {
                StoreState::Unlocked => state.vault.is_master(&master),
                StoreState::Locked if unlock => {
                    state.vault.install_master(master)?;
                    if let Err(err) = state.load_unlocked() {
                        state.relock();
                        return Err(err);
                    }
                    state.emit(Event::Unlocked);
                    // Whoever was being asked to unlock no longer needs to.
                    state.settle_unlocks();
                    self.wake.notify_all();
                    true
                }
                _ => return Err(Error::Locked),
            },
        };
        let how = match credential {
            Credential::Password(_) => None,
            Credential::Recovery(_) => Some("recovery code"),
            Credential::Key(_) => Some("security key"),
        };
        if !accepted {
            state.failures.push_back(Instant::now());
            let mut record = cx.record(event, "failed");
            if let Some(how) = how {
                note(&mut record, how);
            }
            state.log(record);
            return Err(Error::Denied(
                match credential {
                    Credential::Password(_) => "wrong password",
                    Credential::Recovery(_) => "wrong recovery code",
                    Credential::Key(_) => "that security key does not open the store",
                }
                .into(),
            ));
        }
        state.failures.clear();
        let mut record = cx.record(event, "ok");
        if let Some(how) = how {
            note(&mut record, how);
        }
        state.log(record);
        if session.channel == Channel::Direct {
            // The recovery code stands in for a lost key.
            let level = match credential {
                Credential::Password(_) => Level::Password,
                Credential::Recovery(_) | Credential::Key(_) => Level::Touch,
            };
            let epoch = state.epoch;
            session.authenticate(epoch, level);
        }
        Ok(Reply::Done)
    }
}

impl State {
    pub(crate) fn cx<'a>(&self, session: &'a Session, caller: &'a Caller<'a>) -> Cx<'a> {
        Cx {
            session,
            caller,
            fresh: session.fresh(self.epoch),
            level: self.consent_level(),
        }
    }

    pub(crate) fn log(&self, record: AuditRecord) {
        if let Err(err) = self.record(record) {
            eprintln!("vaultd: cannot write the audit log: {err}");
        }
    }

    /// Writes a record that a change depends on: inside [`State::atomically`]
    /// the change is undone when its record cannot be written.
    pub(crate) fn record(&self, record: AuditRecord) -> Result<()> {
        self.audit.append(&self.vault, &record)?;
        self.written(&record);
        Ok(())
    }

    /// What follows a record: the user hears of one a rule marked, and of
    /// a program that has read many secrets in a short time.
    fn written(&self, record: &AuditRecord) {
        if record.notify {
            // The program, what it did and to what: the same again within
            // a while is not news. A sweep always is.
            let what = format!(
                "{}\0{}\0{}\0{:?}",
                vaultd_proto::shown::program(record.subject.as_ref()),
                record.event,
                record.outcome,
                record.items
            );
            if record.event == "Sweep" || self.repeats.borrow_mut().news(what, Instant::now()) {
                self.alert(record.clone());
            }
        }
        if record.outcome != "released" || record.op != Some(Op::Read) {
            return;
        }
        let Some(subject) = &record.subject else {
            return;
        };
        // A sandboxed app by its id: its path is the runtime's.
        let program = subject.app_id.as_deref().unwrap_or(&subject.exe);
        let now = Instant::now();
        for item in &record.items {
            let Some(items) = self.sweeps.borrow_mut().read(program, *item, now) else {
                continue;
            };
            let mut sweep = record.clone();
            sweep.event = "Sweep".into();
            sweep.outcome = "alarm".into();
            sweep.detail = Some(format!(
                "{} secrets in {} seconds",
                items.len(),
                alarm::WINDOW.as_secs()
            ));
            sweep.items = items;
            sweep.collection = None;
            sweep.grant = None;
            sweep.level = None;
            sweep.notify = true;
            // Its outcome is not a release, so this does not come back here
            // but for the alert.
            self.log(sweep);
        }
    }

    /// Tells the subscribed front ends, with the labels the user knows the
    /// items by. Never blocks.
    ///
    /// Only labels that are plain text in the store go along: a desktop's
    /// notifications are kept in its history, which no key protects.
    fn alert(&self, record: AuditRecord) {
        let mut labels = BTreeMap::new();
        let open = |collection: &Id| {
            self.vault
                .collection_mode(collection)
                .is_ok_and(|mode| mode == MetadataMode::Open)
        };
        if self.vault.state() == StoreState::Unlocked {
            for id in &record.items {
                let shown = self.vault.item_collection(id).is_ok_and(|c| open(&c));
                if shown && let Ok(meta) = self.vault.item_meta(id) {
                    labels.insert(*id, meta.label);
                }
            }
            if let Some(id) = &record.collection
                && open(id)
                && let Some(label) = self
                    .vault
                    .collection_info(id)
                    .ok()
                    .and_then(|info| info.label)
            {
                labels.insert(*id, label);
            }
        }
        let event = Event::Alert(Box::new(Alert { record, labels }));
        for sink in &self.subscribers {
            sink.push(event.clone());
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
        self.vault.db().begin()?;
        let result = work(self);
        let undone = match self.vault.db().end(result.is_ok()) {
            Ok(undone) => undone,
            Err(err) => {
                self.out_of_step();
                return Err(err);
            }
        };
        if undone {
            self.out_of_step();
        }
        result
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

    /// Tells every subscribed connection. Never blocks.
    pub(crate) fn emit(&mut self, event: Event) {
        self.subscribers.retain(|sink| !sink.overflowed());
        for sink in &self.subscribers {
            sink.push(event.clone());
        }
    }

    pub(crate) fn unsubscribe(&mut self, connection: u64) {
        self.subscribers.retain(|sink| sink.id() != connection);
    }

    pub(crate) fn require_unlocked(&self) -> Result<()> {
        match self.vault.state() {
            StoreState::Unlocked => Ok(()),
            StoreState::Locked => Err(Error::Locked),
            StoreState::Uninitialised => Err(Error::Uninitialised),
        }
    }

    /// Seconds until another password may be tried, after too many wrong ones.
    pub(crate) fn throttled(&mut self) -> Option<u64> {
        while self
            .failures
            .front()
            .is_some_and(|at| at.elapsed() > FAILURE_WINDOW)
        {
            self.failures.pop_front();
        }
        match self.failures.front() {
            Some(oldest) if self.failures.len() >= FAILURE_LIMIT => {
                Some(FAILURE_WINDOW.saturating_sub(oldest.elapsed()).as_secs() + 1)
            }
            _ => None,
        }
    }

    fn throttle(&mut self) -> Result<()> {
        match self.throttled() {
            Some(wait) => Err(Error::RateLimited(format!(
                "too many failed attempts. Try again in {wait} s."
            ))),
            None => Ok(()),
        }
    }

    /// Loads what only exists under the master key.
    pub(crate) fn load_unlocked(&mut self) -> Result<()> {
        self.grants.load(&self.vault)?;
        self.policy = match self.vault.sealed_get("policy")? {
            Some(bytes) => decode(&bytes).map_err(|_| Error::Corrupt("policy"))?,
            None => policy::default_policy(),
        };
        self.keys = self.vault.key_records()?;
        Ok(())
    }

    /// What consent takes: the password, or a touch of a key.
    pub(crate) fn consent_level(&self) -> Level {
        if self.keys.touch {
            Level::Touch
        } else {
            Level::Password
        }
    }

    pub(crate) fn relock(&mut self) {
        self.vault.lock();
        self.grants.clear();
        self.keys = KeyRecords::default();
        self.policy = policy::default_policy();
        self.epoch += 1;
        // A lock ends everything that was waiting on the user.
        self.dismiss_all("store locked", consent::Close::Withdrawn);
        self.emit(Event::Locked);
    }

    fn init(
        &mut self,
        session: &mut Session,
        caller: &Caller<'_>,
        password: &Secret,
        kdf: KdfParams,
    ) -> Result<Reply> {
        if self.vault.state() != StoreState::Uninitialised {
            return Err(Error::Exists("the store"));
        }
        if session.channel != Channel::Direct {
            return Err(Error::Unsupported(
                "cannot create the store over a relayed connection".into(),
            ));
        }
        if password.is_empty() {
            return Err(Error::invalid("the password must not be empty"));
        }
        let created = self.cx(session, caller).record("Init", "ok");
        let (recovery_code, default_collection) = self.atomically(|state| {
            let made = state.vault.init(password.expose(), kdf)?;
            state.record(created)?;
            Ok(made)
        })?;
        self.grants.clear();
        self.policy = policy::default_policy();
        session.authenticate(self.epoch, Level::Password);
        Ok(Reply::Init(InitReply {
            recovery_code,
            default_collection,
        }))
    }

    fn set_password(
        &mut self,
        session: &mut Session,
        caller: &Caller<'_>,
        password: &Secret,
        kdf: KdfParams,
    ) -> Result<Reply> {
        let cx = self.cx(session, caller);
        self.require_unlocked()?;
        cx.require_fresh()?;
        if password.is_empty() {
            return Err(Error::invalid("the password must not be empty"));
        }
        let changed = cx.record("SetPassword", "ok");
        self.atomically(|state| {
            state.vault.set_password(password.expose(), kdf)?;
            state.record(changed)
        })?;
        Ok(Reply::Done)
    }

    /// Replaces the recovery code, for whoever has just given the
    /// password: the same as it takes to replace the password itself.
    fn new_recovery_code(&mut self, session: &Session, caller: &Caller<'_>) -> Result<Reply> {
        let cx = self.cx(session, caller);
        self.require_unlocked()?;
        cx.require_fresh()?;
        let changed = cx.record("NewRecoveryCode", "ok");
        let code = self.atomically(|state| {
            let code = state.vault.new_recovery_code()?;
            state.record(changed)?;
            Ok(code)
        })?;
        Ok(Reply::RecoveryCode(code))
    }

    /// Drops audit records that are older than they are kept for. Looked
    /// at when the core starts and about once a day after that.
    fn prune_audit(&mut self) {
        let Some(keep) = self.audit_keep else {
            return;
        };
        if self.pruned.is_some_and(|at| at.elapsed() < PRUNE_EVERY) {
            return;
        }
        self.pruned = Some(Instant::now());
        let keep = i64::try_from(keep.as_secs()).unwrap_or(i64::MAX);
        if let Err(err) = self.audit.prune(&self.vault, keep) {
            eprintln!("vaultd: cannot remove old audit records: {err}");
        }
    }

    fn handle(&mut self, session: &mut Session, caller: &Caller<'_>, call: Call) -> Result<Reply> {
        self.grants.sweep();
        self.prune_audit();
        let cx = self.cx(session, caller);
        match call {
            Call::Status => {
                let (collections, items) = match self.vault.state() {
                    StoreState::Uninitialised => (0, 0),
                    _ => self.vault.counts()?,
                };
                Ok(Reply::Status(StatusReply {
                    state: self.vault.state(),
                    mode: Mode::User,
                    collections,
                    items,
                    authenticated: cx.is_fresh(),
                    keys: match self.vault.state() {
                        StoreState::Uninitialised => 0,
                        _ => self.vault.key_count()?,
                    },
                    touch: self.keys.touch,
                }))
            }
            Call::Whoami => Ok(Reply::Whoami(caller.subject.summary())),
            Call::KeyList => self.key_list(),
            Call::KeyRemove(id) => self.key_remove(&cx, &id.id),
            Call::SetKeyConsent(set) => self.set_key_consent(&cx, set),
            Call::Lock | Call::LockWith(_) => {
                let reason = match call {
                    Call::LockWith(lock) => Some(lock.reason),
                    _ => None,
                };
                self.lock_store(&cx, reason);
                session.authenticated = None;
                Ok(Reply::Done)
            }

            Call::ListCollections => Ok(Reply::Collections(self.vault.list_collections()?)),
            Call::CreateCollection(new) => {
                self.require_unlocked()?;
                // Taking an alias away from another collection is an
                // administrative change, like SetAlias.
                if let Some(alias) = &new.alias
                    && self.vault.alias(alias)?.is_some()
                {
                    cx.require_fresh()?;
                }
                let mut record = cx.record("CreateCollection", "ok");
                let info = self.atomically(|state| {
                    let info = state.vault.create_collection(
                        &new.label,
                        new.metadata,
                        new.alias.as_deref(),
                    )?;
                    record.collection = Some(info.id);
                    state.record(record)?;
                    Ok(info)
                })?;
                self.emit(Event::CollectionCreated(ById { id: info.id }));
                Ok(Reply::Collection(info))
            }
            Call::DeleteCollection(by) => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                let items = self.vault.list_items(&by.id)?;
                let mut record = cx.record("DeleteCollection", "ok");
                record.collection = Some(by.id);
                note(&mut record, format!("{} items", items.len()));
                self.atomically(|state| {
                    state.vault.delete_collection(&by.id)?;
                    for item in &items {
                        state
                            .grants
                            .forget(&state.vault, ObjectMatch::Item(*item))?;
                    }
                    state
                        .grants
                        .forget(&state.vault, ObjectMatch::Collection(by.id))?;
                    state.record(record)
                })?;
                self.emit(Event::CollectionDeleted(by));
                Ok(Reply::Done)
            }
            Call::SetAlias(alias) => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                let mut record = cx.record("SetAlias", "ok");
                record.collection = alias.collection;
                note(&mut record, format!("alias {}", alias.name));
                self.atomically(|state| {
                    state.vault.set_alias(&alias.name, alias.collection)?;
                    state.record(record)
                })?;
                if let Some(id) = alias.collection {
                    self.emit(Event::CollectionChanged(ById { id }));
                }
                Ok(Reply::Done)
            }

            Call::Search(search) => {
                let collection = match &search.collection {
                    Some(collection) => Some(self.vault.resolve(collection)?),
                    None => None,
                };
                let found = self.vault.find(&search.attrs, collection.as_ref())?;
                self.item_refs(&cx, found)
            }
            Call::ListItems(list) => {
                let collection = self.vault.resolve(&list.collection)?;
                let items = self.vault.list_items(&collection)?;
                self.item_refs(&cx, items.into_iter().map(|id| (id, collection)).collect())
            }
            Call::GetItem(by) => {
                let collection = self.vault.item_collection(&by.id)?;
                Ok(Reply::Item(self.item_ref(&cx, by.id, collection)?))
            }
            Call::CreateItem(new) => self.create_item(&cx, new),
            Call::UpdateItem(update) => self.update_item(&cx, update),
            Call::DeleteItem(by) => {
                self.require_unlocked()?;
                let collection = self.vault.item_collection(&by.id)?;
                let verdict = self.authorize(&cx, "DeleteItem", &by.id, &collection, Op::Delete)?;
                let record = self.allowed(
                    &cx,
                    "DeleteItem",
                    "ok",
                    &by.id,
                    &collection,
                    Op::Delete,
                    &verdict,
                );
                self.atomically(|state| {
                    state.vault.delete_item(&by.id)?;
                    state
                        .grants
                        .forget(&state.vault, ObjectMatch::Item(by.id))?;
                    state.record(record)
                })?;
                self.emit(Event::ItemDeleted(ItemEvent {
                    id: by.id,
                    collection,
                }));
                Ok(Reply::Done)
            }
            Call::RequestAccess(request) => self.request_access(&cx, request).map(Reply::Access),
            Call::GetSecret(by) => self.get_secret(&cx, &by.id, None),
            Call::GetSecretFor(get) => self.get_secret(&cx, &get.id, Some(&get.command)),

            Call::ListGrants => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                Ok(Reply::Grants(self.grants.list().to_vec()))
            }
            Call::RevokeGrant(by) => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                let mut record = cx.record("RevokeGrant", "ok");
                self.atomically(|state| {
                    let Some(grant) = state.grants.revoke(&state.vault, &by.id)? else {
                        return Err(Error::NotFound("grant"));
                    };
                    record.grant = Some(grant.id);
                    match grant.object {
                        ObjectMatch::Item(item) => record.items.push(item),
                        ObjectMatch::Collection(collection) => {
                            record.collection = Some(collection);
                        }
                    }
                    state.record(record)
                })?;
                Ok(Reply::Done)
            }
            Call::GetPolicy => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                Ok(Reply::Policy(self.policy.clone()))
            }
            Call::SetPolicy(new) => {
                self.require_unlocked()?;
                self.require_root(&cx)?;
                cx.require_fresh()?;
                policy::validate(&new.policy)?;
                // A rule nothing can answer would lock its items away.
                if self.keys.keys.is_empty()
                    && new
                        .policy
                        .rules
                        .iter()
                        .any(|rule| rule.level == Some(Level::Touch))
                {
                    return Err(Error::invalid(
                        "a rule asks for a security key, and the store has none. \
                         Add one with `vaultctl key add` first.",
                    ));
                }
                let sealed = encode(&new.policy)?;
                let mut record = cx.record("SetPolicy", "ok");
                note(&mut record, format!("{} rules", new.policy.rules.len()));
                self.atomically(|state| {
                    state.vault.sealed_put("policy", &sealed)?;
                    state.record(record)
                })?;
                self.policy = new.policy;
                Ok(Reply::Done)
            }
            Call::AuditTail(tail) => {
                let mut entries = self.audit.tail(&self.vault, tail.count)?;
                self.label_entries(&cx, &mut entries);
                Ok(Reply::Audit(entries))
            }
            Call::AuditVerify => Ok(Reply::AuditVerify(self.audit.verify(&self.vault)?)),
            Call::Check => self.check(&cx).map(Reply::Check),

            Call::SshGenerate(new) => self.ssh_generate(&cx, &new.label).map(Reply::SshKey),
            Call::SshList => self.ssh_list(&cx).map(Reply::SshKeys),

            Call::Subscribe => {
                let sink = &cx.session.sink;
                if !self.subscribers.iter().any(|known| known.id() == sink.id()) {
                    self.subscribers.push(sink.clone());
                }
                Ok(Reply::Done)
            }
            Call::StartConsent(start) => self.start_consent(&cx, start),
            Call::GetConsent(by) => self.consent_info(&by.id).map(Reply::Consent),
            Call::CancelConsent(by) => self.cancel_consent(&cx, &by.id),
            Call::ListConsents => Ok(Reply::Consents(self.pending_consents())),

            Call::Hello(_)
            | Call::Confirm(_)
            | Call::Init(_)
            | Call::Unlock(_)
            | Call::Authenticate(_)
            | Call::SetPassword(_)
            | Call::NewRecoveryCode
            | Call::AnswerConsent(_)
            | Call::ShowConsent
            | Call::Export(_)
            | Call::Import(_)
            | Call::AddGrant(_)
            | Call::KeyAdd(_)
            | Call::AuthenticateKey(_) => Err(Error::Internal(
                "request routed to the wrong handler".into(),
            )),
        }
    }

    /// Whether the caller may hand out permissions at all.
    fn may_assign(&self, cx: &Cx<'_>) -> Result<()> {
        if cx.session.channel != Channel::Direct {
            return Err(Error::Unsupported(
                "cannot add grants over a relayed connection".into(),
            ));
        }
        self.require_unlocked()?;
        self.require_root(cx)?;
        cx.require_fresh()
    }

    /// In system mode, what leaves lasting access behind takes root as
    /// well as the password: a permission that stands, the policy, and a
    /// copy of everything. The password alone is what a look-alike of
    /// the prompt gets, and with this it gets what the store hands out
    /// while it is watched and no more. In user mode there is nobody to
    /// ask but the user, and the password is all there is.
    pub(crate) fn require_root(&self, cx: &Cx<'_>) -> Result<()> {
        if self.apart && !cx.session.admin {
            return Err(Error::Denied(
                "this store is in system mode, so this must be run as root: \
                 sudo vaultctl --owner USER ..."
                    .into(),
            ));
        }
        Ok(())
    }

    fn add_grant(
        &mut self,
        cx: &Cx<'_>,
        new: AddGrant,
        subject: SubjectMatch,
    ) -> Result<GrantInfo> {
        self.may_assign(cx)?;
        if new.ops == Ops::default() {
            return Err(Error::invalid("a grant must allow at least one operation"));
        }
        let exists = match &new.object {
            ObjectMatch::Item(id) => self.vault.db().item(id)?.is_some(),
            ObjectMatch::Collection(id) => self.vault.db().collection(id)?.is_some(),
        };
        if !exists {
            return Err(Error::NotFound(match new.object {
                ObjectMatch::Item(_) => "item",
                ObjectMatch::Collection(_) => "collection",
            }));
        }
        let mut record = cx.record("AddGrant", "ok");
        match new.object {
            ObjectMatch::Item(item) => record.items.push(item),
            ObjectMatch::Collection(collection) => record.collection = Some(collection),
        }
        note(&mut record, format!("for {}", new.exe));
        self.atomically(|state| {
            let grant = state
                .grants
                .assign(&state.vault, subject, new.object, new.ops)?;
            record.grant = Some(grant.id);
            state.record(record)?;
            Ok(grant)
        })
    }

    /// Deny rule, then a rule that asks every time, then grant, then the
    /// first matching rule.
    fn verdict(
        &self,
        who: &Who<'_>,
        item: Option<&Id>,
        collection: &Id,
        op: Op,
    ) -> Result<Verdict> {
        let mut names = vec![collection.to_string()];
        names.extend(self.vault.aliases_of(collection)?);
        let decision = policy::evaluate(
            &self.policy,
            &Query {
                subject: who.subject,
                channel: who.channel,
                collection: &names,
                op,
            },
        );
        // A store that takes a key for consent takes one for everything.
        let decision = Decision {
            level: decision.level.max(self.consent_level()),
            ..decision
        };
        let mut verdict = Verdict {
            outcome: Outcome::Ask,
            grant: None,
            inline: false,
            decision,
        };
        if decision.action == Action::Deny {
            verdict.outcome = Outcome::Deny;
        } else if decision.action == Action::AskAlways {
            // Only what a prompt just left counts, or the password given
            // on this very connection.
            let after = self.since(who, item)?;
            if let Some(grant) = self
                .grants
                .find_once(who.subject, item, collection, op, after)
            {
                verdict.outcome = Outcome::Allow;
                verdict.grant = Some(grant.id);
            } else if who.fresh >= Some(decision.level) {
                verdict.outcome = Outcome::Allow;
                verdict.inline = true;
            }
        } else if let Some(grant) = self.granted(who, item, collection, op)? {
            verdict.outcome = Outcome::Allow;
            verdict.grant = Some(grant.id);
        } else if decision.action == Action::Allow {
            verdict.outcome = Outcome::Allow;
        } else if who.fresh >= Some(decision.level) {
            verdict.outcome = Outcome::Allow;
            verdict.inline = true;
        }
        Ok(verdict)
    }

    /// The number a grant has to come after to count for `who` on
    /// `item`: that of the last grant given before the item became
    /// another program's. `None` where any grant will do: for an item
    /// that is nobody's or the caller's own, and for what is not about
    /// one item.
    fn since(&self, who: &Who<'_>, item: Option<&Id>) -> Result<Option<u64>> {
        let Some(item) = item else {
            return Ok(None);
        };
        Ok(self
            .vault
            .item_meta(item)?
            .written
            .filter(|written| !who.subject.matches(&written.by))
            .map(|written| written.at))
    }

    /// The grant that lets `who` do `op`. One for an item is good for the
    /// secret that was there when it was given: after another program put
    /// its own in, the ones given before do not count, to read it or to
    /// change it. A program that leaves an item where another will store
    /// its secret would otherwise read that secret with the grant it got
    /// for making the item.
    fn granted(
        &self,
        who: &Who<'_>,
        item: Option<&Id>,
        collection: &Id,
        op: Op,
    ) -> Result<Option<&GrantInfo>> {
        // Most callers hold no grant at all, and the item is not opened
        // for them.
        if self
            .grants
            .find(who.subject, item, collection, op, None)
            .is_none()
        {
            return Ok(None);
        }
        let after = self.since(who, item)?;
        Ok(self.grants.find(who.subject, item, collection, op, after))
    }

    /// Notes that the caller's program put a secret into `item`. Where
    /// the item was another program's, or nobody's, it is the caller's
    /// from here on: the grants given so far no longer read it unasked,
    /// and the caller may read what it wrote, as it may what it created.
    /// A program that writes its own item again changes nothing.
    fn wrote(&mut self, cx: &Cx<'_>, item: &Id) -> Result<()> {
        let by = cx.caller.subject.matcher();
        let made_it = |grant: &GrantInfo| {
            grant.origin == Origin::Creator
                && grant.object == ObjectMatch::Item(*item)
                && cx.caller.subject.matches(&grant.subject)
        };
        let at = match self.vault.item_meta(item)?.written {
            Some(written) if written.by == by => return Ok(()),
            // From before items noted whose they are, and written again
            // by the program that made it: its own all along, and every
            // grant given for it since still stands.
            None if self.grants.list().iter().any(made_it) => 0,
            _ => self.grants.clock(),
        };
        self.vault.mark_written(item, Written { by, at })?;
        self.grants.add(
            &self.vault,
            NewGrant {
                subject: cx.caller.subject,
                pidfd: cx.caller.pidfd,
                object: ObjectMatch::Item(*item),
                ops: Ops::READ,
                level: None,
                lifetime: Lifetime::Persistent,
                origin: Origin::Creator,
            },
        )?;
        Ok(())
    }

    /// Like [`State::verdict`], turning anything but an allowance into the
    /// error the client gets, and logging the refusal.
    pub(crate) fn authorize(
        &self,
        cx: &Cx<'_>,
        event: &str,
        item: &Id,
        collection: &Id,
        op: Op,
    ) -> Result<Verdict> {
        let verdict = self.verdict(&cx.who(), Some(item), collection, op)?;
        let (outcome, err) = match verdict.outcome {
            Outcome::Allow => return Ok(verdict),
            Outcome::Ask => (
                "needs-consent",
                Error::NeedsConsentFor(verdict.decision.level, *item),
            ),
            Outcome::Deny => ("denied", Error::Denied("policy denies this request".into())),
        };
        let mut record = self.allowed(cx, event, outcome, item, collection, op, &verdict);
        let kind = (cx.caller.subject.instance, event.to_owned(), *item, outcome);
        match self.refusals.borrow_mut().note(kind, Instant::now()) {
            Noted::Record => {}
            Noted::RecordLast => note(
                &mut record,
                "more of the same within a minute are counted, not recorded",
            ),
            Noted::RecordAfter(unrecorded) => {
                note(&mut record, format!("{unrecorded} more before this one"));
            }
            Noted::Count => return Err(err),
        }
        self.log(record);
        Err(err)
    }

    /// Hands out a secret. `command` is what the caller says it reads it
    /// for, which the log repeats as the caller's word.
    fn get_secret(&mut self, cx: &Cx<'_>, id: &Id, command: Option<&str>) -> Result<Reply> {
        self.require_unlocked()?;
        let collection = self.vault.item_collection(id)?;
        // Not for a grant either: whoever may read a key gets
        // signatures made with it, and the key stays.
        if self.is_ssh_key(id)? {
            let mut record = cx.record("GetSecret", "denied");
            record.items.push(*id);
            record.collection = Some(collection);
            record.op = Some(Op::Read);
            note(&mut record, "SSH key");
            self.log(record);
            return Err(Error::Denied(
                "this is an SSH private key. vaultd signs with it and never releases it.".into(),
            ));
        }
        let verdict = self.authorize(cx, "GetSecret", id, &collection, Op::Read)?;
        let (secret, content_type) = self.vault.read_secret(id)?;
        let mut record = self.allowed(
            cx,
            "GetSecret",
            "released",
            id,
            &collection,
            Op::Read,
            &verdict,
        );
        if let Some(command) = command {
            note(&mut record, format!("run {}", bare(command)));
        }
        // No record, no secret.
        self.record(record)?;
        if let Some(grant) = &verdict.grant {
            // A grant for once covers the client's next few reads of the
            // item, which are the same request (see `grants::ONCE_WINDOW`).
            // Not where a rule asks every time: there each read is what an
            // answer is for.
            if verdict.decision.action == Action::AskAlways {
                self.grants.used(&self.vault, grant, Op::Read);
            } else {
                self.grants.read_with(&self.vault, grant);
            }
        }
        Ok(Reply::Secret(SecretReply {
            secret,
            content_type,
        }))
    }

    /// The audit record for a decision about one item.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn allowed(
        &self,
        cx: &Cx<'_>,
        event: &str,
        outcome: &str,
        item: &Id,
        collection: &Id,
        op: Op,
        verdict: &Verdict,
    ) -> AuditRecord {
        let mut record = cx.record(event, outcome);
        record.items.push(*item);
        record.collection = Some(*collection);
        record.op = Some(op);
        record.grant = verdict.grant;
        if verdict.inline || verdict.outcome == Outcome::Ask {
            record.level = Some(verdict.decision.level);
        }
        if verdict.inline {
            note(&mut record, "password presented on this connection");
        } else if verdict.outcome == Outcome::Allow && verdict.grant.is_none() {
            note(&mut record, "allowed by policy");
        }
        record.notify = verdict.decision.notify;
        record
    }

    /// Locks the store, noting why when the front end said.
    fn lock_store(&mut self, cx: &Cx<'_>, reason: Option<LockReason>) {
        if self.vault.state() == StoreState::Unlocked {
            self.relock();
            let mut record = cx.record("Lock", "ok");
            if let Some(reason) = reason {
                note(&mut record, reason.tag());
            }
            self.log(record);
        }
    }

    /// Puts the current labels next to audit records, of the items whose
    /// metadata the caller may see and of their collections. Only while
    /// the store is unlocked, and never into the records themselves.
    fn label_entries(&self, cx: &Cx<'_>, entries: &mut [AuditEntry]) {
        if self.vault.state() != StoreState::Unlocked {
            return;
        }
        let mut known: BTreeMap<Id, Option<String>> = BTreeMap::new();
        for entry in entries {
            let record = &entry.record;
            for id in &record.items {
                let label = known
                    .entry(*id)
                    .or_insert_with(|| self.item_label(cx, id))
                    .clone();
                if let Some(label) = label {
                    entry.labels.insert(*id, label);
                }
            }
            if let Some(id) = &record.collection {
                let label = known
                    .entry(*id)
                    .or_insert_with(|| {
                        self.vault
                            .collection_info(id)
                            .ok()
                            .and_then(|info| info.label)
                    })
                    .clone();
                if let Some(label) = label {
                    entry.labels.insert(*id, label);
                }
            }
        }
    }

    /// The label of an item that still exists, if the caller may see it.
    fn item_label(&self, cx: &Cx<'_>, id: &Id) -> Option<String> {
        let collection = self.vault.item_collection(id).ok()?;
        let item = self.item_ref(cx, *id, collection).ok()?;
        item.meta.map(|meta| meta.label)
    }

    fn item_refs(&self, cx: &Cx<'_>, items: Vec<(Id, Id)>) -> Result<Reply> {
        items
            .into_iter()
            .map(|(id, collection)| self.item_ref(cx, id, collection))
            .collect::<Result<Vec<_>>>()
            .map(Reply::Items)
    }

    pub(crate) fn item_ref(&self, cx: &Cx<'_>, id: Id, collection: Id) -> Result<ItemRef> {
        if self.vault.state() != StoreState::Unlocked {
            return Ok(ItemRef {
                id,
                collection,
                access: Access::Locked,
                meta: None,
            });
        }
        let access = match self
            .verdict(&cx.who(), Some(&id), &collection, Op::Read)?
            .outcome
        {
            Outcome::Allow => Access::Granted,
            Outcome::Ask => Access::Ask,
            Outcome::Deny => Access::Denied,
        };
        let visible = match access {
            Access::Granted => true,
            Access::Ask => self.vault.collection_mode(&collection)? == MetadataMode::Open,
            _ => false,
        };
        Ok(ItemRef {
            id,
            collection,
            access,
            meta: if visible {
                Some(self.vault.item_meta(&id)?)
            } else {
                None
            },
        })
    }

    fn create_item(&mut self, cx: &Cx<'_>, new: CreateItem) -> Result<Reply> {
        self.require_unlocked()?;
        let collection = self.vault.resolve(&new.collection)?;
        // An item of that type is one the core signs with. What goes
        // into one is checked where keys come in, which is not here.
        if new.content_type == SSH_KEY_TYPE {
            return Err(Error::invalid(NOT_HOW_KEYS_ARE_MADE));
        }

        if new.replace
            && let Some(existing) = self.vault.find_exact(&collection, &new.attrs)?
        {
            if self.is_ssh_key(&existing)? {
                return Err(Error::invalid(NOT_HOW_KEYS_ARE_MADE));
            }
            let verdict = self.authorize(cx, "CreateItem", &existing, &collection, Op::Write)?;
            let record = self.allowed(
                cx,
                "CreateItem",
                "replaced",
                &existing,
                &collection,
                Op::Write,
                &verdict,
            );
            self.atomically(|state| {
                state.vault.update_item(
                    &existing,
                    Some(&new.label),
                    None,
                    Some(&new.secret),
                    Some(&new.content_type),
                )?;
                state.wrote(cx, &existing)?;
                state.record(record)
            })?;
            if let Some(grant) = &verdict.grant {
                self.grants.used(&self.vault, grant, Op::Write);
            }
            self.emit(Event::ItemChanged(ItemEvent {
                id: existing,
                collection,
            }));
            return Ok(Reply::Item(self.item_ref(cx, existing, collection)?));
        }

        // Storing a secret discloses nothing, so it needs no consent. A deny
        // rule still applies.
        if self
            .verdict(&cx.who(), None, &collection, Op::Write)?
            .outcome
            == Outcome::Deny
        {
            let mut record = cx.record("CreateItem", "denied");
            record.collection = Some(collection);
            record.op = Some(Op::Write);
            self.log(record);
            return Err(Error::Denied("policy denies this request".into()));
        }
        let mut record = cx.record("CreateItem", "ok");
        record.collection = Some(collection);
        record.op = Some(Op::Write);
        // The item, the grant that makes it its creator's, and the record
        // of both. An item without that grant would make the program that
        // stored it ask to read it back.
        let id = self.atomically(|state| {
            let id = state.vault.create_item(
                &collection,
                &new.label,
                &new.attrs,
                &new.secret,
                &new.content_type,
            )?;
            // Its creator's, from the first: noted before the grant that
            // says so is given, which is then one given after.
            let written = Written {
                by: cx.caller.subject.matcher(),
                at: state.grants.clock(),
            };
            state.vault.mark_written(&id, written)?;
            let grant = state.grants.add(
                &state.vault,
                NewGrant {
                    subject: cx.caller.subject,
                    pidfd: cx.caller.pidfd,
                    object: ObjectMatch::Item(id),
                    ops: Ops::ALL,
                    level: None,
                    lifetime: Lifetime::Persistent,
                    origin: Origin::Creator,
                },
            )?;
            record.items.push(id);
            record.grant = Some(grant.id);
            state.record(record)?;
            Ok(id)
        })?;
        self.emit(Event::ItemCreated(ItemEvent { id, collection }));
        Ok(Reply::Item(self.item_ref(cx, id, collection)?))
    }

    fn update_item(&mut self, cx: &Cx<'_>, update: UpdateItem) -> Result<Reply> {
        self.require_unlocked()?;
        let collection = self.vault.item_collection(&update.id)?;
        // A key keeps what makes it one; its label is free to change.
        let is_key = self.is_ssh_key(&update.id)?;
        let becomes_key = update.content_type.as_deref() == Some(SSH_KEY_TYPE);
        let remade =
            update.secret.is_some() || update.attrs.is_some() || update.content_type.is_some();
        if (is_key && remade) || (!is_key && becomes_key) {
            return Err(Error::invalid(NOT_HOW_KEYS_ARE_MADE));
        }
        let verdict = self.authorize(cx, "UpdateItem", &update.id, &collection, Op::Write)?;
        let record = self.allowed(
            cx,
            "UpdateItem",
            "ok",
            &update.id,
            &collection,
            Op::Write,
            &verdict,
        );
        self.atomically(|state| {
            state.vault.update_item(
                &update.id,
                update.label.as_deref(),
                update.attrs.as_ref(),
                update.secret.as_ref(),
                update.content_type.as_deref(),
            )?;
            if update.secret.is_some() {
                state.wrote(cx, &update.id)?;
            }
            state.record(record)
        })?;
        if let Some(grant) = &verdict.grant {
            self.grants.used(&self.vault, grant, Op::Write);
        }
        self.emit(Event::ItemChanged(ItemEvent {
            id: update.id,
            collection,
        }));
        Ok(Reply::Item(self.item_ref(cx, update.id, collection)?))
    }

    /// Sorts the items of an access request by what stands between the
    /// subject and each of them.
    ///
    /// `consented` says the user has just agreed to the request through a
    /// prompt, with the password or a key, which is worth what the same on
    /// the connection is worth.
    /// Items that have been deleted meanwhile are then passed over.
    pub(crate) fn plan_access(
        &self,
        who: &Who<'_>,
        items: &[Id],
        ops: &[Op],
        lifetime: Lifetime,
        consented: Option<Level>,
    ) -> Result<Plan> {
        let mut plan = Plan {
            granted: Vec::new(),
            to_grant: Vec::new(),
            refused: Vec::new(),
            ask: Vec::new(),
            needs: None,
            cap: Lifetime::Persistent,
        };
        for item in items {
            let collection = match self.vault.item_collection(item) {
                Ok(collection) => collection,
                Err(Error::NotFound(_)) if consented.is_some() => continue,
                Err(err) => return Err(err),
            };
            let mut lifetime = lifetime;
            let mut wanted = false;
            let mut asking = false;
            let mut denied = false;
            for op in ops {
                let verdict = self.verdict(who, Some(item), &collection, *op)?;
                let level = verdict.decision.level;
                match verdict.outcome {
                    Outcome::Deny => denied = true,
                    Outcome::Allow if !verdict.inline => {}
                    Outcome::Ask if consented < Some(level) => {
                        asking = true;
                        plan.needs = Some(plan.needs.map_or(level, |known| known.max(level)));
                        plan.cap = plan.cap.min(verdict.decision.max_lifetime);
                    }
                    Outcome::Allow | Outcome::Ask => {
                        wanted = true;
                        lifetime = lifetime.min(verdict.decision.max_lifetime);
                    }
                }
            }
            if denied {
                plan.refused.push(*item);
            } else if asking {
                plan.ask.push(*item);
            } else if wanted {
                plan.to_grant.push((*item, lifetime));
            } else {
                plan.granted.push(*item);
            }
        }
        Ok(plan)
    }

    pub(crate) fn check_access_request(request: &RequestAccess) -> Result<Vec<Op>> {
        let ops = request.ops.list();
        if request.items.is_empty() || request.items.len() > MAX_BATCH {
            return Err(Error::invalid(format!(
                "a request must name between 1 and {MAX_BATCH} items"
            )));
        }
        if ops.is_empty() {
            return Err(Error::invalid("no operation was requested"));
        }
        Ok(ops)
    }

    /// Turns a consent that is already present on the connection into grants.
    pub(crate) fn request_access(
        &mut self,
        cx: &Cx<'_>,
        request: RequestAccess,
    ) -> Result<AccessReply> {
        self.require_unlocked()?;
        let ops = State::check_access_request(&request)?;

        // Decide everything before granting anything.
        let Plan {
            mut granted,
            to_grant,
            refused,
            needs,
            ..
        } = self.plan_access(&cx.who(), &request.items, &ops, request.lifetime, None)?;
        if let Some(level) = needs {
            let mut record = cx.record("RequestAccess", "needs-consent");
            record.items = request.items.clone();
            record.level = Some(level);
            self.log(record);
            return Err(Error::NeedsConsent(level));
        }

        let mut shortest = request.lifetime;
        let mut record = cx.record("RequestAccess", "granted");
        self.atomically(|state| {
            for (item, lifetime) in to_grant {
                let grant = state.grants.add(
                    &state.vault,
                    NewGrant {
                        subject: cx.caller.subject,
                        pidfd: cx.caller.pidfd,
                        object: ObjectMatch::Item(item),
                        ops: request.ops,
                        level: cx.fresh,
                        lifetime,
                        origin: Origin::Consent,
                    },
                )?;
                shortest = shortest.min(grant.lifetime);
                granted.push(item);
            }
            record.items = granted.clone();
            record.level = cx.fresh;
            if shortest != Lifetime::Once {
                note(&mut record, consent::lifetime_word(shortest));
            }
            if !refused.is_empty() {
                note(&mut record, format!("{} denied by policy", refused.len()));
            }
            state.record(record)
        })?;
        Ok(AccessReply {
            granted,
            lifetime: shortest,
        })
    }
}
