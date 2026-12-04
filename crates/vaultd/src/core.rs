//! Request handling: who may do what, and the record of it.

use std::collections::VecDeque;
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use vaultd_proto::frame::{decode, encode};
use vaultd_proto::{
    Access, AccessReply, Action, AuditRecord, Call, Channel, CreateItem, Credential, HelloReply,
    Id, InitReply, ItemRef, Level, Lifetime, MetadataMode, Mode, ObjectMatch, Op, Ops, Origin,
    PROTOCOL_VERSION, Policy, Reply, RequestAccess, Secret, SecretReply, StatusReply, StoreState,
    UpdateItem,
};

use crate::audit::Audit;
use crate::crypto::{self, KdfParams};
use crate::error::{Error, Result};
use crate::grants::{Grants, NewGrant};
use crate::policy::{self, Decision, Query};
use crate::subject::{Inspector, Subject};
use crate::vault::Vault;

/// How long a password stays good for on the connection that presented it.
const FRESH: Duration = Duration::from_secs(60);
/// Wrong passwords tolerated within [`FAILURE_WINDOW`].
const FAILURE_LIMIT: usize = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(300);
/// Time one password check should take on this machine.
const KDF_TARGET_MS: u64 = 500;
const MAX_BATCH: usize = 256;

pub struct Config {
    /// Fixed password-hashing cost. `None` measures the machine on first use.
    pub kdf: Option<KdfParams>,
    /// Copy audit records to the journal.
    pub journal: bool,
}

/// Per-connection state.
pub struct Session {
    hello: bool,
    channel: Channel,
    client: String,
    /// When the password was last presented here, and the lock epoch then.
    authenticated: Option<(Instant, u64)>,
}

impl Default for Session {
    fn default() -> Self {
        Session {
            hello: false,
            channel: Channel::Direct,
            client: String::new(),
            authenticated: None,
        }
    }
}

impl Session {
    pub fn channel(&self) -> Channel {
        self.channel
    }

    pub fn client(&self) -> &str {
        &self.client
    }

    fn fresh(&self, epoch: u64) -> bool {
        self.authenticated
            .is_some_and(|(at, then)| then == epoch && at.elapsed() < FRESH)
    }
}

/// The process a request is made for.
pub struct Caller<'a> {
    pub subject: &'a Subject,
    pub pidfd: BorrowedFd<'a>,
    /// The connection's own peer, when it forwards for someone else.
    pub relayer: Option<&'a Subject>,
}

pub struct Core {
    state: Mutex<State>,
    kdf: OnceLock<KdfParams>,
    inspector: Inspector,
}

struct State {
    vault: Vault,
    grants: Grants,
    policy: Policy,
    audit: Audit,
    failures: VecDeque<Instant>,
    /// Bumped on every lock, so a password presented before it stops counting.
    epoch: u64,
}

/// One request as the handlers see it.
struct Cx<'a> {
    session: &'a Session,
    caller: &'a Caller<'a>,
    fresh: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Allow,
    Ask,
    Deny,
}

struct Verdict {
    outcome: Outcome,
    /// The grant that allows it, if one does.
    grant: Option<Id>,
    /// Allowed because the password was just presented on this connection.
    inline: bool,
    decision: Decision,
}

fn note(record: &mut AuditRecord, text: impl AsRef<str>) {
    match &mut record.detail {
        Some(detail) => {
            detail.push_str("; ");
            detail.push_str(text.as_ref());
        }
        None => record.detail = Some(text.as_ref().to_owned()),
    }
}

impl Cx<'_> {
    fn record(&self, event: &str, outcome: &str) -> AuditRecord {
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
        };
        if let Some(relayer) = self.caller.relayer {
            note(&mut record, format!("relayed by {}", relayer.exe));
        }
        record
    }

    fn require_fresh(&self) -> Result<()> {
        if self.fresh {
            Ok(())
        } else {
            Err(Error::NeedsConsent(Level::Password))
        }
    }
}

impl Core {
    pub fn open(dir: &Path, config: Config) -> Result<Core> {
        let kdf = OnceLock::new();
        if let Some(params) = config.kdf {
            let _ = kdf.set(params);
        }
        Ok(Core {
            state: Mutex::new(State {
                vault: Vault::open(dir)?,
                grants: Grants::default(),
                policy: policy::default_policy(),
                audit: Audit::new(config.journal),
                failures: VecDeque::new(),
                epoch: 0,
            }),
            kdf,
            inspector: Inspector::default(),
        })
    }

    pub fn inspector(&self) -> &Inspector {
        &self.inspector
    }

    pub fn store_state(&self) -> StoreState {
        self.lock().vault.state()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic aborts the process, so the lock is never left poisoned.
        self.state.lock().expect("core state lock")
    }

    /// Measured outside the state lock: it runs the KDF a few times.
    fn kdf(&self) -> KdfParams {
        *self.kdf.get_or_init(|| crypto::calibrate(KDF_TARGET_MS))
    }

    pub fn dispatch(
        &self,
        session: &mut Session,
        caller: &Caller<'_>,
        call: Call,
    ) -> Result<Reply> {
        if !session.hello && !matches!(call, Call::Hello(_)) {
            return Err(Error::invalid("the first request must be Hello"));
        }
        match call {
            Call::Hello(hello) => {
                if session.hello {
                    return Err(Error::invalid("Hello was already sent"));
                }
                if hello.version != PROTOCOL_VERSION {
                    return Err(Error::Unsupported(format!(
                        "this core speaks protocol version {PROTOCOL_VERSION}"
                    )));
                }
                session.hello = true;
                session.channel = hello.channel;
                session.client = hello.client.chars().take(64).collect();
                Ok(Reply::Hello(HelloReply {
                    version: PROTOCOL_VERSION,
                    mode: Mode::User,
                    state: self.store_state(),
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
            Call::Unlock(unlock) => self.present(session, caller, unlock.credential, true),
            Call::Authenticate(auth) => {
                self.present(session, caller, Credential::Password(auth.password), false)
            }
            other => self.lock().handle(session, caller, other),
        }
    }

    /// Checks a credential. The slow part runs without the state lock, so a
    /// password check never stalls other connections.
    fn present(
        &self,
        session: &mut Session,
        caller: &Caller<'_>,
        credential: Credential,
        unlock: bool,
    ) -> Result<Reply> {
        let event = if unlock { "Unlock" } else { "Authenticate" };
        let material = {
            let mut state = self.lock();
            if !unlock {
                if session.channel != Channel::Direct {
                    return Err(Error::Unsupported(
                        "a relaying connection cannot authenticate".into(),
                    ));
                }
                match state.vault.state() {
                    StoreState::Unlocked => {}
                    StoreState::Locked => return Err(Error::Locked),
                    StoreState::Uninitialised => return Err(Error::Uninitialised),
                }
            }
            state.throttle()?;
            state.vault.unlock_material()?
        };

        let master = material.try_credential(&credential);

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
                    true
                }
                _ => return Err(Error::Locked),
            },
        };
        if !accepted {
            state.failures.push_back(Instant::now());
            state.log(cx.record(event, "failed"));
            return Err(Error::Denied(
                match credential {
                    Credential::Password(_) => "wrong password",
                    Credential::Recovery(_) => "wrong recovery code",
                }
                .into(),
            ));
        }
        state.failures.clear();
        let mut record = cx.record(event, "ok");
        if matches!(credential, Credential::Recovery(_)) {
            note(&mut record, "recovery code");
        }
        state.log(record);
        if session.channel == Channel::Direct {
            session.authenticated = Some((Instant::now(), state.epoch));
        }
        Ok(Reply::Done)
    }
}

impl State {
    fn cx<'a>(&self, session: &'a Session, caller: &'a Caller<'a>) -> Cx<'a> {
        Cx {
            session,
            caller,
            fresh: session.fresh(self.epoch),
        }
    }

    fn log(&self, record: AuditRecord) {
        if let Err(err) = self.audit.append(&self.vault, &record) {
            eprintln!("vaultd: cannot write the audit log: {err}");
        }
    }

    fn require_unlocked(&self) -> Result<()> {
        match self.vault.state() {
            StoreState::Unlocked => Ok(()),
            StoreState::Locked => Err(Error::Locked),
            StoreState::Uninitialised => Err(Error::Uninitialised),
        }
    }

    fn throttle(&mut self) -> Result<()> {
        while self
            .failures
            .front()
            .is_some_and(|at| at.elapsed() > FAILURE_WINDOW)
        {
            self.failures.pop_front();
        }
        match self.failures.front() {
            Some(oldest) if self.failures.len() >= FAILURE_LIMIT => {
                let wait = FAILURE_WINDOW.saturating_sub(oldest.elapsed()).as_secs() + 1;
                Err(Error::RateLimited(format!(
                    "too many failed attempts; try again in {wait} s"
                )))
            }
            _ => Ok(()),
        }
    }

    /// Loads what only exists under the master key.
    fn load_unlocked(&mut self) -> Result<()> {
        self.grants.load(&self.vault)?;
        self.policy = match self.vault.sealed_get("policy")? {
            Some(bytes) => decode(&bytes).map_err(|_| Error::Corrupt("policy"))?,
            None => policy::default_policy(),
        };
        Ok(())
    }

    fn relock(&mut self) {
        self.vault.lock();
        self.grants.clear();
        self.policy = policy::default_policy();
        self.epoch += 1;
    }

    fn init(
        &mut self,
        session: &mut Session,
        caller: &Caller<'_>,
        password: &Secret,
        kdf: KdfParams,
    ) -> Result<Reply> {
        if self.vault.state() != StoreState::Uninitialised {
            return Err(Error::Exists("store"));
        }
        if session.channel != Channel::Direct {
            return Err(Error::Unsupported(
                "a relaying connection cannot create the store".into(),
            ));
        }
        if password.is_empty() {
            return Err(Error::invalid("the password is empty"));
        }
        let (recovery_code, default_collection) = self.vault.init(password.expose(), kdf)?;
        self.grants.clear();
        self.policy = policy::default_policy();
        session.authenticated = Some((Instant::now(), self.epoch));
        self.log(self.cx(session, caller).record("Init", "ok"));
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
            return Err(Error::invalid("the password is empty"));
        }
        self.vault.set_password(password.expose(), kdf)?;
        self.log(cx.record("SetPassword", "ok"));
        Ok(Reply::Done)
    }

    fn handle(&mut self, session: &mut Session, caller: &Caller<'_>, call: Call) -> Result<Reply> {
        self.grants.sweep();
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
                    authenticated: cx.fresh,
                }))
            }
            Call::Whoami => Ok(Reply::Whoami(caller.subject.summary())),
            Call::Lock => {
                if self.vault.state() == StoreState::Unlocked {
                    self.relock();
                    self.log(cx.record("Lock", "ok"));
                }
                session.authenticated = None;
                Ok(Reply::Done)
            }

            Call::ListCollections => Ok(Reply::Collections(self.vault.list_collections()?)),
            Call::CreateCollection(new) => {
                self.require_unlocked()?;
                // Taking an alias away from another collection is an
                // administrative change, like SetAlias.
                if let Some(alias) = &new.alias
                    && self.vault.db().alias_get(alias)?.is_some()
                {
                    cx.require_fresh()?;
                }
                let info =
                    self.vault
                        .create_collection(&new.label, new.metadata, new.alias.as_deref())?;
                let mut record = cx.record("CreateCollection", "ok");
                record.collection = Some(info.id);
                self.log(record);
                Ok(Reply::Collection(info))
            }
            Call::DeleteCollection(by) => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                let items = self.vault.list_items(&by.id)?;
                self.vault.delete_collection(&by.id)?;
                for item in &items {
                    self.grants.forget(&self.vault, ObjectMatch::Item(*item))?;
                }
                self.grants
                    .forget(&self.vault, ObjectMatch::Collection(by.id))?;
                let mut record = cx.record("DeleteCollection", "ok");
                record.collection = Some(by.id);
                note(&mut record, format!("{} items", items.len()));
                self.log(record);
                Ok(Reply::Done)
            }
            Call::SetAlias(alias) => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                self.vault.set_alias(&alias.name, alias.collection)?;
                let mut record = cx.record("SetAlias", "ok");
                record.collection = alias.collection;
                note(&mut record, format!("alias {}", alias.name));
                self.log(record);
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
                self.vault.delete_item(&by.id)?;
                self.grants.forget(&self.vault, ObjectMatch::Item(by.id))?;
                self.log(self.allowed(
                    &cx,
                    "DeleteItem",
                    "ok",
                    &by.id,
                    &collection,
                    Op::Delete,
                    &verdict,
                ));
                Ok(Reply::Done)
            }
            Call::RequestAccess(request) => self.request_access(&cx, request),
            Call::GetSecret(by) => {
                self.require_unlocked()?;
                let collection = self.vault.item_collection(&by.id)?;
                let verdict = self.authorize(&cx, "GetSecret", &by.id, &collection, Op::Read)?;
                let (secret, content_type) = self.vault.read_secret(&by.id)?;
                // No record, no secret.
                self.audit.append(
                    &self.vault,
                    &self.allowed(
                        &cx,
                        "GetSecret",
                        "released",
                        &by.id,
                        &collection,
                        Op::Read,
                        &verdict,
                    ),
                )?;
                if let Some(grant) = &verdict.grant {
                    self.grants.used(&self.vault, grant, Op::Read);
                }
                Ok(Reply::Secret(SecretReply {
                    secret,
                    content_type,
                }))
            }

            Call::ListGrants => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                Ok(Reply::Grants(self.grants.list().to_vec()))
            }
            Call::RevokeGrant(by) => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                let Some(grant) = self.grants.revoke(&self.vault, &by.id)? else {
                    return Err(Error::NotFound("grant"));
                };
                let mut record = cx.record("RevokeGrant", "ok");
                record.grant = Some(grant.id);
                match grant.object {
                    ObjectMatch::Item(item) => record.items.push(item),
                    ObjectMatch::Collection(collection) => record.collection = Some(collection),
                }
                self.log(record);
                Ok(Reply::Done)
            }
            Call::GetPolicy => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                Ok(Reply::Policy(self.policy.clone()))
            }
            Call::SetPolicy(new) => {
                self.require_unlocked()?;
                cx.require_fresh()?;
                policy::validate(&new.policy)?;
                self.vault.sealed_put("policy", &encode(&new.policy)?)?;
                let mut record = cx.record("SetPolicy", "ok");
                note(&mut record, format!("{} rules", new.policy.rules.len()));
                self.policy = new.policy;
                self.log(record);
                Ok(Reply::Done)
            }
            Call::AuditTail(tail) => Ok(Reply::Audit(self.audit.tail(&self.vault, tail.count)?)),
            Call::AuditVerify => Ok(Reply::AuditVerify(self.audit.verify(&self.vault)?)),

            Call::Hello(_)
            | Call::Init(_)
            | Call::Unlock(_)
            | Call::Authenticate(_)
            | Call::SetPassword(_) => Err(Error::Internal(
                "request routed to the wrong handler".into(),
            )),
        }
    }

    /// Deny rule, then grant, then the first matching rule.
    fn verdict(&self, cx: &Cx<'_>, item: Option<&Id>, collection: &Id, op: Op) -> Result<Verdict> {
        let mut names = vec![collection.to_string()];
        names.extend(self.vault.db().aliases_of(collection)?);
        let decision = policy::evaluate(
            &self.policy,
            &Query {
                subject: cx.caller.subject,
                channel: cx.session.channel,
                collection: &names,
                op,
            },
        );
        let mut verdict = Verdict {
            outcome: Outcome::Ask,
            grant: None,
            inline: false,
            decision,
        };
        if decision.action == Action::Deny {
            verdict.outcome = Outcome::Deny;
        } else if let Some(grant) = self.grants.find(cx.caller.subject, item, collection, op) {
            verdict.outcome = Outcome::Allow;
            verdict.grant = Some(grant.id);
        } else if decision.action == Action::Allow {
            verdict.outcome = Outcome::Allow;
        } else if cx.fresh && decision.level == Level::Password {
            verdict.outcome = Outcome::Allow;
            verdict.inline = true;
        }
        Ok(verdict)
    }

    /// Like [`State::verdict`], turning anything but an allowance into the
    /// error the client gets, and logging the refusal.
    fn authorize(
        &self,
        cx: &Cx<'_>,
        event: &str,
        item: &Id,
        collection: &Id,
        op: Op,
    ) -> Result<Verdict> {
        let verdict = self.verdict(cx, Some(item), collection, op)?;
        let (outcome, err) = match verdict.outcome {
            Outcome::Allow => return Ok(verdict),
            Outcome::Ask => ("needs-consent", Error::NeedsConsent(verdict.decision.level)),
            Outcome::Deny => ("denied", Error::Denied("policy denies this request".into())),
        };
        self.log(self.allowed(cx, event, outcome, item, collection, op, &verdict));
        Err(err)
    }

    /// The audit record for a decision about one item.
    #[allow(clippy::too_many_arguments)]
    fn allowed(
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
        if verdict.decision.notify {
            note(&mut record, "notify");
        }
        record
    }

    fn item_refs(&self, cx: &Cx<'_>, items: Vec<(Id, Id)>) -> Result<Reply> {
        items
            .into_iter()
            .map(|(id, collection)| self.item_ref(cx, id, collection))
            .collect::<Result<Vec<_>>>()
            .map(Reply::Items)
    }

    fn item_ref(&self, cx: &Cx<'_>, id: Id, collection: Id) -> Result<ItemRef> {
        if self.vault.state() != StoreState::Unlocked {
            return Ok(ItemRef {
                id,
                collection,
                access: Access::Locked,
                meta: None,
            });
        }
        let access = match self.verdict(cx, Some(&id), &collection, Op::Read)?.outcome {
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

        if new.replace
            && let Some(existing) = self.vault.find_exact(&collection, &new.attrs)?
        {
            let verdict = self.authorize(cx, "CreateItem", &existing, &collection, Op::Write)?;
            self.vault.update_item(
                &existing,
                Some(&new.label),
                None,
                Some(&new.secret),
                Some(&new.content_type),
            )?;
            if let Some(grant) = &verdict.grant {
                self.grants.used(&self.vault, grant, Op::Write);
            }
            self.log(self.allowed(
                cx,
                "CreateItem",
                "replaced",
                &existing,
                &collection,
                Op::Write,
                &verdict,
            ));
            return Ok(Reply::Item(self.item_ref(cx, existing, collection)?));
        }

        // Storing a secret discloses nothing, so it needs no consent. A deny
        // rule still applies.
        if self.verdict(cx, None, &collection, Op::Write)?.outcome == Outcome::Deny {
            let mut record = cx.record("CreateItem", "denied");
            record.collection = Some(collection);
            record.op = Some(Op::Write);
            self.log(record);
            return Err(Error::Denied("policy denies this request".into()));
        }
        let id = self.vault.create_item(
            &collection,
            &new.label,
            &new.attrs,
            &new.secret,
            &new.content_type,
        )?;
        let grant = self.grants.add(
            &self.vault,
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
        let mut record = cx.record("CreateItem", "ok");
        record.items.push(id);
        record.collection = Some(collection);
        record.op = Some(Op::Write);
        record.grant = Some(grant.id);
        self.log(record);
        Ok(Reply::Item(self.item_ref(cx, id, collection)?))
    }

    fn update_item(&mut self, cx: &Cx<'_>, update: UpdateItem) -> Result<Reply> {
        self.require_unlocked()?;
        let collection = self.vault.item_collection(&update.id)?;
        let verdict = self.authorize(cx, "UpdateItem", &update.id, &collection, Op::Write)?;
        self.vault.update_item(
            &update.id,
            update.label.as_deref(),
            update.attrs.as_ref(),
            update.secret.as_ref(),
            update.content_type.as_deref(),
        )?;
        if let Some(grant) = &verdict.grant {
            self.grants.used(&self.vault, grant, Op::Write);
        }
        self.log(self.allowed(
            cx,
            "UpdateItem",
            "ok",
            &update.id,
            &collection,
            Op::Write,
            &verdict,
        ));
        Ok(Reply::Item(self.item_ref(cx, update.id, collection)?))
    }

    /// Turns a consent that is already present on the connection into grants.
    fn request_access(&mut self, cx: &Cx<'_>, request: RequestAccess) -> Result<Reply> {
        self.require_unlocked()?;
        let ops = request.ops.list();
        if request.items.is_empty() || request.items.len() > MAX_BATCH {
            return Err(Error::invalid(format!(
                "a request names 1 to {MAX_BATCH} items"
            )));
        }
        if ops.is_empty() {
            return Err(Error::invalid("no operation was requested"));
        }

        // Decide everything before granting anything.
        let mut granted = Vec::new();
        let mut to_grant = Vec::new();
        let mut refused = Vec::new();
        let mut needs = None;
        for item in &request.items {
            let collection = self.vault.item_collection(item)?;
            let mut lifetime = request.lifetime;
            let mut wanted = false;
            let mut denied = false;
            for op in &ops {
                let verdict = self.verdict(cx, Some(item), &collection, *op)?;
                match verdict.outcome {
                    Outcome::Deny => denied = true,
                    Outcome::Ask => needs = Some(verdict.decision.level),
                    Outcome::Allow if verdict.inline => {
                        wanted = true;
                        lifetime = lifetime.min(verdict.decision.max_lifetime);
                    }
                    Outcome::Allow => {}
                }
            }
            if denied {
                refused.push(*item);
            } else if wanted {
                to_grant.push((*item, lifetime));
            } else {
                granted.push(*item);
            }
        }
        if let Some(level) = needs {
            let mut record = cx.record("RequestAccess", "needs-consent");
            record.items = request.items.clone();
            record.level = Some(level);
            self.log(record);
            return Err(Error::NeedsConsent(level));
        }

        let mut shortest = request.lifetime;
        for (item, lifetime) in to_grant {
            let grant = self.grants.add(
                &self.vault,
                NewGrant {
                    subject: cx.caller.subject,
                    pidfd: cx.caller.pidfd,
                    object: ObjectMatch::Item(item),
                    ops: request.ops,
                    level: Some(Level::Password),
                    lifetime,
                    origin: Origin::Consent,
                },
            )?;
            shortest = shortest.min(grant.lifetime);
            granted.push(item);
        }

        let mut record = cx.record("RequestAccess", "granted");
        record.items = granted.clone();
        record.level = Some(Level::Password);
        note(&mut record, format!("lifetime {shortest:?}").to_lowercase());
        if !refused.is_empty() {
            note(&mut record, format!("{} denied by policy", refused.len()));
        }
        self.log(record);
        Ok(Reply::Access(AccessReply {
            granted,
            lifetime: shortest,
        }))
    }
}
