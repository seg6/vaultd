//! Validate connection identity on every request. Only State::handle runs entirely under the store lock.

use super::items::Creation;
use super::{Caller, Cx, Inner, Session, State};
use crate::consent;
use crate::error::{Error, Result};
use crate::subject::Subject;
use std::path::Path;
use vaultd_proto::{
    Call, Channel, Class, Credential, HelloReply, PROTOCOL_VERSION, Reply, StatusReply, StoreState,
};

impl Inner {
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

    pub(super) fn dispatch(
        &self,
        session: &mut Session,
        caller: &Caller<'_>,
        call: Call,
    ) -> Result<Reply> {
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
        if let Call::BeginKey(ticket) = call {
            if session.channel != Channel::Direct {
                return Err(Error::invalid("direct connection required"));
            }
            return self.begin_key(session, ticket, false);
        }
        if matches!(call, Call::BeginPolkit) {
            if !session.is_admin() || session.channel != Channel::Direct {
                return Err(Error::Denied(
                    "polkit requires a system administrator connection".into(),
                ));
            }
            return self.begin_key(session, vaultd_proto::Id::random(), true);
        }
        if let Call::PreparePolkit(nonce) = call {
            if session.channel != Channel::Direct || !self.may_prompt(caller.subject) {
                return Err(Error::Denied(
                    "only the installed prompter can select a polkit key".into(),
                ));
            }
            self.polkit_prompts
                .register(session, caller.subject.instance, nonce);
            return Ok(Reply::Done);
        }
        if let Call::PolkitTicket(nonce) = call {
            if session.channel != Channel::Direct
                || !self
                    .polkit_prompts
                    .recognizes(caller.subject.instance, nonce)
            {
                return Err(Error::Denied("no matching polkit prompt".into()));
            }
            return Ok(Reply::PolkitTicket(self.polkit_ticket()));
        }
        if let Call::ControlKey { ticket, device } = call {
            if session.channel != Channel::Direct {
                return Err(Error::invalid("direct connection required"));
            }
            return self.control_key(ticket, device);
        }
        if let Call::Desktop(op) = call {
            return match op {
                vaultd_proto::DesktopCall::Verify {
                    purpose,
                    credential,
                } => self.desktop_verify(session, caller, purpose, credential),
                other => self.lock().desktop(session, caller, other),
            };
        }
        if session.desktop.is_some()
            && !matches!(&call, Call::Lookup(vaultd_proto::LookupCall::Listen { .. }))
        {
            return self.lock().handle(session, caller, call);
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
                let state = self.lock();
                Ok(Reply::Hello(HelloReply {
                    admin: session.is_admin(),
                    version: PROTOCOL_VERSION,
                    mode: state.mode,
                    state: state.vault.state(),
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
            Call::Lookup(vaultd_proto::LookupCall::Listen { ref exe }) => {
                {
                    let state = self.lock();
                    state.lookup_manager(&state.request_context(session, caller, &call)?)?;
                }
                let path = Path::new(&exe);
                if !path.is_absolute() {
                    return Err(Error::invalid("Choose an executable file by absolute path"));
                }
                let subject = self
                    .inspector
                    .matcher_for(path)
                    .map_err(|e| Error::invalid(format!("Cannot identify executable: {e}")))?
                    .ok_or_else(|| {
                        Error::invalid("A generic runtime cannot identify an application")
                    })?;
                let mut state = self.lock();
                let cx = state.request_context(session, caller, &call)?;
                state.lookup_manager(&cx)?;
                state.lookups.listen(session.sink.id(), subject)
            }
            Call::AddGrant(new) => self.add_grant(session, caller, new, None),
            Call::ReviewGrant { exe } => self
                .grant_subject(session, caller, &exe)
                .map(Reply::GrantSubject),
            Call::GrantIfCurrent {
                grant,
                revision,
                subject,
                assign,
            } => self.add_grant(session, caller, grant, Some((revision, subject, assign))),
            Call::ApproveUpdate(update) => self.approve_update(session, caller, update),
            Call::KeyAdd(add) => self.key_add(session, caller, add, None),
            Call::KeyAddOn { device, add } => self.key_add(session, caller, add, Some(device)),
            Call::BeginKey(_)
            | Call::BeginPolkit
            | Call::PreparePolkit(_)
            | Call::PolkitTicket(_)
            | Call::ControlKey { .. } => Err(Error::Internal("misrouted key selection".into())),
            Call::KeyChoices => {
                if session.channel() != Channel::Direct {
                    return Err(Error::Unsupported(
                        "cannot choose keys over a relayed connection".into(),
                    ));
                }
                self.key_choices().map(Reply::KeyChoices)
            }
            Call::KeyDevices => {
                if session.channel() != Channel::Direct {
                    return Err(Error::Unsupported(
                        "cannot list devices over a relayed connection".into(),
                    ));
                }
                self.consent
                    .tokens
                    .devices()
                    .map(Reply::KeyDevices)
                    .map_err(Error::Token)
            }
            Call::AuthenticateKeyOn { device, auth } => {
                self.authenticate_key(session, caller, auth.pin, Some(device))
            }
            Call::AuthenticateKey(auth) => self.authenticate_key(session, caller, auth.pin, None),
            Call::KeyPresent => self.key_present(),
            Call::KeyAuth => self.key_auth(session, caller),
            Call::KeyVerify => self.key_verify(session, caller),
            Call::Export(export) => self.export(session, caller, export),
            Call::Import(import) => self.import(session, caller, import),
            other => {
                let reply = self.lock().handle(session, caller, other);
                // The queue of consent requests may have changed.
                self.wake.notify_all();
                reply
            }
        }
    }
}

impl State {
    fn status(&self, cx: &Cx<'_>) -> Result<StatusReply> {
        let state = self.vault.state();
        let (collections, items, keys) = match state {
            StoreState::Uninitialised => (0, 0, 0),
            _ => {
                let (collections, items) = self.vault.counts()?;
                (collections, items, self.vault.key_count()?)
            }
        };
        let verified = cx.verified();
        Ok(StatusReply {
            state,
            mode: self.mode,
            collections,
            items,
            authenticated: verified.is_some(),
            verification_ms: verified.map_or(0, |v| v.remaining.as_millis() as u64),
            keys,
            touch: self.keys.touch,
        })
    }

    fn handle(&mut self, session: &mut Session, caller: &Caller<'_>, call: Call) -> Result<Reply> {
        self.grants.sweep();
        self.lookups.sweep();
        self.prune_audit();
        let cx = self.request_context(session, caller, &call)?;
        match call {
            Call::Status => self.status(&cx).map(Reply::Status),
            Call::Preview(q) => self.preview(&cx, q).map(Reply::Preview),
            Call::Revision => {
                self.lookup_manager(&cx)?;
                Ok(Reply::Revision(
                    self.inventory_revision.wrapping_add(self.grants.generation),
                ))
            }
            Call::AuditPage(query) => {
                let mut page = self.audit.page(&self.vault, query)?;
                self.label_entries(&cx, &mut page.entries);
                Ok(Reply::AuditPage(page))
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
                session.proof = None;
                Ok(Reply::Done)
            }

            Call::ListCollections => Ok(Reply::Collections(self.vault.list_collections()?)),
            Call::CreateCollection(new) => self.create_collection(&cx, &new),
            Call::DeleteCollection(by) => self.delete_collection(&cx, by),
            Call::SetAlias(alias) => self.set_alias(&cx, &alias),

            Call::Lookup(call) => self.lookup(&cx, call),
            Call::EditPersonal(edit) => self.edit_personal(&cx, edit),
            Call::CreatePersonal(new) => self.create_item(&cx, new, Creation::Personal),
            Call::Search(search) => self.search(&cx, &search, false),
            Call::WalletEntries(search) => self.search(&cx, &search, true),
            Call::Inventory(query) => self.inventory(&cx, &query),
            Call::ReplaceRegistry(new) => self.create_item(&cx, new, Creation::Registry),
            Call::DeleteIfCurrent(target) => {
                self.delete_item(&cx, target.id, Some(target.revision))
            }
            Call::UpdateIfCurrent { update, revision } => {
                self.update_item(&cx, update, Some(revision))
            }
            Call::ListItems(list) => self.list_items(&cx, &list),
            Call::GetItem(by) => self.get_item(&cx, by),
            Call::CreateItem(new) => self.create_item(&cx, new, Creation::Application),
            Call::UpdateItem(update) => self.update_item(&cx, update, None),
            Call::DeleteItem(by) => self.delete_item(&cx, by.id, None),
            Call::DeletePersonal(target) => {
                self.check_personal(&cx, target)?;
                self.delete_item(&cx, target.id, None)
            }
            Call::RevealPersonal(target) => {
                self.check_personal(&cx, target)?;
                self.get_secret(&cx, &target.id, None)
            }
            Call::RequestAccess(request) => self.request_access(&cx, request).map(Reply::Access),
            Call::GetSecret(by) => self.get_secret(&cx, &by.id, None),
            Call::GetSecretFor(get) => self.get_secret(&cx, &get.id, Some(&get.command)),

            Call::ListGrants => self.list_grants(&cx),
            Call::RevokeGrant(by) => self.revoke_grant(&cx, by),
            Call::GetPolicy => self.get_policy(&cx),
            Call::SetPolicy(new) => self.set_policy(&cx, new),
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

            Call::Desktop(_)
            | Call::Hello(_)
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
            | Call::ReviewGrant { .. }
            | Call::GrantIfCurrent { .. }
            | Call::ApproveUpdate(_)
            | Call::BeginKey(_)
            | Call::BeginPolkit
            | Call::PreparePolkit(_)
            | Call::PolkitTicket(_)
            | Call::ControlKey { .. }
            | Call::KeyChoices
            | Call::KeyDevices
            | Call::KeyAddOn { .. }
            | Call::AuthenticateKeyOn { .. }
            | Call::KeyAdd(_)
            | Call::AuthenticateKey(_)
            | Call::KeyPresent
            | Call::KeyVerify
            | Call::KeyAuth => Err(Error::Internal(
                "request routed to the wrong handler".into(),
            )),
        }
    }
}
