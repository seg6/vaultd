//! Window lifetime, desktop session and the single foreground operation.

mod state;
mod update;

use super::*;
use backend::{Notice, Receipt, Request, State};
use model::{Section, removable};
pub use state::*;
use update::Completion;
pub use update::Message;

struct Pending {
    id: u64,
    then: Completion,
    deadline: Instant,
}

pub struct Desktop {
    pub session: Session,
    backend: Backend,
    key_present: fn() -> bool,
    sequence: u64,
    pending: Option<Pending>,
    pub error: String,
    next: Instant,
}

impl Desktop {
    pub fn new(backend: Backend) -> Self {
        Self::with_key_probe(backend, vault_prompt::key_present)
    }

    pub(super) fn with_key_probe(backend: Backend, key_present: fn() -> bool) -> Self {
        let mut app = Self {
            session: Session::Waiting,
            backend,
            key_present,
            sequence: 0,
            pending: None,
            error: String::new(),
            next: Instant::now(),
        };
        app.dispatch(Message::Refresh);
        app
    }

    pub fn blocked(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| !matches!(p.then, Completion::Poll))
    }

    fn reset(&mut self, session: Session) {
        self.session = session;
        self.pending = None;
        self.backend.disconnect();
    }

    fn fail(&mut self, reason: String) {
        self.error = match self.pending.as_ref().map(|p| &p.then) {
            Some(Completion::Lock) => format!("Lock unconfirmed. {reason}"),
            Some(
                Completion::Create | Completion::Close | Completion::Stay | Completion::Test(_),
            ) => format!("Outcome unknown. Check the vault before retrying. {reason}"),
            _ => reason,
        };
        self.reset(Session::Offline);
    }

    fn gate(&mut self) -> Option<&mut Gate> {
        match &mut self.session {
            Session::Gate(gate) => Some(gate),
            Session::Ready(ws) => ws.approval.as_mut().map(|request| &mut request.gate),
            _ => None,
        }
    }

    pub fn dispatch(&mut self, msg: Message) {
        if matches!(msg, Message::LockDesktop) {
            self.close_desktop("Desktop locked.");
            return;
        }
        if matches!(msg, Message::Lock) {
            if self
                .pending
                .as_ref()
                .is_some_and(|p| matches!(p.then, Completion::Lock))
            {
                return;
            }
            self.error.clear();
            // Immediately retire all views, secrets and outstanding replies.
            // A lock gets its own socket even if an old read is blocked.
            self.reset(Session::Waiting);
            self.issue(Some(Call::Lock), Completion::Lock);
            return;
        }
        if self.blocked() {
            return;
        }
        if matches!(&self.session, Session::Ready(ws) if ws.data.expires <= Instant::now()) {
            self.expire();
            return;
        }
        self.error.clear();
        match msg {
            Message::Refresh => self.issue(None, Completion::Refresh),
            Message::CancelApproval => {
                if let Session::Ready(ws) = &mut self.session {
                    ws.cancel_approval();
                }
            }
            Message::SwitchMethod(method) => {
                if let Some(gate) = self.gate()
                    && gate.show_switch()
                    && method != Method::Pin
                {
                    gate.choose(method);
                }
            }
            Message::Verify => {
                let call = match &mut self.session {
                    Session::Gate(gate) => gate.verify(),
                    Session::Ready(ws) => ws.approval.as_mut().and_then(|request| {
                        Some(Call::Desktop(DesktopCall::Verify {
                            purpose: request.purpose,
                            credential: request.gate.credential()?,
                        }))
                    }),
                    _ => None,
                };
                if let Some(call) = call {
                    self.issue(Some(call), Completion::Verify);
                }
            }
            _ => {
                if let Session::Ready(ws) = &mut self.session
                    && ws.approval.is_none()
                    && let Some((call, then)) = ws.update(msg)
                {
                    if let Some(purpose) = call.desktop_purpose()
                        && purpose.needs_proof(
                            ws.data.settings,
                            ws.data
                                .recent_until
                                .saturating_duration_since(Instant::now())
                                > Duration::from_secs(1),
                        )
                    {
                        ws.approval = Some(Box::new(ApprovalRequest {
                            gate: Gate::new(&ws.data.status, self.key_present),
                            purpose,
                            call,
                            then,
                        }));
                    } else {
                        self.issue(Some(call), then);
                    }
                }
            }
        }
    }

    pub fn poll(&mut self) {
        if self.pending.is_none()
            && let Session::Ready(ws) = &mut self.session
        {
            let call = ws.input_at.take().map(|at| {
                Call::Desktop(DesktopCall::Activity {
                    age_ms: at.elapsed().as_millis() as u64,
                })
            });
            self.issue(call, Completion::Poll);
        }
    }

    fn issue(&mut self, call: Option<Call>, then: Completion) {
        // Only a background read can be superseded. Its receipt has a different
        // id and can never complete a later write or change navigation.
        self.sequence += 1;
        let id = self.sequence;
        let refresh = !matches!(then, Completion::Poll | Completion::Preview(..));
        let timeout = if matches!(then, Completion::Verify) {
            90
        } else {
            12
        };
        self.pending = Some(Pending {
            id,
            then,
            deadline: Instant::now() + Duration::from_secs(timeout),
        });
        let ticket = if matches!(
            self.pending.as_ref().map(|p| &p.then),
            Some(Completion::Verify)
        ) && self.gate().is_some_and(|g| g.method == Method::Touch)
        {
            let ticket = Id::random();
            let picker = self.backend.picker(ticket);
            if let Some(gate) = self.gate() {
                gate.picker = Some(picker);
            }
            Some(ticket)
        } else {
            None
        };
        if let Err(e) = self.backend.send(Request {
            id,
            call,
            refresh,
            ticket,
        }) {
            self.fail(e)
        }
    }

    fn receive(&mut self, notice: Notice, now: Instant) {
        let (id, receipt, state) = match notice {
            Notice::Changed => {
                self.next = now;
                return;
            }
            Notice::Failed(reason) => {
                self.fail(reason);
                return;
            }
            Notice::Answer { id, receipt, state } => (id, receipt, state),
        };
        let Some(Pending { then, .. }) = self.pending.take_if(|pending| pending.id == id) else {
            return;
        };
        let data = match state {
            Ok(State::Ready(data)) if data.expires > now => data,
            Ok(State::Ready(_)) => {
                self.expire();
                return;
            }
            Ok(State::Gate(status)) => {
                if status.state == StoreState::Uninitialised {
                    self.session = Session::Uninitialised;
                    return;
                }
                let mut gate = Gate::new(&status, self.key_present);
                gate.automatic &= matches!(then, Completion::Refresh) && self.error.is_empty()
                    || matches!(then, Completion::Verify) && matches!(receipt, Receipt::Done);
                if gate.can_switch
                    && matches!(receipt, Receipt::Rejected(_) | Receipt::KeyFailure(_))
                    && let Session::Gate(previous) = &self.session
                {
                    // A fresh status accompanies every reply, even within
                    // one verification. Keep the attempt count across them.
                    gate.choices = previous.choices.clone();
                    gate.key_kind = previous.key_kind;
                    gate.method = previous.method;
                    gate.attempts = previous.attempts;
                    gate.password_offered = previous.password_offered;
                }
                if let Completion::DesktopClosed(reason) = then {
                    gate.notice = Some(reason);
                } else if matches!(self.session, Session::Ready(_)) {
                    gate.notice = Some("Desktop session ended. Verify to continue.");
                }
                if matches!(receipt, Receipt::Rejected(_) | Receipt::KeyFailure(_)) {
                    self.error = gate.rejected(receipt);
                }
                self.session = Session::Gate(gate);
                return;
            }
            Err(e) => {
                self.error = match receipt {
                    Receipt::Done | Receipt::Saved(_) => {
                        format!("Request completed. Refresh failed. {e}")
                    }
                    Receipt::Rejected(reason) => reason,
                    _ => e.to_string(),
                };
                self.reset(Session::Offline);
                return;
            }
        };
        self.backend.configure(data.settings);
        let mut workspace = match std::mem::replace(&mut self.session, Session::Waiting) {
            Session::Ready(mut current) => {
                current.data = data;
                current
            }
            _ => Box::new(Workspace::new(data)),
        };
        let mut approved = None;
        if matches!(then, Completion::Verify)
            && let Some(request) = &mut workspace.approval
        {
            if matches!(receipt, Receipt::Done) {
                approved = workspace.approval.take();
            } else {
                self.error = request.gate.rejected(receipt);
            }
        } else {
            match receipt {
                Receipt::Rejected(reason) => self.error = reason,
                Receipt::KeyFailure(reason) => self.error = reason.to_string(),
                _ => workspace.complete(then, receipt, now),
            }
        }
        self.next = now + workspace.poll_delay();
        let watching = matches!(workspace.dialog, Some(Dialog::Flow(_)))
            && workspace.data.lookups.listening.is_some();
        let invalid = workspace.reconcile();
        if invalid.is_some() {
            workspace.approval = None;
        }
        self.session = Session::Ready(workspace);
        if let Some(reason) = invalid {
            self.error = reason.into();
            if watching {
                self.issue(Some(Call::Lookup(LookupCall::Stop)), Completion::Stay);
            }
        } else if let Some(request) = approved {
            self.issue(Some(request.call), request.then);
        }
    }

    fn expire(&mut self) {
        self.close_desktop("Desktop session expired.");
    }

    fn close_desktop(&mut self, reason: &'static str) {
        let pending = self.pending.as_ref().is_some_and(|p| {
            matches!(
                p.then,
                Completion::Create | Completion::Close | Completion::Stay | Completion::Test(_)
            )
        });
        self.reset(Session::Waiting);
        self.error.clear();
        if pending {
            self.error = "Check the vault before retrying the pending action.".into();
        }
        self.issue(None, Completion::DesktopClosed(reason));
    }

    pub fn tick(&mut self, ctx: &egui::Context) {
        if let Some(reason) = self.backend.lock_event() {
            self.close_desktop(match reason {
                backend::Reason::Screen => "Desktop locked with your screen.",
                backend::Reason::Suspend => "Desktop locked on suspend.",
            });
            return;
        }
        let now = Instant::now();
        if matches!(self.session, Session::Ready(_)) {
            let action = ctx.input_mut(|i| {
                if i.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::L) {
                    Some(Message::LockDesktop)
                } else if i.consume_key(egui::Modifiers::CTRL, egui::Key::L) {
                    Some(Message::Lock)
                } else {
                    None
                }
            });
            if let Some(msg) = action {
                self.dispatch(msg);
            }
        }
        if let Session::Ready(ws) = &mut self.session {
            if ws.data.expires <= now {
                self.expire();
                return;
            }
            // Retire the confirmation too. A delayed reveal must stay hidden
            // even if focus comes back before the daemon answers.
            let focused = ctx.input(|i| i.focused);
            match ws.dialog {
                Some(Dialog::Visible { until, .. }) if until <= now || !focused => ws.dialog = None,
                Some(Dialog::Reveal(_)) if !focused => {
                    ws.dialog = None;
                    ws.approval = None;
                }
                _ => {}
            }
        }
        if self.pending.as_ref().is_some_and(|p| p.deadline <= now) {
            self.fail("The daemon did not respond in time.".into());
            return;
        }
        while let Some(notice) = self.backend.receive() {
            self.receive(notice, now)
        }
        if now >= self.next {
            self.poll()
        }
        // The socket wakes the window on replies/events. An idle window
        // only needs a timer for expiry, reconciliation or a worker timeout.
        if let Some(p) = &self.pending {
            ctx.request_repaint_after(p.deadline.saturating_duration_since(now));
        }
        if let Session::Ready(ws) = &self.session {
            let at = if self.pending.is_some() {
                ws.data.expires
            } else {
                self.next.min(ws.data.expires)
            };
            ctx.request_repaint_after(at.saturating_duration_since(now));
            if let Some(Dialog::Visible { until, .. }) = ws.dialog {
                ctx.request_repaint_after(
                    until
                        .saturating_duration_since(now)
                        .min(Duration::from_secs(1)),
                );
            }
        }
    }

    #[cfg(test)]
    pub fn simulate_lock(&self, reason: backend::Reason) {
        self.backend.simulate_lock(reason)
    }

    #[cfg(test)]
    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }
}

impl Gate {
    fn credential(&mut self) -> Option<Credential> {
        self.automatic = false;
        self.notice = None;
        if self.proof.filtered() {
            return None;
        }
        let value = (!self.proof.is_empty()).then(|| self.proof.take());
        Some(match self.method {
            Method::Password => Credential::Password(value?),
            Method::Pin => Credential::Key(KeyPin {
                device: self.choices.selected.clone(),
                pin: Some(value?),
            }),
            Method::Touch => Credential::Key(KeyPin {
                device: self.choices.selected.clone(),
                pin: None,
            }),
        })
    }

    fn verify(&mut self) -> Option<Call> {
        let credential = self.credential()?;
        if self.locked {
            return Some(Call::Unlock(Unlock { credential }));
        }
        match credential {
            Credential::Key(KeyPin { pin, device }) => Some(match device {
                Some(device) => Call::AuthenticateKeyOn {
                    device,
                    auth: AuthenticateKey { pin },
                },
                None => Call::AuthenticateKey(AuthenticateKey { pin }),
            }),
            Credential::Password(password) => Some(Call::Authenticate(Authenticate { password })),
            Credential::Recovery(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(then: Completion, deadline: Instant) -> Desktop {
        Desktop {
            session: Session::Waiting,
            backend: Backend::new(PathBuf::new(), egui::Context::default()),
            key_present: || false,
            sequence: 2,
            pending: Some(Pending {
                id: 2,
                then,
                deadline,
            }),
            error: String::new(),
            next: Instant::now(),
        }
    }

    #[test]
    fn stale_poll_cannot_mask_an_acknowledged_save_with_a_failed_refresh() {
        let now = Instant::now();
        let mut app = pending(Completion::Create, now + Duration::from_secs(12));
        let answer = |id, receipt| Notice::Answer {
            id,
            receipt,
            state: Err(vaultd_proto::ClientError::Protocol("refresh failed".into())),
        };
        app.receive(answer(1, Receipt::Read), now);
        assert!(app.blocked());
        assert!(app.error.is_empty());
        app.receive(answer(2, Receipt::Saved(Id::random())), now);
        assert!(matches!(app.session, Session::Offline));
        assert!(app.error.starts_with("Request completed. Refresh failed."));
        assert!(!app.pending());
        assert_eq!(app.sequence, 2);
    }

    #[test]
    fn timeout_never_claims_lock_or_retries_an_unconfirmed_write() {
        for (then, prefix) in [
            (Completion::Create, "Outcome unknown."),
            (Completion::Lock, "Lock unconfirmed."),
        ] {
            let mut app = pending(then, Instant::now());
            let ctx = egui::Context::default();
            app.tick(&ctx);
            app.tick(&ctx);
            assert!(matches!(app.session, Session::Offline));
            assert!(app.error.starts_with(prefix));
            assert!(!app.pending());
            assert_eq!(app.sequence, 2);
        }
    }

    #[test]
    fn missing_or_unenrolled_key_offers_password_only_when_allowed() {
        use vaultd_proto::{StatusReply, token::TokenError};
        for required in [false, true] {
            let status = StatusReply {
                mode: Mode::System,
                state: StoreState::Unlocked,
                keys: 1,
                items: 0,
                collections: 1,
                touch: required,
                authenticated: false,
                verification_ms: 0,
            };
            for error in [TokenError::NoKey, TokenError::NotEnrolled] {
                let mut gate = Gate::new(&status, || true);
                assert!(gate.automatic);
                assert!(!gate.rejected(Receipt::KeyFailure(error)).is_empty());
                assert!(!gate.automatic);
                assert_eq!(gate.method == Method::Password, !required);
            }
        }
    }

    #[test]
    fn mandatory_touch_is_armed_only_once_and_pin_is_requested_by_the_key() {
        use vaultd_proto::{StatusReply, token::TokenError};
        let now = Instant::now();
        let mut app = pending(Completion::Refresh, now + Duration::from_secs(12));
        let reply = |receipt| Notice::Answer {
            id: 2,
            receipt,
            state: Ok(State::Gate(StatusReply {
                mode: Mode::System,
                state: StoreState::Unlocked,
                keys: 1,
                items: 0,
                collections: 1,
                touch: true,
                authenticated: false,
                verification_ms: 0,
            })),
        };
        app.receive(reply(Receipt::Read), now);
        app.dispatch(Message::SwitchMethod(Method::Password));
        let gate = app.gate().unwrap();
        assert!(gate.automatic && gate.method == Method::Touch);
        assert!(matches!(
            gate.verify(),
            Some(Call::AuthenticateKey(AuthenticateKey { pin: None }))
        ));
        assert!(!gate.automatic);
        for error in [
            TokenError::NoTouch,
            TokenError::PinRequired,
            TokenError::PinWrong { retries: 2 },
        ] {
            let mut failed = pending(Completion::Verify, now + Duration::from_secs(12));
            failed.receive(reply(Receipt::KeyFailure(error.clone())), now);
            let gate = failed.gate().unwrap();
            assert!(!gate.automatic && !gate.can_switch);
            if error == TokenError::NoTouch {
                assert!(gate.method == Method::Touch);
            } else {
                assert!(gate.method == Method::Pin && gate.verify().is_none());
                gate.proof.push("sample-pin");
                assert!(matches!(
                    gate.verify(),
                    Some(Call::AuthenticateKey(AuthenticateKey { pin: Some(_) }))
                ));
                assert!(gate.proof.is_empty());
            }
        }
    }
}
