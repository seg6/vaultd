//! A desktop lease authorizes a small set of operations on one socket.
//! Never put it in Session::proof or accept a client name as authorization.

use super::{Caller, Cx, Inner, Session, State, Verification};
use crate::error::{Error, Result};
use crate::vault::Vault;
use std::time::{Duration, Instant};
use vaultd_proto::{
    Call, Channel, Credential, DesktopCall, DesktopPurpose, DesktopSettings, DesktopStatus, Level,
    LookupCall, Reply, frame,
};

const SETTINGS: &str = "desktop-settings";
const MAX_AGE: Duration = Duration::from_secs(8 * 60 * 60);

impl Vault {
    pub(crate) fn desktop_settings(&self) -> Result<DesktopSettings> {
        match self.sealed_get(SETTINGS)? {
            Some(data) => frame::decode(&data).map_err(|_| Error::Corrupt("desktop settings")),
            None => Ok(DesktopSettings::default()),
        }
    }
}

pub(super) struct Lease {
    epoch: u64,
    generation: u64,
    level: Level,
    settings: DesktopSettings,
    last_input: Instant,
    absolute: Instant,
    recent_until: Instant,
    approved: Option<DesktopPurpose>,
}

impl Lease {
    fn remaining(&self, now: Instant) -> Duration {
        (self.last_input + self.settings.idle.duration())
            .min(self.absolute)
            .saturating_duration_since(now)
    }

    fn active(&self, state: &State, now: Instant) -> bool {
        self.epoch == state.epoch
            && self.generation == state.desktop_generation
            && self.level >= state.consent_level()
            && !self.remaining(now).is_zero()
    }

    fn status(&self, now: Instant) -> DesktopStatus {
        DesktopStatus {
            settings: self.settings,
            remaining_ms: self.remaining(now).as_millis() as u64,
            recent_ms: self.recent_until.saturating_duration_since(now).as_millis() as u64,
        }
    }

    fn activity(&mut self, now: Instant, age_ms: u64) {
        if let Some(at) = now.checked_sub(Duration::from_millis(age_ms)) {
            self.last_input = self.last_input.max(at);
        }
    }

    fn authorize(&mut self, purpose: DesktopPurpose, now: Instant) -> bool {
        let approved = self.approved.take();
        let recent = now < self.recent_until;
        !purpose.needs_proof(self.settings, recent) || recent && approved == Some(purpose)
    }
}

impl Inner {
    pub(super) fn desktop_verify(
        &self,
        session: &mut Session,
        caller: &Caller<'_>,
        purpose: DesktopPurpose,
        credential: Credential,
    ) -> Result<Reply> {
        {
            let state = self.lock();
            let lease = state.lease(session, Instant::now())?;
            lease.approved = None;
        }
        // Reuse the normal throttle, security-key challenge and audit. Consume
        // the proof before returning control to the connection's request loop.
        match credential {
            Credential::Key(key) => self.authenticate_key(session, caller, key.pin, key.device)?,
            Credential::Password(_) => self.present(session, caller, credential, false)?,
            Credential::Recovery(_) => {
                return Err(Error::invalid("Use a vault password or security key"));
            }
        };
        let proof = session.proof.take();
        let state = self.lock();
        let now = Instant::now();
        let verification = proof
            .and_then(|p| p.current(state.epoch, now))
            .filter(|v| v.level >= state.consent_level())
            .ok_or(Error::NeedsConsent(state.consent_level()))?;
        let lease = state.lease(session, now)?;
        lease.recent_until = now + verification.remaining;
        lease.approved = Some(purpose);
        lease.level = verification.level;
        Ok(Reply::Done)
    }
}

impl State {
    fn lease<'a>(&self, session: &'a mut Session, now: Instant) -> Result<&'a mut Lease> {
        session
            .desktop
            .as_mut()
            .filter(|l| l.active(self, now))
            .ok_or(Error::NeedsConsent(self.consent_level()))
    }

    pub(super) fn desktop(
        &mut self,
        session: &mut Session,
        caller: &Caller<'_>,
        call: DesktopCall,
    ) -> Result<Reply> {
        if session.channel != Channel::Direct || session.is_admin() {
            return Err(Error::Denied(
                "Desktop sessions require a direct user connection".into(),
            ));
        }
        let now = Instant::now();
        match call {
            DesktopCall::Open => {
                self.require_unlocked()?;
                let proof = session
                    .proof
                    .take()
                    .and_then(|p| p.current(self.epoch, now))
                    .filter(|v| v.level >= self.consent_level())
                    .ok_or(Error::NeedsConsent(self.consent_level()))?;
                session.desktop = Some(Lease {
                    epoch: self.epoch,
                    generation: self.desktop_generation,
                    level: proof.level,
                    settings: self.vault.desktop_settings()?,
                    last_input: now,
                    absolute: now + MAX_AGE,
                    recent_until: now + proof.remaining,
                    approved: None,
                });
            }
            DesktopCall::Activity { age_ms } => {
                self.lease(session, now)?.activity(now, age_ms);
                return Ok(Reply::Done);
            }
            DesktopCall::Status => {}
            DesktopCall::Configure(settings) => {
                let lease = self.lease(session, now)?;
                if !lease.authorize(DesktopPurpose::Settings(settings), now) {
                    return Err(Error::NeedsConsent(self.consent_level()));
                }
                let record = self.cx(session, caller).record("DesktopSettings", "ok");
                self.atomically(|state| {
                    state
                        .vault
                        .sealed_put(SETTINGS, &frame::encode(&settings)?)?;
                    state.record(record)
                })?;
                let lease = self.lease(session, now)?;
                self.desktop_generation = self.desktop_generation.wrapping_add(1);
                lease.generation = self.desktop_generation;
                lease.settings = settings;
                lease.last_input = now;
                return Ok(Reply::Done);
            }
            DesktopCall::Verify { .. } => {
                return Err(Error::Internal("misrouted desktop verification".into()));
            }
        }
        let status = self.lease(session, now).ok().map(|lease| lease.status(now));
        if status.is_none() {
            session.desktop = None;
        }
        Ok(Reply::Desktop(status))
    }

    /// The substituted verification lives for this admitted request only.
    /// All other operations, including generic reads and exports, are excluded.
    pub(super) fn request_context<'a>(
        &self,
        session: &'a mut Session,
        caller: &'a Caller<'a>,
        call: &Call,
    ) -> Result<Cx<'a>> {
        if session.desktop.is_none() || matches!(call, Call::Status | Call::Lock) {
            return Ok(self.cx(session, caller));
        }
        let now = Instant::now();
        let lease = self.lease(session, now)?;
        if let Some(purpose) = call.desktop_purpose() {
            if !lease.authorize(purpose, now) {
                return Err(Error::NeedsConsent(self.consent_level()));
            }
        } else if !matches!(
            call,
            Call::ListCollections
                | Call::Revision
                | Call::Inventory(_)
                | Call::GetItem(_)
                | Call::ListGrants
                | Call::ListConsents
                | Call::AuditTail(_)
                | Call::Preview(_)
                | Call::Subscribe
                | Call::CreatePersonal(_)
                | Call::EditPersonal(_)
                | Call::Lookup(LookupCall::Listen { .. } | LookupCall::Stop | LookupCall::Status)
        ) {
            return Err(Error::Denied("Operation outside desktop session".into()));
        }
        let verification = Verification {
            level: lease.level,
            remaining: lease.remaining(now),
        };
        let mut cx = self.cx(session, caller);
        cx.verification = Some(verification);
        Ok(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultd_proto::{Approval, Id, IdleTimeout, PersonalTarget};

    fn session(start: Instant) -> Lease {
        Lease {
            epoch: 1,
            generation: 1,
            level: Level::Password,
            settings: DesktopSettings::default(),
            last_input: start,
            absolute: start + MAX_AGE,
            recent_until: start + Duration::from_secs(60),
            approved: None,
        }
    }

    #[test]
    fn only_input_moves_idle_deadline_and_it_never_extends_proof() {
        let start = Instant::now();
        let mut lease = session(start);
        lease.settings.reveal = Approval::Recent;
        let purpose = DesktopPurpose::Reveal(PersonalTarget {
            id: Id::random(),
            revision: 1,
        });
        for second in 0..300 {
            let at = start + Duration::from_secs(second);
            assert_eq!(lease.status(at).remaining_ms, (300 - second) * 1000);
        }
        let at = start + Duration::from_secs(298);
        lease.activity(at, 1500);
        assert_eq!(lease.status(at).remaining_ms, 298_500);
        lease.activity(at, 9000);
        assert_eq!(lease.status(at).remaining_ms, 298_500);
        assert_eq!(lease.status(at).recent_ms, 0);
        assert!(!lease.authorize(purpose, at));
        assert!(lease.remaining(at + Duration::from_secs(299)).is_zero());
    }

    #[test]
    fn even_continuous_activity_hits_the_absolute_deadline() {
        let start = Instant::now();
        let mut lease = session(start);
        lease.settings.idle = IdleTimeout::One;
        for second in (0..MAX_AGE.as_secs()).step_by(30) {
            let now = start + Duration::from_secs(second);
            assert!(!lease.remaining(now).is_zero());
            lease.activity(now, 0);
        }
        assert!(lease.remaining(start + MAX_AGE).is_zero());
    }
}
