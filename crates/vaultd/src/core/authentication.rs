//! Credential checks, throttling and the lifetime of unlocked state.

use super::{Caller, Cx, Inner, Session, State, note};
use crate::crypto::KdfParams;
use crate::error::{Error, Result};
use crate::vault::KeyRecords;
use crate::{consent, crypto, policy, token};
use std::sync::MutexGuard;
use std::time::{Duration, Instant};
use vaultd_proto::frame::decode;
use vaultd_proto::token::TokenRequest;
use vaultd_proto::{
    Channel, Credential, Event, InitReply, Level, LockReason, Reply, Secret, StoreState,
};

/// Wrong passwords tolerated within [`FAILURE_WINDOW`].
const FAILURE_LIMIT: usize = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(300);

/// Time one password check should take on this machine.
const KDF_TARGET_MS: u64 = 500;

/// A proof expires on the earlier of the next lock or the connection deadline.
const FRESH: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(super) struct Proof {
    epoch: u64,
    level: Level,
    expires: Instant,
}

/// Capture both fields at request admission so status and policy use the same clock reading.
#[derive(Clone, Copy)]
pub(super) struct Verification {
    pub(super) level: Level,
    pub(super) remaining: Duration,
}

impl Proof {
    pub(super) fn current(self, epoch: u64, now: Instant) -> Option<Verification> {
        (self.epoch == epoch && now < self.expires).then(|| Verification {
            level: self.level,
            remaining: self.expires - now,
        })
    }
}

impl Session {
    pub(crate) fn authenticate(&mut self, epoch: u64, level: Level) {
        self.proof = Some(Proof {
            epoch,
            level,
            expires: Instant::now() + FRESH,
        });
    }
}

impl Inner {
    /// The turn to try a password. Taken before the state is looked at
    /// and kept until the outcome is counted.
    pub(crate) fn turn_to_guess(&self) -> MutexGuard<'_, ()> {
        self.guessing.lock().expect("password turn lock")
    }

    /// Measured outside the state lock: it runs the KDF a few times.
    pub(crate) fn kdf(&self) -> KdfParams {
        *self.kdf.get_or_init(|| crypto::calibrate(KDF_TARGET_MS))
    }

    /// Checks a credential. The slow part runs without the state lock, so a
    /// password check never stalls other connections.
    ///
    /// Where the store takes a key for consent, the password still unlocks
    /// it but proves nothing else: only a key, or the recovery code, makes
    /// the connection fresh.
    pub(super) fn present(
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
                    state.finish_unlock(master)?;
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

    /// Both direct and prompted unlocks must finish all steps under the
    /// state lock, or drop the keys and every derived permission.
    pub(crate) fn finish_unlock(&mut self, master: crate::secmem::Key) -> Result<()> {
        let result = self
            .vault
            .install_master(master)
            .and_then(|_| self.load_unlocked());
        if result.is_err() {
            self.relock();
        }
        result
    }

    /// Loads what only exists under the master key.
    pub(crate) fn load_unlocked(&mut self) -> Result<()> {
        self.grants.load(&self.vault)?;
        self.lookups = crate::lookups::Lookups::read(&self.vault)?;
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
        self.lookups = Default::default();
        self.vault.lock();
        self.grants.clear();
        self.keys = KeyRecords::default();
        self.policy = policy::default_policy();
        self.epoch += 1;
        // A lock ends everything that was waiting on the user.
        self.dismiss_all("store locked", consent::Close::Withdrawn);
        self.emit(Event::Locked);
    }

    pub(super) fn init(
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

    pub(super) fn set_password(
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
    pub(super) fn new_recovery_code(
        &mut self,
        session: &Session,
        caller: &Caller<'_>,
    ) -> Result<Reply> {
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

    /// Locks the store, noting why when the front end said.
    pub(super) fn lock_store(&mut self, cx: &Cx<'_>, reason: Option<LockReason>) {
        if self.vault.state() == StoreState::Unlocked {
            self.relock();
            let mut record = cx.record("Lock", "ok");
            if let Some(reason) = reason {
                note(&mut record, reason.tag());
            }
            self.log(record);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Instant, Level, Proof};

    #[test]
    fn proof_ends_at_the_deadline_or_when_the_epoch_changes() {
        let now = Instant::now();
        let proof = Proof {
            epoch: 8,
            level: Level::Touch,
            expires: now + Duration::from_secs(5),
        };
        let verified = proof.current(8, now + Duration::from_secs(2)).unwrap();
        assert_eq!(verified.level, Level::Touch);
        assert_eq!(verified.remaining, Duration::from_secs(3));
        assert!(proof.current(8, proof.expires).is_none());
        assert!(proof.current(9, now).is_none());
    }
}
