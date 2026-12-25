//! The calls about security keys: adding, listing and removing them,
//! proving presence with one, and having consent take one.

use vaultd_proto::token::{TokenError, TokenRequest};
use vaultd_proto::{
    Channel, Id, KeyAdd, KeyInfo, KeysReply, Level, Reply, Secret, SetKeyConsent, StoreState, hex,
};

use crate::core::{Caller, Inner, Session, State, note};
use crate::error::{Error, Result};
use crate::token::{self, Progress};
use crate::vault::{KeyRecord, now};

/// Keys one store takes, at most.
const MAX_KEYS: usize = 16;
const MAX_LABEL: usize = 64;

fn info(record: &KeyRecord) -> KeyInfo {
    KeyInfo {
        kind: if record.kind == vaultd_proto::token::KeyKind::Hardware {
            vaultd_proto::token::KeyKind::from_product(&record.product)
        } else {
            record.kind
        },
        id: record.slot,
        label: record.label.clone(),
        product: record.product.clone(),
        aaguid: hex::encode(&record.aaguid),
        added: record.added,
        last_used: record.last_used,
    }
}

fn untrue(why: &str) -> Error {
    Error::Denied(format!("the security key's answer does not hold up: {why}"))
}

impl Inner {
    /// Hints are for routing only. The locked copy never supplies permission
    /// to perform an operation or substitutes for the credential allow list.
    pub(crate) fn key_hints(&self) -> Result<Vec<vaultd_proto::token::KeyHint>> {
        use vaultd_proto::token::KeyHint;
        let state = self.lock();
        match state.vault.state() {
            StoreState::Uninitialised => Ok(Vec::new()),
            StoreState::Unlocked => Ok(state
                .keys
                .keys
                .iter()
                .map(|k| KeyHint {
                    added: Some(k.added),
                    product: k.product.clone(),
                    kind: k.kind,
                    last_used: k.last_used,
                })
                .collect()),
            StoreState::Locked => Ok(match state.vault.pam_keys() {
                Ok(keys) => keys,
                // A missing hint cannot prevent an ordinary unlock and
                // refresh. PAM verification itself still requires its cache.
                Err(Error::Corrupt(_)) => Vec::new(),
                Err(error) => return Err(error),
            }
            .into_iter()
            .map(|k| KeyHint {
                added: k.added,
                product: k.product,
                kind: k.kind,
                last_used: k.last_used,
            })
            .collect()),
        }
    }

    pub(crate) fn key_choices(&self) -> Result<vaultd_proto::token::KeyChoices> {
        {
            let state = self.lock();
            if state.vault.state() == StoreState::Uninitialised || state.vault.key_count()? == 0 {
                return Ok(Default::default());
            }
        }
        let hints = self.key_hints()?;
        // Never open every key to learn which enrolled model to ask.
        // Old records and systems without udev can still use the full list.
        if !hints.is_empty()
            && hints.iter().all(|h| !h.product.is_empty())
            && let Ok(attached) = self.consent.tokens.candidates()
        {
            let choices = vaultd_proto::token::KeyChoices::rank(attached, &hints);
            if !choices.devices.is_empty() {
                return Ok(choices);
            }
        }
        let devices = self.consent.tokens.devices().map_err(Error::Token)?;
        Ok(vaultd_proto::token::KeyChoices::rank(devices, &hints))
    }

    /// Makes a credential on a key and a keyslot it opens. Two touches:
    /// one to make the credential, one to get the hmac-secret output that
    /// wraps the master key, which also proves the credential works.
    pub(crate) fn key_add(
        &self,
        session: &Session,
        caller: &Caller<'_>,
        add: KeyAdd,
        device: Option<String>,
    ) -> Result<Reply> {
        let label: String = add.label.trim().chars().take(MAX_LABEL).collect();
        let store_id = {
            let state = self.lock();
            let cx = state.cx(session, caller);
            state.may_change_keys(&cx)?;
            if state.keys.keys.len() >= MAX_KEYS {
                return Err(Error::invalid(format!(
                    "the store already has {MAX_KEYS} security keys"
                )));
            }
            state.vault.id()?
        };
        let tokens = &self.consent.tokens;
        if !tokens.available() {
            return Err(Error::Unsupported(
                "security keys need vault-token, which is not installed next to vaultd".into(),
            ));
        }
        let rp = token::rp(&store_id);
        let challenge = token::challenge(&store_id, "add");
        let (enrolled, asserted) = tokens
            .enroll(
                TokenRequest::Register {
                    device,
                    rp: rp.clone(),
                    user: store_id.to_vec(),
                    challenge: token::challenge(&store_id, "add").to_vec(),
                    proof: challenge.to_vec(),
                    salt: token::unlock_salt(&store_id).to_vec(),
                    pin: add.pin,
                },
                &mut |_| {},
                &|| false,
            )
            .map_err(Error::Token)?;
        if !token::valid_public_key(&enrolled.public_key) {
            return Err(untrue("its public key is not a P-256 point"));
        }
        if asserted.credential != enrolled.credential {
            return Err(untrue("another credential answered"));
        }
        let counter =
            token::verify(&enrolled.public_key, &rp, &challenge, 0, &asserted).map_err(untrue)?;
        let Some(hmac) = asserted.hmac else {
            return Err(Error::Token(TokenError::Unsupported));
        };
        if hmac.len() != 32 {
            return Err(Error::Token(TokenError::Unsupported));
        }

        let mut state = self.lock();
        let cx = state.cx(session, caller);
        state.may_change_keys(&cx)?;
        if state.vault.id()? != store_id {
            return Err(Error::invalid("the store changed meanwhile"));
        }
        if state
            .keys
            .keys
            .iter()
            .any(|key| key.credential == enrolled.credential)
        {
            return Err(Error::Exists("that security key"));
        }
        let at = now();
        let record = KeyRecord {
            kind: asserted.kind,
            slot: Id::random(),
            label: if label.is_empty() {
                asserted.kind.name(&enrolled.product).to_string()
            } else {
                label
            },
            product: enrolled.product.chars().take(MAX_LABEL).collect(),
            aaguid: enrolled.aaguid,
            credential: enrolled.credential,
            public_key: enrolled.public_key,
            counter,
            added: at,
            last_used: None,
        };
        let mut audit = cx.record("KeyAdd", "ok");
        let record = state.atomically(|state| {
            let record = state.vault.add_key(hmac.expose(), record)?;
            note(&mut audit, format!("key {}", record.slot));
            state.record(audit)?;
            Ok(record)
        })?;
        state.keys = state.vault.key_records()?;
        Ok(Reply::Key(info(&record)))
    }

    /// A touch of one of the store's keys, over a challenge the core makes
    /// up, makes the connection fresh as the password does, and more.
    pub(crate) fn authenticate_key(
        &self,
        session: &mut Session,
        caller: &Caller<'_>,
        pin: Option<Secret>,
        device: Option<String>,
    ) -> Result<Reply> {
        let (store_id, epoch) = {
            let state = self.lock();
            if session.channel() != Channel::Direct {
                return Err(Error::Unsupported(
                    "cannot authenticate over a relayed connection".into(),
                ));
            }
            state.require_unlocked()?;
            if state.keys.keys.is_empty() {
                return Err(Error::invalid(
                    "the store has no security key. Add one with `vaultctl key add`.",
                ));
            }
            (state.vault.id()?, state.epoch)
        };
        let mut pin = pin;
        let record = session
            .with_selection(
                device,
                pin.is_some(),
                || false,
                |device, progress, stop| self.touch(&store_id, pin.take(), device, progress, stop),
            )
            .inspect_err(|err| {
                let state = self.lock();
                let cx = state.cx(session, caller);
                let mut audit = cx.record("AuthenticateKey", "failed");
                note(&mut audit, err.to_string());
                state.log(audit);
            })?;
        let state = self.lock();
        if state.epoch != epoch {
            return Err(Error::Locked);
        }
        let cx = state.cx(session, caller);
        let mut audit = cx.record("AuthenticateKey", "ok");
        note(&mut audit, format!("key {}", record.slot));
        state.log(audit);
        drop(state);
        session.authenticate(epoch, Level::Touch);
        Ok(Reply::Key(info(&record)))
    }

    /// Asks for a touch of one of the store's keys and checks the
    /// signature. Returns the key that answered, its counter and last use
    /// brought up to date.
    pub(crate) fn touch(
        &self,
        store_id: &[u8; 16],
        pin: Option<Secret>,
        device: Option<String>,
        progress: &mut dyn FnMut(Progress),
        stop: &dyn Fn() -> bool,
    ) -> Result<KeyRecord> {
        let credentials: Vec<Vec<u8>> = {
            let state = self.lock();
            state
                .keys
                .keys
                .iter()
                .map(|key| key.credential.clone())
                .collect()
        };
        if credentials.is_empty() {
            return Err(Error::invalid("the store has no security key"));
        }
        let rp = token::rp(store_id);
        let challenge = token::challenge(store_id, "touch");
        let asserted = self
            .consent
            .tokens
            .assert(
                TokenRequest::Assert {
                    hints: self.key_hints()?,
                    device,
                    rp: rp.clone(),
                    credentials,
                    challenge: challenge.to_vec(),
                    salt: None,
                    pin,
                    no_wait: false,
                },
                progress,
                stop,
            )
            .map_err(Error::Token)?;
        let mut state = self.lock();
        state.require_unlocked()?;
        if state.vault.id()? != *store_id {
            return Err(Error::invalid("the store changed meanwhile"));
        }
        let Some(index) = state
            .keys
            .keys
            .iter()
            .position(|key| key.credential == asserted.credential)
        else {
            return Err(Error::Token(TokenError::NotEnrolled));
        };
        let key = &state.keys.keys[index];
        let counter = token::verify(&key.public_key, &rp, &challenge, key.counter, &asserted)
            .map_err(untrue)?;
        let mut records = state.keys.clone();
        records.keys[index].counter = counter;
        records.keys[index].last_used = Some(now());
        records.keys[index].kind = asserted.kind;
        state.vault.put_key_records(&records)?;
        let record = records.keys[index].clone();
        state.keys = records;
        Ok(record)
    }
}

impl State {
    /// Remember only an endpoint whose credential actually opened the vault.
    /// The product is enrollment metadata, never a user-supplied key label.
    pub(crate) fn remember_unlock(
        &mut self,
        used: Option<(Vec<u8>, vaultd_proto::token::KeyKind)>,
    ) -> Result<()> {
        let Some((credential, kind)) = used else {
            return Ok(());
        };
        let mut records = self.keys.clone();
        if let Some(key) = records.keys.iter_mut().find(|k| k.credential == credential) {
            key.kind = kind;
            key.last_used = Some(now());
            self.vault.put_key_records(&records)?;
            self.keys = records;
        }
        Ok(())
    }

    /// Adding and removing keys, and switching consent between the
    /// password and a key, take what a change to the policy takes.
    fn may_change_keys(&self, cx: &crate::core::Cx<'_>) -> Result<()> {
        if cx.session.channel() != Channel::Direct {
            return Err(Error::Unsupported(
                "cannot change security keys over a relayed connection".into(),
            ));
        }
        self.require_unlocked()?;
        self.require_root(cx)?;
        cx.require_fresh()
    }

    pub(crate) fn key_list(&self) -> Result<Reply> {
        self.require_unlocked()?;
        Ok(Reply::Keys(KeysReply {
            keys: self.keys.keys.iter().map(info).collect(),
            touch: self.keys.touch,
        }))
    }

    pub(crate) fn key_remove(&mut self, cx: &crate::core::Cx<'_>, id: &Id) -> Result<Reply> {
        self.may_change_keys(cx)?;
        let Some(record) = self.keys.keys.iter().find(|key| key.slot == *id) else {
            return Err(Error::NotFound("security key"));
        };
        if self.keys.keys.len() == 1
            && self
                .policy
                .rules
                .iter()
                .any(|r| r.level == Some(Level::Touch))
        {
            return Err(Error::invalid(
                "a policy rule requires a key. Add a replacement or change the policy before removing the last key.",
            ));
        }
        let mut audit = cx.record("KeyRemove", "ok");
        note(&mut audit, format!("key {}", record.slot));
        if self.keys.touch && self.keys.keys.len() == 1 {
            note(&mut audit, "consent back to the password");
        }
        self.atomically(|state| {
            state.vault.remove_key(id)?;
            state.record(audit)
        })?;
        self.keys = self.vault.key_records()?;
        Ok(Reply::Done)
    }

    pub(crate) fn set_key_consent(
        &mut self,
        cx: &crate::core::Cx<'_>,
        set: SetKeyConsent,
    ) -> Result<Reply> {
        self.may_change_keys(cx)?;
        if set.touch && self.keys.keys.is_empty() {
            return Err(Error::invalid(
                "the store has no security key. Add one with `vaultctl key add` first.",
            ));
        }
        if set.touch == self.keys.touch {
            return Ok(Reply::Done);
        }
        let mut records = self.keys.clone();
        records.touch = set.touch;
        let audit = cx.record(
            "SetKeyConsent",
            if set.touch { "touch" } else { "password" },
        );
        self.atomically(|state| {
            state.vault.put_key_records(&records)?;
            state.record(audit)
        })?;
        self.keys = records;
        self.invalidate_inventory();
        Ok(Reply::Done)
    }

    /// Whether the store has keys, for a prompt that unlocks it.
    pub(crate) fn has_keys(&self) -> bool {
        self.vault.state() != StoreState::Uninitialised
            && self.vault.key_count().is_ok_and(|count| count > 0)
    }
}
