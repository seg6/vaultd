//! A second connection can steer one live request with its unguessable
//! ticket. It cannot supply a credential, read a result or grant access.
use super::{Inner, Session};
use crate::error::{Error, Result};
use crate::token::Progress;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use vaultd_proto::{
    Id, Reply,
    token::{KeyChoices, TokenError},
};

#[derive(Default)]
pub(super) struct Selection {
    choices: KeyChoices,
    next: Option<String>,
    active: bool,
    polkit: bool,
}

pub(super) type Registry = Mutex<BTreeMap<Id, Weak<Mutex<Selection>>>>;

/// Only the registering session keeps a prompt alive. A new connection
/// must come from the same process and know the nonce kept across hardening.
#[derive(Default)]
pub(super) struct Prompts(Mutex<BTreeMap<u64, Weak<Id>>>);

impl Prompts {
    pub(super) fn register(&self, session: &mut Session, instance: u64, nonce: Id) {
        let mut prompts = self.0.lock().expect("polkit prompts");
        prompts.retain(|_, entry| entry.strong_count() != 0);
        let nonce = Arc::new(nonce);
        prompts.insert(instance, Arc::downgrade(&nonce));
        session.polkit_prompt = Some(nonce);
    }

    pub(super) fn recognizes(&self, instance: u64, nonce: Id) -> bool {
        let mut prompts = self.0.lock().expect("polkit prompts");
        prompts.retain(|_, entry| entry.strong_count() != 0);
        // Ambiguous prompts cannot safely be matched to a PAM operation.
        prompts.len() == 1
            && prompts.get(&instance).and_then(Weak::upgrade).as_deref() == Some(&nonce)
    }
}

impl Inner {
    pub(super) fn begin_key(
        &self,
        session: &mut Session,
        ticket: Id,
        polkit: bool,
    ) -> Result<Reply> {
        let selection = Arc::new(Mutex::new(Selection {
            polkit,
            ..Default::default()
        }));
        let mut registry = self
            .selections
            .lock()
            .map_err(|_| Error::Internal("key registry unavailable".into()))?;
        registry.retain(|_, entry| entry.strong_count() != 0);
        if registry.contains_key(&ticket) {
            return Err(Error::invalid("key request already exists"));
        }
        registry.insert(ticket, Arc::downgrade(&selection));
        session.selection = Some(selection);
        Ok(Reply::Done)
    }

    /// Only the installed prompter can discover the admin PAM request.
    /// Never pick by timing if two authorization dialogs overlap.
    pub(super) fn polkit_ticket(&self) -> Option<Id> {
        let registry = self.selections.lock().expect("key registry");
        let mut tickets = registry.iter().filter_map(|(id, entry)| {
            let shared = entry.upgrade()?;
            let state = shared.lock().expect("key selection");
            (state.polkit && state.active).then_some(*id)
        });
        let ticket = tickets.next()?;
        tickets.next().is_none().then_some(ticket)
    }

    pub(super) fn control_key(&self, ticket: Id, device: Option<String>) -> Result<Reply> {
        let shared = self
            .selections
            .lock()
            .map_err(|_| Error::Internal("key registry unavailable".into()))?
            .get(&ticket)
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::invalid("key request ended"))?;
        let mut state = shared
            .lock()
            .map_err(|_| Error::Internal("key selection unavailable".into()))?;
        if let Some(path) = device {
            if !state.active || !state.choices.devices.iter().any(|d| d.path == path) {
                return Err(Error::invalid("key is unavailable"));
            }
            if state.choices.selected.as_ref() != Some(&path) {
                state.next = Some(path);
            }
        }
        Ok(Reply::KeyChoices(state.choices.clone()))
    }
}

impl Session {
    /// A redirect discards the old reply and starts a fresh challenge. A
    /// PIN belongs to one authenticator and cannot follow a redirect.
    pub(crate) fn with_selection<T>(
        &self,
        initial: Option<String>,
        pinned: bool,
        expired: impl Fn() -> bool,
        mut ask: impl FnMut(Option<String>, &mut dyn FnMut(Progress), &dyn Fn() -> bool) -> Result<T>,
    ) -> Result<T> {
        let Some(shared) = self.selection.as_ref().filter(|_| !pinned) else {
            return ask(initial, &mut |_| {}, &expired);
        };
        let state = || shared.lock().expect("key selection");
        let mut device = initial;
        let polkit = state().polkit;
        for _ in 0..16 {
            *state() = Selection {
                active: true,
                polkit,
                ..Default::default()
            };
            let result = ask(
                device.take(),
                &mut |event| {
                    if let Progress::Choices(choices) = event {
                        state().choices = choices;
                    }
                },
                &|| expired() || state().next.is_some(),
            );
            if matches!(result, Err(Error::Token(TokenError::Choose))) {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
                while state().next.is_none() && !expired() && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            let mut current = state();
            current.active = false;
            device = current.next.take();
            if device.is_none() || expired() {
                return result;
            }
        }
        Err(Error::Token(TokenError::Cancelled))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Sink;
    use vaultd_proto::token::{DeviceInfo, KeyKind};

    #[test]
    fn polkit_access_is_bound_to_the_process_nonce_and_registration_lifetime() {
        let prompts = Prompts::default();
        let mut first = Session::new(Sink::new().unwrap());
        let nonce = Id::random();
        prompts.register(&mut first, 11, nonce);
        assert!(prompts.recognizes(11, nonce));
        assert!(!prompts.recognizes(12, nonce));
        assert!(!prompts.recognizes(11, Id::random()));
        let mut second = Session::new(Sink::new().unwrap());
        prompts.register(&mut second, 12, Id::random());
        assert!(!prompts.recognizes(11, nonce));
        drop(second);
        assert!(prompts.recognizes(11, nonce));
        drop(first);
        assert!(!prompts.recognizes(11, nonce));
    }

    #[test]
    fn a_switch_discards_the_first_result_and_never_redirects_a_pin() {
        let mut session = Session::new(Sink::new().unwrap());
        let selection = Arc::new(Mutex::new(Selection::default()));
        session.selection = Some(selection.clone());
        let mut attempts = 0;
        let result = session
            .with_selection(
                None,
                false,
                || false,
                |path, progress, stop| {
                    attempts += 1;
                    if attempts == 1 {
                        progress(Progress::Choices(KeyChoices {
                            devices: vec![
                                DeviceInfo {
                                    path: "a".into(),
                                    kind: KeyKind::Hardware,
                                    product: "first".into(),
                                },
                                DeviceInfo {
                                    path: "b".into(),
                                    kind: KeyKind::FaceId,
                                    product: "nod".into(),
                                },
                            ],
                            selected: Some("a".into()),
                        }));
                        assert!(!stop());
                        selection.lock().unwrap().next = Some("b".into());
                        assert!(stop());
                        return Ok("stale");
                    }
                    assert_eq!(path.as_deref(), Some("b"));
                    assert!(!stop());
                    Ok("fresh")
                },
            )
            .unwrap();
        assert_eq!(result, "fresh");
        assert_eq!(attempts, 2);
        assert!(!selection.lock().unwrap().active);
        selection.lock().unwrap().next = Some("b".into());
        session
            .with_selection(
                Some("a".into()),
                true,
                || false,
                |path, _, stop| {
                    assert_eq!(path.as_deref(), Some("a"));
                    assert!(!stop());
                    Ok(())
                },
            )
            .unwrap();
    }
}
