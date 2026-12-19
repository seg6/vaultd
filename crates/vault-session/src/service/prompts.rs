//! Queue consent work, launch the trusted prompt and finish waiting calls.

use super::portal::PORTAL_CANCELLED;
use super::{
    Asking, ITEM, Job, PROMPT, Request, Service, Write, args, file_name, none, op, unexpected,
};
use crate::fault::Fault;
use crate::paths::Target;
use crate::{fault, paths};
use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};
use vaultd_proto::{
    Access, ById, Call, ConsentInfo, ConsentState, ConsentWhat, Id, Reply, StartConsent,
};
use zbus::zvariant::{ObjectPath, Value};

/// Requests one client may have waiting for the user or for `Prompt`.
const MAX_ASKING: usize = 8;

/// How long a prompt nobody started is kept.
const UNSTARTED: Duration = Duration::from_secs(300);

/// Prompts this service has running at once, at most. The core asks for
/// one at a time; this is for a core that does not.
const MAX_PROMPTS: usize = 4;

/// The first 12 hex digits of an id, as people are shown it.
fn short(id: &Id) -> String {
    id.to_string().chars().take(12).collect()
}

/// What a request is for, as the log says it: "read npm (fcffa38467e7)",
/// "unlock the store".
fn wanted(what: &ConsentWhat, names: &[String]) -> String {
    let ConsentWhat::Access(access) = what else {
        return "unlock the store".to_owned();
    };
    let mut verbs = Vec::new();
    if access.ops.read {
        verbs.push("read");
    }
    if access.ops.write {
        verbs.push("change");
    }
    if access.ops.delete {
        verbs.push("delete");
    }
    let objects = match names {
        [one] => one.clone(),
        _ => format!("{} items", access.items.len()),
    };
    format!("{} {objects}", verbs.join(" and "))
}

impl Asking {
    pub(super) fn visible_to(&self, sender: &str) -> bool {
        self.owner == sender && self.job.has_prompt()
    }
}

impl Service {
    /// Where the session shows its windows now. This service can outlive
    /// the session it started in, and the next session may show them
    /// somewhere else.
    fn display_now(&self) -> BTreeMap<String, String> {
        let mut display = self.display.clone();
        if let Some(now) = crate::bus::session_environment(&self.bus) {
            crate::refresh(&mut display, &now);
        }
        display
    }

    /// Starts the prompt for a core that cannot: one that runs as a user
    /// of its own has no way to the display. The prompt connects to the
    /// core by itself and is told what to ask; the password goes from it
    /// to the core and not through here.
    pub(super) fn show_prompt(&self) {
        let Some(program) = &self.prompt else {
            eprintln!(
                "vault-session: vaultd needs a prompt shown, but vault-prompt is not installed \
                 next to vault-session. Run `vaultctl consent` to answer from a terminal."
            );
            return;
        };
        if self.prompts.load(Ordering::Relaxed) >= MAX_PROMPTS {
            return;
        }
        let started = Command::new(program)
            .arg("--attach")
            .arg(self.link.path())
            .envs(self.display_now())
            .stdin(Stdio::null())
            .spawn();
        let mut prompt = match started {
            Ok(prompt) => prompt,
            Err(err) => {
                eprintln!("vault-session: cannot start {}: {err}", program.display());
                return;
            }
        };
        let running = Arc::clone(&self.prompts);
        running.fetch_add(1, Ordering::Relaxed);
        let waiter = thread::Builder::new().name("prompt".into()).spawn(move || {
            let _ = prompt.wait();
            running.fetch_sub(1, Ordering::Relaxed);
        });
        if waiter.is_err() {
            // The prompt runs all the same; it is only not waited for.
            self.prompts.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Queues something the user has to agree to.
    pub(super) fn enqueue(
        &mut self,
        prefix: &str,
        owner: &str,
        what: ConsentWhat,
        job: Job,
    ) -> Result<String, Fault> {
        // Prompts a client asked for and never started.
        self.finish_matching(
            |a| a.consent.is_none() && a.made.elapsed() > UNSTARTED,
            false,
        );
        let own = self.asking.values().filter(|a| a.owner == owner).count();
        if own >= MAX_ASKING {
            return Err(Fault::LimitsExceeded(
                "too many requests are pending".into(),
            ));
        }
        let name = self.fresh(prefix);
        self.asking.insert(
            name.clone(),
            Asking {
                owner: owner.to_owned(),
                what,
                job,
                consent: None,
                made: Instant::now(),
            },
        );
        Ok(name)
    }

    /// A prompt object for the client to start.
    pub(super) fn prompt(
        &mut self,
        owner: &str,
        what: ConsentWhat,
        job: Job,
    ) -> Result<String, Fault> {
        self.enqueue("p", owner, what, job)
    }

    pub(super) fn on_prompt(
        &mut self,
        rq: &Request<'_>,
        name: &str,
        member: &str,
    ) -> Result<(), Fault> {
        let Some(asking) = self
            .asking
            .get(name)
            .filter(|asking| asking.visible_to(rq.sender))
        else {
            return Err(Fault::NoSuchObject);
        };
        match member {
            "Prompt" => {
                let _window: String = args(rq.msg)?;
                if asking.consent.is_some() {
                    self.reply(rq.msg, &());
                    return Ok(());
                }
                // A request the core refuses outright fails this call with
                // the core's reason. Otherwise the answer only says the
                // prompt is on its way, and the outcome is the Completed
                // signal that follows it.
                let info = self.consent(name)?;
                self.reply(rq.msg, &());
                self.asked(name, info);
                Ok(())
            }
            "Dismiss" => {
                self.reply(rq.msg, &());
                if let Some(consent) = asking.consent {
                    let _ = self.ask(rq.sender, Call::CancelConsent(ById { id: consent }));
                }
                self.complete(name, false);
                Ok(())
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    /// Has the core ask the user, for a request whose call waits for the
    /// outcome.
    pub(super) fn start(&mut self, name: &str) {
        if let Ok(info) = self.consent(name) {
            self.asked(name, info);
        }
    }

    /// Puts a request to the core. A refusal is logged and ends the
    /// request: a call waiting on it fails with the core's reason, and for
    /// a prompt object the reason is returned, for its `Prompt` call to
    /// fail with.
    fn consent(&mut self, name: &str) -> Result<ConsentInfo, Fault> {
        let Some(asking) = self.asking.get(name) else {
            return Err(Fault::NoSuchObject);
        };
        let owner = asking.owner.clone();
        let start = StartConsent {
            what: asking.what.clone(),
            display: self.display_now(),
        };
        let fault = match self.ask(&owner, Call::StartConsent(start)) {
            Ok(Reply::Consent(info)) => return Ok(info),
            Ok(other) => unexpected(other),
            Err(err) => Fault::from(err),
        };
        let Some(asking) = self.asking.remove(name) else {
            return Err(fault);
        };
        self.say_refused(&asking, &fault.message());
        match asking.job {
            Job::Held(msg, _) => self.fail(&msg, &fault),
            Job::Portal(waiting) => {
                for retrieval in waiting {
                    self.portal_reply(&retrieval.msg, PORTAL_CANCELLED);
                }
            }
            Job::KWallet(waiting) => self.kwallet_decided(&asking.owner, waiting, false),
            Job::Unlock(_) | Job::DeleteItem(_) | Job::CreateCollection(_) => {}
        }
        Err(fault)
    }

    /// Acts on what the core made of a request.
    fn asked(&mut self, name: &str, info: ConsentInfo) {
        match info.state {
            ConsentState::Pending => {
                // A program that asks for the same thing again is given
                // the request that is already waiting, which was said.
                let again = self.asking.values().any(|a| a.consent == Some(info.id));
                if let Some(asking) = self.asking.get_mut(name) {
                    asking.consent = Some(info.id);
                }
                if !again {
                    self.say_waiting(name, &info);
                }
            }
            // Nothing needed asking.
            ConsentState::Granted => self.complete(name, true),
            // Policy has already said no.
            ConsentState::Denied | ConsentState::Dismissed => {
                if let Some(asking) = self.asking.get(name) {
                    self.say_refused(asking, "policy denies this request");
                }
                self.complete(name, false);
            }
        }
    }

    /// One line in the log for a request the core turned down before
    /// anyone was asked. The client may only see a dismissed prompt.
    fn say_refused(&self, asking: &Asking, why: &str) {
        let who = self
            .peers
            .get(&asking.owner)
            .map_or("exited process", |peer| peer.program.as_str());
        let what = wanted(&asking.what, &self.names(asking));
        eprintln!("vault-session: {who}: {what} refused: {why}");
    }

    /// One line in the log for a request that waits for an answer. Without
    /// a prompter nothing else shows that it does.
    fn say_waiting(&self, name: &str, info: &ConsentInfo) {
        let Some(asking) = self.asking.get(name) else {
            return;
        };
        let who = match &info.subject.app_id {
            Some(app_id) => app_id.as_str(),
            None => file_name(&info.subject.exe),
        };
        eprintln!(
            "vault-session: {who}: {} waits for consent, request {} (vaultctl consent)",
            wanted(&asking.what, &self.names(asking)),
            short(&info.id),
        );
    }

    /// The name of the item a request is about, when it is about one: its
    /// label where this service may see it, or else its id.
    fn names(&self, asking: &Asking) -> Vec<String> {
        let ConsentWhat::Access(access) = &asking.what else {
            return Vec::new();
        };
        let [id] = access.items.as_slice() else {
            return Vec::new();
        };
        let given = match &asking.job {
            Job::Held(_, Write::Create(new)) => Some(new.label.clone()),
            _ => match self.link.call(Call::GetItem(ById { id: *id }), None) {
                Ok(Reply::Item(item)) => item.meta.map(|meta| meta.label),
                _ => None,
            },
        };
        let short = short(id);
        vec![match given.filter(|label| !label.is_empty()) {
            Some(label) => format!("{label} ({short})"),
            None => short,
        }]
    }

    /// One core decision can finish several D-Bus calls. Collect names
    /// first because completing a job can change the pending set.
    fn finish_matching(&mut self, matches: impl Fn(&Asking) -> bool, granted: bool) {
        let names: Vec<_> = self
            .asking
            .iter()
            .filter(|(_, asking)| matches(asking))
            .map(|(name, _)| name.clone())
            .collect();
        for name in names {
            self.complete(&name, granted);
        }
    }

    pub(super) fn consent_ended(&mut self, id: Id, decision: ConsentState) {
        self.finish_matching(|a| a.consent == Some(id), decision == ConsentState::Granted);
    }

    /// Only started prompts depended on the lost connection.
    pub(super) fn dismiss_started(&mut self) {
        self.finish_matching(|a| a.consent.is_some(), false);
    }

    /// The client has left the bus. Cancel without sending it a reply.
    pub(super) fn withdraw_requests(&mut self, name: &str) {
        let own: Vec<(String, Option<Id>)> = self
            .asking
            .iter()
            .filter(|(_, asking)| asking.owner == name)
            .map(|(key, asking)| (key.clone(), asking.consent))
            .collect();
        for (key, consent) in own {
            if let Some(id) = consent {
                // Withdrawn in this service's own name: the core does not
                // act for a process that is gone.
                let _ = self.link.call(Call::CancelConsent(ById { id }), None);
            }
            self.asking.remove(&key);
        }
    }

    /// Ends a request: runs its job if the user agreed and tells the client.
    fn complete(&mut self, name: &str, granted: bool) {
        let Some(asking) = self.asking.remove(name) else {
            return;
        };
        let owner = asking.owner.as_str();
        let path = paths::prompt(name);
        let completed = |service: &Service, dismissed: bool, result: Value<'_>| {
            service.signal(
                Some(owner),
                &path,
                PROMPT,
                "Completed",
                &(dismissed, result),
            );
        };
        match asking.job {
            Job::Unlock(objects) => {
                let opened = if granted {
                    self.opened(owner, &objects)
                } else {
                    Vec::new()
                };
                completed(self, !granted, Value::from(opened.clone()));
                // Only now is the client told each item changed. Some
                // clients take the first signal that reaches them after
                // starting a prompt for its outcome, whatever it is.
                for path in &opened {
                    if matches!(paths::parse(path.as_str()), Some(Target::Item(..))) {
                        self.locked_changed(Some(owner), path.as_str(), ITEM, false);
                    }
                }
            }
            Job::DeleteItem(id) => {
                let done = granted
                    && match self.ask(owner, Call::DeleteItem(ById { id })) {
                        Ok(_) => true,
                        Err(err) => {
                            eprintln!(
                                "vault-session: cannot delete {} after it was allowed: {}",
                                short(&id),
                                Fault::from(err).message()
                            );
                            false
                        }
                    };
                completed(self, !done, Value::from(""));
            }
            Job::CreateCollection(new) => {
                let made = match granted.then(|| self.ask(owner, Call::CreateCollection(new))) {
                    Some(Ok(Reply::Collection(info))) => Some(op(paths::collection(&info.id))),
                    Some(Err(err)) => {
                        eprintln!(
                            "vault-session: cannot create a collection after the store was \
                             unlocked: {}",
                            Fault::from(err).message()
                        );
                        None
                    }
                    _ => None,
                };
                completed(self, made.is_none(), Value::from(made.unwrap_or_else(none)));
            }
            Job::Held(msg, write) => {
                if !granted {
                    self.fail(&msg, &Fault::NotAllowed(fault::NOT_ALLOWED_TO_CHANGE));
                    return;
                }
                match self.perform(owner, write.clone()) {
                    Ok(item) => self.written(&msg, &write, &item),
                    Err(err) => self.fail(&msg, &err.into()),
                }
            }
            Job::Portal(waiting) => {
                for retrieval in waiting {
                    let response = if granted {
                        self.hand_over(owner, &retrieval)
                    } else {
                        PORTAL_CANCELLED
                    };
                    self.portal_reply(&retrieval.msg, response);
                }
            }
            Job::KWallet(waiting) => self.kwallet_decided(owner, waiting, granted),
        }
    }

    /// Which of `objects` the client can use now.
    fn opened(&mut self, owner: &str, objects: &[String]) -> Vec<ObjectPath<'static>> {
        let mut opened = Vec::new();
        for object in objects {
            let usable = match paths::parse(object) {
                Some(Target::Collection(named)) => {
                    self.collection(&named).is_ok_and(|info| !info.locked)
                }
                Some(Target::Item(named, id)) => self
                    .item(owner, &named, &id)
                    .is_ok_and(|item| item.access == Access::Granted),
                _ => false,
            };
            if usable {
                opened.push(op(object.clone()));
            }
        }
        opened
    }
}
