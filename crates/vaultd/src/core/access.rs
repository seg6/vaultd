//! Policy evaluation, grant selection, refusal accounting and access planning.

use super::{Cx, State, Who, note};
use crate::error::{Error, Result};
use crate::grants::NewGrant;
use crate::policy::{Decision, Query};
use crate::{app_keys, consent, policy};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use vaultd_proto::{
    Access, AccessReply, Action, AuditRecord, Channel, Id, ItemMeta, Level, Lifetime, ObjectMatch,
    Op, Origin, RequestAccess, SubjectMatch, is_private_key,
};

const MAX_BATCH: usize = 256;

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
pub(super) struct Refusals(HashMap<Refusal, (Instant, u32)>);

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

impl Verdict {
    pub(super) fn asks_every_time(&self) -> bool {
        self.decision.action == Action::AskAlways
    }
}

impl State {
    /// Evaluate with the requested actor and no operator proof. This never
    /// opens a secret, consumes a grant, or logs a simulated release.
    pub(super) fn preview(
        &self,
        cx: &Cx<'_>,
        query: vaultd_proto::Preview,
    ) -> Result<vaultd_proto::AccessPreview> {
        use vaultd_proto::{
            AccessPreview, Class, DecisionKind as D, Preview, application::Application,
        };
        self.lookup_manager(cx)?;
        let unknown = |channel, reason: &str| AccessPreview {
            decision: D::Unknown,
            reason: reason.into(),
            channel,
            grant: None,
            approval: None,
        };
        let visible = |id| {
            let collection = self.vault.item_collection(&id)?;
            self.item_ref(cx, id, collection)?
                .meta
                .ok_or_else(|| Error::Denied("item metadata is hidden".into()))
        };
        let (application, item, op, channel) = match query {
            Preview::Request(id) => {
                let (who, item, op) = self.preview_request(&id)?;
                visible(item)?;
                return self.preview_for(&who, item, op);
            }
            Preview::Application {
                application,
                item,
                op,
                channel,
            } => (application, item, op, channel),
        };
        let meta = visible(item)?;
        if application.client.is_some()
            && (channel != Channel::Relayed
                || op != Op::Read
                || application.source != vaultd_proto::application::Source::Portal
                || Application::of(&meta).as_ref() != Some(&application))
        {
            return Ok(unknown(
                channel,
                "A portal client can only be checked for its own key retrieval",
            ));
        }
        let mut subject = crate::subject::Subject {
            class: Class::Package,
            exe: String::new(),
            package: None,
            sha256: None,
            sandbox: None,
            instance: 0,
            pid: 0,
            uid: 0,
            flags: Vec::new(),
            ancestry: Vec::new(),
            script: None,
            unit: None,
        };
        match application.holder {
            SubjectMatch::Instance(_) => {
                return Ok(unknown(channel, "A live process request is required"));
            }
            SubjectMatch::Package { exe, name } => {
                subject.exe = exe;
                subject.package = Some(name);
            }
            SubjectMatch::Sandbox { app_id, engine } => {
                subject.sandbox = Some((engine, app_id));
                subject.class = Class::Sandboxed;
            }
            SubjectMatch::Digest { exe, sha256 } => {
                subject.exe = exe;
                subject.sha256 = Some(
                    vaultd_proto::hex::decode(&sha256)
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| Error::invalid("invalid digest"))?,
                );
                subject.class = Class::System;
            }
        }
        let evaluate = |subject: &crate::subject::Subject| {
            self.preview_for(
                &Who {
                    subject,
                    channel,
                    fresh: None,
                },
                item,
                op,
            )
        };
        let mut result = evaluate(&subject)?;
        // A digest record does not retain the policy class.
        if subject.class == Class::System {
            subject.class = Class::UserBinary;
            if result != evaluate(&subject)? {
                return Ok(unknown(
                    channel,
                    "Decision depends on the live executable class",
                ));
            }
        }
        if application.client.is_some() && result.decision != D::Allow {
            result.decision = D::Deny;
            result.approval = None;
            result.reason = "Portal retrieval requires existing read access".into();
        }
        Ok(result)
    }

    fn preview_for(&self, who: &Who<'_>, item: Id, op: Op) -> Result<vaultd_proto::AccessPreview> {
        use vaultd_proto::{AccessPreview, DecisionKind as D};
        let collection = self.vault.item_collection(&item)?;
        let meta = self.vault.item_meta(&item)?;
        let verdict = self.verdict_with_meta(who, Some(&item), &collection, op, Some(&meta))?;
        let (decision, reason) = if self.is_ssh_key(&item)? && op != Op::Delete {
            (D::Deny, "SSH private keys are reserved for signing")
        } else if verdict.decision.action == Action::Deny {
            (D::Deny, "Denied by policy")
        } else {
            match verdict.outcome {
                Outcome::Allow if verdict.grant.is_some() => (D::Allow, "Matching permission"),
                Outcome::Allow => (D::Allow, "Allowed by policy"),
                Outcome::Ask if verdict.decision.action == Action::AskAlways => {
                    (D::Ask, "Policy requires approval every time")
                }
                Outcome::Ask => (D::Ask, "Approval required"),
                Outcome::Deny => (D::Deny, "Private key belongs to another application"),
            }
        };
        Ok(AccessPreview {
            decision,
            reason: reason.into(),
            channel: who.channel,
            approval: (decision == D::Ask).then_some(verdict.decision.level),
            grant: verdict.grant.filter(|_| decision == D::Allow),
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
        let meta = item.map(|id| self.vault.item_meta(id)).transpose()?;
        self.verdict_with_meta(who, item, collection, op, meta.as_ref())
    }

    fn verdict_with_meta(
        &self,
        who: &Who<'_>,
        item: Option<&Id>,
        collection: &Id,
        op: Op,
        meta: Option<&ItemMeta>,
    ) -> Result<Verdict> {
        // Grants predating another writer's secret no longer apply.
        let after = meta
            .and_then(|m| m.written.as_ref())
            .filter(|w| !who.subject.matches(&w.by))
            .map(|w| w.at);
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
        } else if let Some(meta) = meta
            && is_private_key(&meta.attrs)
            && !app_keys::owns(meta, &who.subject.matcher())
        {
            // A broad policy, collection grant, stale approval or prompt
            // cannot make another application's private key available.
            // Direct authenticated maintenance may read or delete by ID.
            if who.channel == Channel::Direct
                && who.fresh >= Some(decision.level)
                && op != Op::Write
            {
                verdict.outcome = Outcome::Allow;
                verdict.inline = true;
            } else if who.channel == Channel::Direct
                && matches!(who.subject.matcher(), SubjectMatch::Instance(_))
                && op != Op::Write
            {
                // A direct management command can present fresh proof.
                verdict.outcome = Outcome::Ask;
            } else {
                verdict.outcome = Outcome::Deny;
            }
        } else if decision.action == Action::AskAlways {
            // Only what a prompt just left counts, or the password given
            // on this very connection.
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
        } else if let Some(grant) = self.grants.find(who.subject, item, collection, op, after) {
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

    pub(super) fn read_access(
        &self,
        cx: &Cx<'_>,
        id: Id,
        collection: Id,
        meta: &ItemMeta,
    ) -> Result<Access> {
        Ok(
            match self
                .verdict_with_meta(&cx.who(), Some(&id), &collection, Op::Read, Some(meta))?
                .outcome
            {
                Outcome::Allow => Access::Granted,
                Outcome::Ask => Access::Ask,
                Outcome::Deny => Access::Denied,
            },
        )
    }

    pub(super) fn authorize_creation(&self, cx: &Cx<'_>, collection: Id) -> Result<()> {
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
        Ok(())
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
                // Fresh proof for maintenance is local to that connection.
                // It cannot be turned into a grant on another app's key.
                if (verdict.inline || verdict.outcome == Outcome::Ask)
                    && let meta = self.vault.item_meta(item)?
                    && is_private_key(&meta.attrs)
                    && !app_keys::owns(&meta, &who.subject.matcher())
                {
                    denied = true;
                    continue;
                }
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
        let who = cx.who();
        let Plan {
            mut granted,
            to_grant,
            refused,
            needs,
            ..
        } = self.plan_access(&who, &request.items, &ops, request.lifetime, None)?;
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
                        level: who.fresh,
                        lifetime,
                        origin: Origin::Consent,
                    },
                )?;
                shortest = shortest.min(grant.lifetime);
                granted.push(item);
            }
            record.items = granted.clone();
            record.level = who.fresh;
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
