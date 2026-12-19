//! Administrative grants, application identity updates and policy replacement.

use super::{Caller, Cx, Inner, Session, State, note};
use crate::error::{Error, Result};
use crate::{app_keys, policy};
use std::path::Path;
use vaultd_proto::frame::encode;
use vaultd_proto::{
    AddGrant, ById, Channel, Event, GrantInfo, ItemEvent, Level, Mode, ObjectMatch, Ops, Reply,
    SetPolicy, SubjectMatch, is_private_key,
};

impl Inner {
    /// The user gives a program a standing permission without the program
    /// having asked. What the program is, is worked out here from its
    /// file, the way it is for a process that connects. Reading the file
    /// can take a while and happens without the state lock.
    pub(super) fn grant_subject(
        &self,
        session: &Session,
        caller: &Caller<'_>,
        exe: &str,
    ) -> Result<SubjectMatch> {
        {
            let state = self.lock();
            state.may_assign(&state.cx(session, caller))?;
        }
        self.inspector.matcher_for(Path::new(exe))
            .map_err(|e| Error::invalid(format!("{exe}: {}", vaultd_proto::os_error(&e))))?
            .ok_or_else(|| Error::invalid(format!(
                "{} runs whatever script it is given, so it cannot have a grant and is asked each time",
                vaultd_proto::shown::file_name(exe)
            )))
    }

    pub(super) fn add_grant(
        &self,
        session: &Session,
        caller: &Caller<'_>,
        new: AddGrant,
        review: Option<(u64, SubjectMatch, bool)>,
    ) -> Result<Reply> {
        let subject = self.grant_subject(session, caller, &new.exe)?;
        let mut state = self.lock();
        let cx = state.cx(session, caller);
        state.may_assign(&cx)?;
        if let Some((revision, expected, assign)) = review {
            let ObjectMatch::Item(id) = new.object else {
                return Err(Error::invalid("expected an item"));
            };
            if expected != subject {
                return Err(Error::Denied(
                    "the application changed during review".into(),
                ));
            }
            state.require_revision(id, Some(revision))?;
            let meta = state.vault.item_meta(&id)?;
            let unassigned = is_private_key(&meta.attrs) && meta.owner.is_none();
            if assign != unassigned || (assign && new.ops != Ops::READ) {
                return Err(Error::Denied(
                    "review unassigned keys separately with item assign".into(),
                ));
            }
        }
        state.add_grant(&cx, new, subject).map(Reply::Grant)
    }

    /// Approve exactly the build the operator reviewed. Resolve the file
    /// outside the state lock, then compare both ends again under the lock.
    pub(super) fn approve_update(
        &self,
        session: &Session,
        caller: &Caller<'_>,
        update: vaultd_proto::ApproveUpdate,
    ) -> Result<Reply> {
        {
            let state = self.lock();
            state.may_assign(&state.cx(session, caller))?;
        }
        let SubjectMatch::Digest { exe, sha256 } = &update.previous else {
            return Err(Error::invalid(
                "only a digest-bound application can change builds",
            ));
        };
        let next = SubjectMatch::Digest {
            exe: exe.clone(),
            sha256: update.sha256.clone(),
        };
        if update.sha256 == *sha256
            || self
                .inspector
                .matcher_for(Path::new(exe))
                .map_err(|e| Error::invalid(vaultd_proto::os_error(&e)))?
                .as_ref()
                != Some(&next)
        {
            return Err(Error::Denied(
                "the installed executable does not match the proposed new build".into(),
            ));
        }
        let mut state = self.lock();
        let cx = state.cx(session, caller);
        state.may_assign(&cx)?;
        let id = update.item;
        let meta = state.vault.item_meta(&id)?;
        if !is_private_key(&meta.attrs) || !app_keys::owns(&meta, &update.previous) {
            return Err(Error::Denied(
                "this key does not belong to the specified build".into(),
            ));
        }
        state.ensure_unique_binding(id, &meta.attrs, &next)?;
        let collection = state.vault.item_collection(&id)?;
        let mut record = cx.record("ApproveUpdate", "ok");
        record.items.push(id);
        note(
            &mut record,
            format!("{} from {} to {}", exe, sha256, update.sha256),
        );
        let grant = state.atomically(|state| {
            let object = ObjectMatch::Item(id);
            state.grants.forget(&state.vault, object)?;
            state.vault.set_owner(&id, next.clone())?;
            let grant = state.grants.assign(&state.vault, next, object, Ops::READ)?;
            record.grant = Some(grant.id);
            state.record(record)?;
            Ok(grant)
        })?;
        state.emit(Event::ItemChanged(ItemEvent { id, collection }));
        Ok(Reply::Grant(grant))
    }
}

impl State {
    /// Whether the caller may hand out permissions at all.
    pub(crate) fn may_assign(&self, cx: &Cx<'_>) -> Result<()> {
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
        if self.mode == Mode::System && !cx.session.admin {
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
        // An unassigned private key can be bound once, explicitly.
        let mut bind = None;
        if let ObjectMatch::Item(id) = new.object {
            let meta = self.vault.item_meta(&id)?;
            if is_private_key(&meta.attrs) && !app_keys::owns(&meta, &subject) {
                if meta.owner.is_some() || !new.ops.read {
                    return Err(Error::Denied(
                        "Private keys belong to one application".into(),
                    ));
                }
                self.ensure_unique_binding(id, &meta.attrs, &subject)?;
                bind = Some(id);
            }
        }
        let mut record = cx.record("AddGrant", "ok");
        match new.object {
            ObjectMatch::Item(item) => record.items.push(item),
            ObjectMatch::Collection(collection) => record.collection = Some(collection),
        }
        note(&mut record, format!("for {}", new.exe));
        let grant = self.atomically(|state| {
            if let Some(id) = bind {
                state.vault.set_owner(&id, subject.clone())?;
            }
            let grant = state
                .grants
                .assign(&state.vault, subject, new.object, new.ops)?;
            record.grant = Some(grant.id);
            state.record(record)?;
            Ok(grant)
        })?;
        if let Some(id) = bind {
            let collection = self.vault.item_collection(&id)?;
            self.emit(Event::ItemChanged(ItemEvent { id, collection }));
        }
        Ok(grant)
    }

    pub(super) fn list_grants(&self, cx: &Cx<'_>) -> Result<Reply> {
        self.require_unlocked()?;
        cx.require_fresh()?;
        Ok(Reply::Grants(self.grants.list().to_vec()))
    }

    pub(super) fn revoke_grant(&mut self, cx: &Cx<'_>, by: ById) -> Result<Reply> {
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

    pub(super) fn get_policy(&self, cx: &Cx<'_>) -> Result<Reply> {
        self.require_unlocked()?;
        cx.require_fresh()?;
        Ok(Reply::Policy(self.policy.clone()))
    }

    pub(super) fn set_policy(&mut self, cx: &Cx<'_>, new: SetPolicy) -> Result<Reply> {
        self.require_unlocked()?;
        self.require_root(cx)?;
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
        self.invalidate_inventory();
        Ok(Reply::Done)
    }
}
