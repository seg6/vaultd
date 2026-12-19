//! All dialog transitions and write intents live here. Widget code can edit a
//! draft, but cannot enqueue a request or navigate after a backend response.

use super::*;
use vaultd_proto::{ById, Op, application::Application};

pub enum Message {
    Refresh,
    Lock,
    Verify,
    LockDesktop,
    SaveSettings(DesktopSettings),
    CancelApproval,
    SwitchMethod(Method),
    Navigate(Section),
    ViewItem(Section, Id),
    New,
    Edit(Id),
    Save,
    Cancel,
    Discard,
    Resume,
    Delete,
    ConfirmDelete,
    Reveal(Id),
    ConfirmReveal,
    Access(Id),
    Check(Application),
    Preview,
    Revoke(Id),
    Use(Id),
    Detect,
    Stop,
    Choose,
    Select(Id),
    Review,
    Back,
    Connect,
    Manage(Id),
    Test,
    Grant,
    ConfirmGrant,
    Disconnect,
    ConfirmDisconnect,
}

pub enum Completion {
    DesktopClosed(&'static str),
    Poll,
    Refresh,
    Lock,
    Verify,
    Preview(Application, Id, Op, u64),
    Close,
    Stay,
    Create,
    Listening,
    Stopped,
    Test(Connection),
    Reveal(PersonalTarget),
}

impl Workspace {
    pub fn new(data: Box<Snapshot>) -> Self {
        Self {
            data,
            nav: Navigation::default(),
            approval: None,
            input_at: None,
            dialog: None,
        }
    }

    fn navigate(&mut self, section: Section, item: Option<Id>) {
        self.nav = Navigation {
            section,
            selected: item,
            ..Default::default()
        };
        self.dialog = None;
    }

    pub fn cancel_approval(&mut self) {
        if let Some(request) = self.approval.take()
            && let Call::EditPersonal(edit) = request.call
            && let Some(value) = edit.value
            && let Some(Dialog::Form(form)) = &mut self.dialog
            && let Ok(text) = std::str::from_utf8(value.expose())
        {
            form.secret.push(text);
        }
    }

    pub fn update(&mut self, msg: Message) -> Option<(Call, Completion)> {
        use Message as M;
        let inv = &self.data.inventory;
        let lookup = |call, then| Some((Call::Lookup(call), then));
        if matches!(msg, M::Cancel) && matches!(self.dialog, Some(Dialog::Delete { .. })) {
            if let Some(Dialog::Delete { draft, .. }) = self.dialog.take() {
                self.dialog = Some(Dialog::Form(draft));
            }
            return None;
        }
        match msg {
            M::SaveSettings(settings) => {
                return Some((
                    Call::Desktop(DesktopCall::Configure(settings)),
                    Completion::Stay,
                ));
            }
            M::Navigate(section) => self.navigate(section, None),
            M::ViewItem(section, id) => self.navigate(section, Some(id)),
            M::New => self.dialog = Some(Dialog::Form(Form::new(inv))),
            M::Edit(id) => self.dialog = Some(Dialog::Form(Form::edit(inv, inv.target(id)?)?)),
            M::Cancel => match &mut self.dialog {
                Some(Dialog::Form(form)) if form.discarding => form.discarding = false,
                Some(Dialog::Form(form)) if form.dirty(inv) => form.discarding = true,
                Some(Dialog::Flow(_)) if self.data.lookups.listening.is_some() => {
                    return lookup(LookupCall::Stop, Completion::Close);
                }
                _ => self.dialog = None,
            },
            M::Access(id) => self.dialog = Some(Dialog::Access(id)),
            M::Check(app) => {
                self.dialog = Some(Dialog::Check(Check::new(&self.data, app)));
            }
            M::Preview => {
                let Dialog::Check(check) = self.dialog.as_ref()? else {
                    return None;
                };
                let item = check.item?;
                if !check.eligible(inv.item(item)?)
                    || check.app.source == vaultd_proto::application::Source::Reported
                    || check.app.client.is_some() && check.op != Op::Read
                    || check.result(self.data.revision).is_some()
                {
                    return None;
                }
                return Some((
                    Call::Preview(vaultd_proto::Preview::Application {
                        application: check.app.clone(),
                        item,
                        op: check.op,
                        channel: vaultd_proto::Channel::Relayed,
                    }),
                    Completion::Preview(check.app.clone(), item, check.op, self.data.revision),
                ));
            }
            M::Revoke(id) => return Some((Call::RevokeGrant(ById { id }), Completion::Stay)),
            M::Reveal(id) => self.dialog = Some(Dialog::Reveal(inv.target(id)?)),
            M::Use(id) => self.dialog = Some(Dialog::Flow(Flow::new(inv.target(id)?))),
            M::Manage(id) => {
                self.dialog = Some(Dialog::Connection(Connection {
                    id,
                    view: ConnectionView::Manage,
                }))
            }
            _ => match self.dialog.as_mut()? {
                Dialog::Form(f) => match msg {
                    M::Save => return f.submit(),
                    M::Discard if f.discarding => self.dialog = None,
                    M::Resume => f.discarding = false,
                    M::Delete if let Destination::Edit(t) = f.destination => {
                        if let Some(Dialog::Form(draft)) = self.dialog.take() {
                            self.dialog = Some(Dialog::Delete { target: t, draft });
                        }
                    }
                    _ => {}
                },
                Dialog::Delete { target: t, .. } if matches!(msg, M::ConfirmDelete) => {
                    return Some((Call::DeletePersonal(*t), Completion::Close));
                }
                Dialog::Reveal(t) if matches!(msg, M::ConfirmReveal) => {
                    return Some((Call::RevealPersonal(*t), Completion::Reveal(*t)));
                }
                Dialog::Flow(flow) => match (msg, flow.step) {
                    (M::Detect, _) => {
                        return lookup(
                            LookupCall::Listen {
                                exe: flow.exe.clone(),
                            },
                            Completion::Listening,
                        );
                    }
                    (M::Stop, _) => return lookup(LookupCall::Stop, Completion::Stopped),
                    (M::Choose, Step::Listen(Some(id))) => flow.step = Step::Choose(id),
                    (M::Select(id), Step::Choose(obs)) => {
                        flow.target = inv.target(id)?;
                        flow.step = Step::Listen(Some(obs));
                        self.nav.selected = Some(id);
                        self.nav.query.clear();
                        self.nav.filter = false;
                    }
                    (M::Review, Step::Listen(Some(observation))) => {
                        let read =
                            (self.data.status.mode != Mode::System).then_some(Lifetime::Once);
                        flow.step = Step::Review { observation, read };
                    }
                    (
                        M::Back,
                        Step::Choose(id)
                        | Step::Review {
                            observation: id, ..
                        },
                    ) => flow.step = Step::Listen(Some(id)),
                    (M::Connect, Step::Review { observation, read }) => {
                        return lookup(
                            LookupCall::Connect {
                                observation,
                                target: flow.target,
                                read,
                            },
                            Completion::Test(Connection::testing(observation, 0, 0)),
                        );
                    }
                    _ => {}
                },
                Dialog::Connection(c) => {
                    let info = self
                        .data
                        .lookups
                        .connections
                        .iter()
                        .find(|r| r.lookup.id == c.id)?;
                    let test = || Connection::testing(c.id, info.matches, info.releases);
                    match (msg, c.view) {
                        (M::Test, _) => *c = test(),
                        (M::Grant, ConnectionView::Manage) => {
                            c.view = ConnectionView::Grant {
                                target: inv.target(info.item)?,
                                read: Some(Lifetime::Once),
                            }
                        }
                        (
                            M::ConfirmGrant,
                            ConnectionView::Grant {
                                target,
                                read: Some(read),
                            },
                        ) => {
                            return lookup(
                                LookupCall::Grant {
                                    connection: c.id,
                                    target,
                                    read,
                                },
                                Completion::Test(test()),
                            );
                        }
                        (M::Disconnect, ConnectionView::Manage) => {
                            let revoke = removable(&self.data, info).map(|g| g.id);
                            c.view = ConnectionView::Disconnect { revoke };
                        }
                        (M::ConfirmDisconnect, ConnectionView::Disconnect { revoke }) => {
                            return lookup(
                                LookupCall::Disconnect {
                                    connection: c.id,
                                    revoke,
                                },
                                Completion::Close,
                            );
                        }
                        _ => {}
                    }
                }
                _ => {}
            },
        }
        None
    }

    pub fn complete(&mut self, then: Completion, receipt: Receipt, now: Instant) {
        match (then, receipt) {
            (Completion::Preview(app, id, op, version), Receipt::Preview(result)) => {
                if let Some(Dialog::Check(check)) = &mut self.dialog
                    && check.app == app
                    && check.item == Some(id)
                    && check.op == op
                    && self.data.revision == version
                {
                    check.preview = Some((id, op, version, result));
                }
            }
            (Completion::Close, _) => self.dialog = None,
            (Completion::Create, Receipt::Saved(id)) => {
                let note = matches!(
                    &self.dialog,
                    Some(Dialog::Form(form)) if form.kind == SecretKind::Note
                );
                self.navigate(Section::Secrets, Some(id));
                if !note {
                    self.dialog = self
                        .data
                        .inventory
                        .target(id)
                        .map(|t| Dialog::Flow(Flow::new(t)));
                }
            }
            (Completion::Reveal(target), Receipt::Revealed(value)) => {
                if !matches!(self.dialog, Some(Dialog::Reveal(current)) if current == target) {
                    return;
                }
                self.dialog = Some(Dialog::Visible {
                    target,
                    value,
                    until: now + Duration::from_secs(15),
                })
            }
            (Completion::Test(c), _) => self.dialog = Some(Dialog::Connection(c)),
            (Completion::Listening | Completion::Stopped, _) => {
                if let Some(Dialog::Flow(f)) = &mut self.dialog {
                    f.step = if self.data.lookups.listening.is_some() {
                        Step::Listen(None)
                    } else {
                        Step::App
                    }
                }
            }
            _ => {}
        }
    }

    /// Never silently retarget an existing dialog to the next selected row.
    pub fn reconcile(&mut self) -> Option<&'static str> {
        let inv = &self.data.inventory;
        let current = |target: &PersonalTarget| inv.target(target.id) == Some(*target);
        let invalid = match self.dialog.as_mut()? {
            Dialog::Form(f) => match f.destination {
                Destination::New(id) => {
                    id.is_some_and(|id| !inv.collections.iter().any(|c| c.id == id))
                }
                Destination::Edit(t) => !current(&t),
            },
            Dialog::Delete { target: t, .. }
            | Dialog::Reveal(t)
            | Dialog::Visible { target: t, .. } => !current(t),
            Dialog::Flow(f) => {
                if let Step::Listen(obs) = &mut f.step
                    && obs.is_none()
                {
                    *obs = self.data.lookups.observed.first().map(|q| q.id)
                }
                !current(&f.target)
            }
            Dialog::Access(id) => inv.item(*id).is_none(),
            Dialog::Check(check) => {
                !self.data.applications.contains_key(&check.app)
                    || check
                        .item
                        .is_some_and(|id| inv.item(id).is_none_or(|it| !check.eligible(it)))
            }
            Dialog::Connection(c) => {
                !self
                    .data
                    .lookups
                    .connections
                    .iter()
                    .any(|r| r.lookup.id == c.id)
                    || matches!(c.view, ConnectionView::Grant { target, .. } if !current(&target))
            }
        };
        if invalid {
            self.dialog = None;
            Some("This item or connection changed. Review it again. Unsaved fields were cleared.")
        } else {
            None
        }
    }

    pub fn poll_delay(&self) -> Duration {
        if matches!(
            self.dialog,
            Some(
                Dialog::Flow(Flow {
                    step: Step::Listen(_),
                    ..
                }) | Dialog::Connection(Connection {
                    view: ConnectionView::Test { .. },
                    ..
                })
            )
        ) {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(1800)
        }
    }
}
