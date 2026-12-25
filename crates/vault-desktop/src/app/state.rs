use super::*;
use std::collections::BTreeSet;
use vaultd_proto::{
    Attrs, CollectionRef, CreateItem, EditPersonal, Op, Secret, StatusReply,
    application::Application,
};

pub enum Session {
    Waiting,
    Offline,
    Uninitialised,
    Gate(Gate),
    Ready(Box<Workspace>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Password,
    Touch,
    Pin,
}

pub struct Gate {
    pub locked: bool,
    pub system: bool,
    pub can_switch: bool,
    pub(super) attempts: vaultd_proto::token::KeyAttempts,
    pub(super) password_offered: bool,
    pub method: Method,
    pub proof: PasswordField,
    pub focus: bool,
    pub automatic: bool,
    pub picker: Option<vault_prompt::selection::Picker>,
    pub choices: vaultd_proto::token::KeyChoices,
    pub key_kind: vaultd_proto::token::KeyKind,
    pub notice: Option<&'static str>,
}

impl Gate {
    pub(super) fn new(status: &StatusReply, key_present: fn() -> bool) -> Self {
        let can_switch = status.keys > 0 && !status.touch;
        let prefer_key = status.touch || (can_switch && key_present());
        Self {
            locked: status.state == StoreState::Locked,
            system: status.mode == Mode::System,
            can_switch,
            attempts: Default::default(),
            password_offered: !prefer_key,
            method: if prefer_key {
                Method::Touch
            } else {
                Method::Password
            },
            proof: PasswordField::new(),
            focus: true,
            automatic: prefer_key,
            picker: None,
            choices: Default::default(),
            key_kind: vaultd_proto::token::KeyKind::Hardware,
            notice: None,
        }
    }

    pub fn show_switch(&self) -> bool {
        self.can_switch && self.password_offered
    }

    pub fn choose(&mut self, method: Method) {
        self.attempts = Default::default();
        self.proof.clear();
        self.method = method;
        self.focus = true;
        self.automatic = method == Method::Touch;
    }

    pub(super) fn rejected(&mut self, receipt: Receipt) -> String {
        use vaultd_proto::token::TokenError;
        self.automatic = false;
        self.picker = None;
        self.focus = true;
        match receipt {
            Receipt::KeyFailure(error) => {
                if self.can_switch && self.attempts.fallback(&error) {
                    self.choose(Method::Password);
                    self.password_offered = true;
                    return match error {
                        TokenError::NoKey => "Key disconnected. Enter your vault password.".into(),
                        TokenError::NotEnrolled => "This key is not enrolled in this vault.".into(),
                        _ => "Key verification failed. Enter your vault password.".into(),
                    };
                }
                self.method = match error {
                    TokenError::PinRequired
                    | TokenError::PinWrong { .. }
                    | TokenError::UvBlocked => Method::Pin,
                    TokenError::NoMatch | TokenError::NoTouch if self.can_switch => {
                        self.automatic = true;
                        Method::Touch
                    }
                    _ => Method::Touch,
                };
                match error {
                    TokenError::PinRequired => String::new(),
                    TokenError::PinWrong { retries } => {
                        format!("Incorrect PIN. Attempts remaining: {retries}.")
                    }
                    TokenError::NoMatch => "The key could not verify you. Try again.".into(),
                    TokenError::NoTouch => "Touch timed out. Try again when ready.".into(),
                    TokenError::NotEnrolled => "This key is not enrolled in this vault.".into(),
                    TokenError::NoKey => "Insert your security key and try again.".into(),
                    _ => error.to_string(),
                }
            }
            Receipt::Rejected(reason) => reason,
            _ => String::new(),
        }
    }
}

pub struct ApprovalRequest {
    pub gate: Gate,
    pub purpose: DesktopPurpose,
    pub(super) call: Call,
    pub(super) then: Completion,
}

pub struct Workspace {
    pub data: Box<Snapshot>,
    pub nav: Navigation,
    pub approval: Option<Box<ApprovalRequest>>,
    pub input_at: Option<Instant>,
    pub dialog: Option<Dialog>,
}

#[derive(Default)]
pub struct Navigation {
    pub settings: Option<DesktopSettings>,
    pub section: Section,
    pub selected: Option<Id>,
    pub app: Option<Application>,
    pub tab: usize,
    pub filter: bool,
    pub query: String,
}

pub enum Dialog {
    Form(Form),
    Delete {
        target: PersonalTarget,
        draft: Form,
    },
    Reveal(PersonalTarget),
    Visible {
        target: PersonalTarget,
        value: Secret,
        until: Instant,
    },
    Flow(Flow),
    Connection(Connection),
    Access(Id),
    Check(Check),
}

pub struct Check {
    pub app: Application,
    pub preview: Option<(Id, Op, u64, vaultd_proto::AccessPreview)>,
    pub item: Option<Id>,
    pub op: Op,
}

impl Check {
    pub fn eligible(&self, item: &VisibleItem) -> bool {
        self.app.client.is_none() || Application::of(&item.meta).as_ref() == Some(&self.app)
    }

    pub fn result(&self, revision: u64) -> Option<&vaultd_proto::AccessPreview> {
        self.preview.as_ref().and_then(|(id, op, version, result)| {
            (Some(*id) == self.item && self.op == *op && *version == revision).then_some(result)
        })
    }

    pub fn new(data: &Snapshot, app: Application) -> Self {
        let item = data
            .inventory
            .items
            .iter()
            .find(|it| Application::of(&it.meta).as_ref() == Some(&app))
            .map(|it| it.id)
            .or_else(|| {
                data.lookups
                    .connections
                    .iter()
                    .find(|c| app.client.is_none() && c.lookup.subject == app.holder)
                    .map(|c| c.item)
            })
            .or_else(|| {
                data.inventory
                    .items
                    .first()
                    .filter(|_| app.client.is_none())
                    .map(|it| it.id)
            });
        Self {
            app,
            item,
            op: Op::Read,
            preview: None,
        }
    }
}

pub struct Flow {
    pub target: PersonalTarget,
    pub exe: String,
    pub step: Step,
}

#[derive(Clone, Copy)]
pub enum Step {
    App,
    Listen(Option<Id>),
    Choose(Id),
    Review {
        observation: Id,
        read: Option<Lifetime>,
    },
}

impl Flow {
    pub fn new(target: PersonalTarget) -> Self {
        Self {
            target,
            exe: String::new(),
            step: Step::App,
        }
    }
}

pub struct Connection {
    pub id: Id,
    pub view: ConnectionView,
}

#[derive(Clone, Copy)]
pub enum ConnectionView {
    Manage,
    Test {
        matches: u64,
        releases: u64,
    },
    Grant {
        target: PersonalTarget,
        read: Option<Lifetime>,
    },
    Disconnect {
        revoke: Option<Id>,
    },
}

impl Connection {
    pub fn testing(id: Id, matches: u64, releases: u64) -> Self {
        Self {
            id,
            view: ConnectionView::Test { matches, releases },
        }
    }

    pub fn released(&self, snapshot: &Snapshot) -> bool {
        let ConnectionView::Test { releases, .. } = self.view else {
            return false;
        };
        snapshot
            .lookups
            .connections
            .iter()
            .any(|connection| connection.lookup.id == self.id && connection.releases > releases)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    Password,
    Token,
    Note,
    Other,
}

impl SecretKind {
    pub fn detail(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Token => Some(("vaultd:service", "Service (optional)")),
            Self::Password => Some(("vaultd:username", "Username (optional)")),
            _ => None,
        }
    }

    fn value(self) -> PasswordField {
        if self == Self::Note {
            PasswordField::note()
        } else {
            PasswordField::new()
        }
    }
}

pub enum Destination {
    New(Option<Id>),
    Edit(PersonalTarget),
}

pub struct Form {
    pub destination: Destination,
    pub kind: SecretKind,
    pub label: String,
    pub detail: String,
    pub secret: PasswordField,
    pub keep: BTreeSet<Id>,
    pub discarding: bool,
}

impl Form {
    pub fn new(inv: &Inventory) -> Self {
        let col = inv
            .collections
            .iter()
            .find(|c| c.aliases.iter().any(|a| a == "default"))
            .or_else(|| inv.collections.first())
            .map(|c| c.id);
        Self {
            destination: Destination::New(col),
            kind: SecretKind::Token,
            label: String::new(),
            detail: String::new(),
            secret: PasswordField::new(),
            keep: BTreeSet::new(),
            discarding: false,
        }
    }

    pub fn edit(inv: &Inventory, target: PersonalTarget) -> Option<Self> {
        let meta = &inv.item(target.id)?.meta;
        let kind = match meta.attrs.get("vaultd:kind").map(String::as_str) {
            Some("password") => SecretKind::Password,
            Some("token") => SecretKind::Token,
            Some("note") => SecretKind::Note,
            _ => SecretKind::Other,
        };
        let detail = kind
            .detail()
            .and_then(|(k, _)| meta.attrs.get(k))
            .cloned()
            .unwrap_or_default();
        Some(Self {
            destination: Destination::Edit(target),
            kind,
            label: meta.label.clone(),
            detail,
            secret: kind.value(),
            keep: BTreeSet::new(),
            discarding: false,
        })
    }

    pub fn change_kind(&mut self, kind: SecretKind) {
        if self.kind == kind {
            return;
        }
        self.kind = kind;
        self.detail.clear();
        self.secret = kind.value();
    }

    pub fn dirty(&self, inv: &Inventory) -> bool {
        if !self.secret.is_empty() {
            return true;
        }
        match self.destination {
            Destination::New(_) => !self.label.is_empty() || !self.detail.is_empty(),
            Destination::Edit(t) => Self::edit(inv, t)
                .is_some_and(|old| self.label != old.label || self.detail != old.detail),
        }
    }

    pub fn ready(&self) -> bool {
        !self.label.trim().is_empty()
            && !self.secret.filtered()
            && match self.destination {
                Destination::New(col) => col.is_some() && !self.secret.is_empty(),
                Destination::Edit(_) => true,
            }
    }

    pub fn submit(&mut self) -> Option<(Call, Completion)> {
        if !self.ready() || self.discarding {
            return None;
        }
        match self.destination {
            Destination::New(col) => {
                let kind = match self.kind {
                    SecretKind::Token => "token",
                    SecretKind::Password => "password",
                    SecretKind::Note => "note",
                    SecretKind::Other => return None,
                };
                let mut attrs = Attrs::from([
                    ("vaultd:kind".into(), kind.into()),
                    ("vaultd:personal".into(), Id::random().to_string()),
                ]);
                if let Some((key, _)) = self.kind.detail()
                    && !self.detail.is_empty()
                {
                    attrs.insert(key.into(), self.detail.clone());
                }
                Some((
                    Call::CreatePersonal(CreateItem {
                        label: self.label.trim().into(),
                        collection: CollectionRef::Id(col?),
                        attrs,
                        secret: self.secret.take(),
                        content_type: "text/plain".into(),
                        replace: false,
                    }),
                    Completion::Create,
                ))
            }
            Destination::Edit(target) => {
                let replace = !self.secret.is_empty();
                let edit = EditPersonal {
                    target,
                    label: self.label.trim().into(),
                    detail: self.kind.detail().map(|_| self.detail.clone()),
                    value: replace.then(|| self.secret.take()),
                    keep: if replace {
                        self.keep.iter().copied().collect()
                    } else {
                        vec![]
                    },
                };
                Some((Call::EditPersonal(edit), Completion::Close))
            }
        }
    }
}
