//! Messages exchanged with the core.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::backup::{Exported, Imported};

use crate::{Id, Secret};

/// Attribute name to value, as Secret Service clients use to find items.
pub type Attrs = BTreeMap<String, String>;

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub call: Call,
}

/// A request as the core reads it: [`Request`] and what the session front
/// end may add to it.
#[derive(Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub id: u64,
    /// The app id of a Flatpak or snap app that xdg-desktop-portal relays
    /// this request for. The portal claims it, and only the front end
    /// installed with vaultd may pass it on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_app: Option<String>,
    /// Bus ownership observed by the front end, for attribution only.
    #[serde(default)]
    pub portal_owner: bool,
    #[serde(flatten)]
    pub call: Call,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Outcome {
    #[serde(rename = "ok")]
    Ok(Reply),
    #[serde(rename = "err")]
    Err(ErrorBody),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "method", content = "params")]
pub enum Call {
    Desktop(DesktopCall),
    Hello(Hello),
    Confirm(Confirm),
    Status,
    Whoami,
    Preview(Preview),
    Revision,
    AuditPage(AuditQuery),
    Init(Init),
    Unlock(Unlock),
    Lock,
    /// Lock, and say why. Sent by the session front end.
    LockWith(LockWith),
    Authenticate(Authenticate),
    SetPassword(SetPassword),
    /// Replaces the recovery code. The one before stops opening the store.
    NewRecoveryCode,
    ListCollections,
    CreateCollection(CreateCollection),
    DeleteCollection(ById),
    SetAlias(SetAlias),
    Search(Search),
    Inventory(InventoryQuery),
    ReplaceRegistry(CreateItem),
    UpdateIfCurrent {
        update: UpdateItem,
        revision: u64,
    },
    DeleteIfCurrent(ItemRevision),
    WalletEntries(Search),
    Lookup(LookupCall),
    CreatePersonal(CreateItem),
    EditPersonal(EditPersonal),
    DeletePersonal(PersonalTarget),
    RevealPersonal(PersonalTarget),
    ListItems(ListItems),
    GetItem(ById),
    CreateItem(CreateItem),
    UpdateItem(UpdateItem),
    DeleteItem(ById),
    RequestAccess(RequestAccess),
    GetSecret(ById),
    GetSecretFor(GetSecretFor),
    ListGrants,
    RevokeGrant(ById),
    AddGrant(AddGrant),
    ReviewGrant {
        exe: String,
    },
    GrantIfCurrent {
        grant: AddGrant,
        revision: u64,
        subject: SubjectMatch,
        assign: bool,
    },
    ApproveUpdate(ApproveUpdate),
    GetPolicy,
    SetPolicy(SetPolicy),
    AuditTail(AuditTail),
    AuditVerify,
    Subscribe,
    StartConsent(StartConsent),
    GetConsent(ById),
    CancelConsent(ById),
    ListConsents,
    AnswerConsent(AnswerConsent),
    ShowConsent,
    Check,
    Export(Export),
    Import(Import),
    SshGenerate(SshGenerate),
    SshList,
    KeyAdd(KeyAdd),
    /// A separate method makes an older daemon reject rather than ignore a selector.
    KeyAddOn {
        device: String,
        add: KeyAdd,
    },
    KeyDevices,
    KeyChoices,
    BeginKey(Id),
    BeginPolkit,
    /// Register the installed prompt before it hides its executable.
    PreparePolkit(Id),
    /// On a fresh connection from the same process, after the PAM cue.
    PolkitTicket(Id),
    ControlKey {
        ticket: Id,
        device: Option<String>,
    },
    AuthenticateKeyOn {
        device: String,
        auth: AuthenticateKey,
    },
    KeyList,
    KeyRemove(ById),
    /// Proves the user is here with a touch of a security key: what
    /// [`Call::Authenticate`] does with the password.
    AuthenticateKey(AuthenticateKey),
    /// Checks whether the store has an enrolled security key and a FIDO2 key
    /// is plugged in right now.
    KeyPresent,
    /// Verifies a live security key touch (signature + UV + counter) and
    /// unlocks the store with its hmac-secret in one assertion. Fails fast
    /// when no key is plugged in.
    KeyAuth,
    /// Verify a PAM assertion without unlocking or authorizing a vault session.
    KeyVerify,
    SetKeyConsent(SetKeyConsent),
}

impl Call {
    /// Method name as it appears on the wire and in the audit log.
    pub fn name(&self) -> &'static str {
        match self {
            Call::Desktop(_) => "Desktop",
            Call::Check => "Check",
            Call::Export(_) => "Export",
            Call::Import(_) => "Import",
            Call::SshGenerate(_) => "SshGenerate",
            Call::SshList => "SshList",
            Call::KeyAdd(_) | Call::KeyAddOn { .. } => "KeyAdd",
            Call::BeginPolkit => "BeginPolkit",
            Call::PreparePolkit(_) => "PreparePolkit",
            Call::PolkitTicket(_) => "PolkitTicket",
            Call::BeginKey(_) => "BeginKey",
            Call::ControlKey { .. } => "ControlKey",
            Call::KeyChoices => "KeyChoices",
            Call::KeyDevices => "KeyDevices",
            Call::AuthenticateKeyOn { .. } => "AuthenticateKey",
            Call::KeyList => "KeyList",
            Call::KeyRemove(_) => "KeyRemove",
            Call::AuthenticateKey(_) => "AuthenticateKey",
            Call::KeyPresent => "KeyPresent",
            Call::KeyAuth => "KeyAuth",
            Call::KeyVerify => "KeyVerify",
            Call::SetKeyConsent(_) => "SetKeyConsent",
            Call::Hello(_) => "Hello",
            Call::Confirm(_) => "Confirm",
            Call::Status => "Status",
            Call::Preview(_) => "Preview",
            Call::Revision => "Revision",
            Call::AuditPage(_) => "AuditPage",
            Call::Whoami => "Whoami",
            Call::Init(_) => "Init",
            Call::Unlock(_) => "Unlock",
            Call::Lock => "Lock",
            Call::LockWith(_) => "LockWith",
            Call::Authenticate(_) => "Authenticate",
            Call::SetPassword(_) => "SetPassword",
            Call::NewRecoveryCode => "NewRecoveryCode",
            Call::ListCollections => "ListCollections",
            Call::CreateCollection(_) => "CreateCollection",
            Call::DeleteCollection(_) => "DeleteCollection",
            Call::SetAlias(_) => "SetAlias",
            Call::Search(_) => "Search",
            Call::Inventory(_) => "Inventory",
            Call::ReplaceRegistry(_) => "ReplaceRegistry",
            Call::UpdateIfCurrent { .. } => "UpdateIfCurrent",
            Call::DeleteIfCurrent(_) => "DeleteIfCurrent",
            Call::WalletEntries(_) => "WalletEntries",
            Call::Lookup(_) => "Lookup",
            Call::CreatePersonal(_) => "CreatePersonal",
            Call::EditPersonal(_) => "EditPersonal",
            Call::DeletePersonal(_) => "DeletePersonal",
            Call::RevealPersonal(_) => "RevealPersonal",
            Call::ListItems(_) => "ListItems",
            Call::GetItem(_) => "GetItem",
            Call::CreateItem(_) => "CreateItem",
            Call::UpdateItem(_) => "UpdateItem",
            Call::DeleteItem(_) => "DeleteItem",
            Call::RequestAccess(_) => "RequestAccess",
            Call::GetSecret(_) | Call::GetSecretFor(_) => "GetSecret",
            Call::ListGrants => "ListGrants",
            Call::RevokeGrant(_) => "RevokeGrant",
            Call::AddGrant(_) => "AddGrant",
            Call::ReviewGrant { .. } => "ReviewGrant",
            Call::GrantIfCurrent { .. } => "GrantIfCurrent",
            Call::ApproveUpdate(_) => "ApproveUpdate",
            Call::GetPolicy => "GetPolicy",
            Call::SetPolicy(_) => "SetPolicy",
            Call::AuditTail(_) => "AuditTail",
            Call::AuditVerify => "AuditVerify",
            Call::Subscribe => "Subscribe",
            Call::StartConsent(_) => "StartConsent",
            Call::GetConsent(_) => "GetConsent",
            Call::CancelConsent(_) => "CancelConsent",
            Call::ListConsents => "ListConsents",
            Call::AnswerConsent(_) => "AnswerConsent",
            Call::ShowConsent => "ShowConsent",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub enum Reply {
    Desktop(Option<DesktopStatus>),
    Done,
    Hello(HelloReply),
    Status(StatusReply),
    Whoami(SubjectSummary),
    Preview(AccessPreview),
    Revision(u64),
    AuditPage(AuditPage),
    Init(InitReply),
    /// The new recovery code, as [`InitReply::recovery_code`]: shown once.
    RecoveryCode(String),
    Collections(Vec<CollectionInfo>),
    Collection(CollectionInfo),
    Items(Vec<ItemRef>),
    Inventory(InventoryPage),
    InventoryChanged,
    Lookups(LookupStatus),
    Item(ItemRef),
    Access(AccessReply),
    Secret(SecretReply),
    Grants(Vec<GrantInfo>),
    Grant(GrantInfo),
    GrantSubject(SubjectMatch),
    Policy(Policy),
    Audit(Vec<AuditEntry>),
    AuditVerify(AuditVerifyReply),
    Consent(ConsentInfo),
    Consents(Vec<ConsentInfo>),
    Check(CheckReply),
    Exported(Exported),
    Imported(Imported),
    SshKey(SshKeyInfo),
    SshKeys(Vec<SshKeyInfo>),
    Key(KeyInfo),
    Keys(KeysReply),
    PolkitTicket(Option<Id>),
    KeyChoices(crate::token::KeyChoices),
    KeyDevices(Vec<crate::token::DeviceInfo>),
}

// Replies may contain recovery codes, tokens and private metadata.
// Diagnostics need only the variant, even when a peer answers out of order.
impl std::fmt::Debug for Reply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Done => "Done",
            Self::Hello(_) => "Hello",
            Self::Status(_) => "Status",
            Self::Preview(_) => "Preview",
            Self::Revision(_) => "Revision",
            Self::AuditPage(_) => "AuditPage",
            Self::Whoami(_) => "Whoami",
            Self::Init(_) => "Init",
            Self::RecoveryCode(_) => "RecoveryCode",
            Self::Collections(_) => "Collections",
            Self::Collection(_) => "Collection",
            Self::Items(_) => "Items",
            Self::Inventory(_) => "Inventory",
            Self::InventoryChanged => "InventoryChanged",
            Self::Lookups(_) => "Lookups",
            Self::Item(_) => "Item",
            Self::Access(_) => "Access",
            Self::Secret(_) => "Secret",
            Self::Grants(_) => "Grants",
            Self::Grant(_) => "Grant",
            Self::GrantSubject(_) => "GrantSubject",
            Self::Policy(_) => "Policy",
            Self::Audit(_) => "Audit",
            Self::AuditVerify(_) => "AuditVerify",
            Self::Consent(_) => "Consent",
            Self::Consents(_) => "Consents",
            Self::Check(_) => "Check",
            Self::Exported(_) => "Exported",
            Self::Imported(_) => "Imported",
            Self::SshKey(_) => "SshKey",
            Self::SshKeys(_) => "SshKeys",
            Self::Key(_) => "Key",
            Self::Keys(_) => "Keys",
            Self::PolkitTicket(_) => "PolkitTicket",
            Self::KeyChoices(_) => "KeyChoices",
            Self::KeyDevices(_) => "KeyDevices",
            Self::Desktop(_) => "Desktop",
        })
    }
}

/// Something the core tells a connection without being asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A consent request made on this connection reached an outcome.
    ConsentCompleted(ConsentInfo),
    // The rest go to connections that sent `Subscribe`.
    Locked,
    Unlocked,
    ItemCreated(ItemEvent),
    ItemChanged(ItemEvent),
    ItemDeleted(ItemEvent),
    CollectionCreated(ById),
    CollectionChanged(ById),
    CollectionDeleted(ById),
    /// A request is waiting for a prompt, and this core starts none: it
    /// runs as a user who cannot reach the display. Whoever can, the
    /// session's front end, starts the prompt, which then sends
    /// `ShowConsent`.
    PromptWanted,
    /// Something to tell the user now: a record a rule marked with
    /// `notify`, or a program reading many secrets in a short time. The
    /// session's front end shows it on the desktop.
    Alert(Box<Alert>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub record: AuditRecord,
    /// Labels of the record's items and collection, while the store is
    /// unlocked.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<Id, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemEvent {
    pub id: Id,
    pub collection: Id,
}

/// An event on the wire. It has no `id`, which tells it from a response.
#[derive(Debug, Serialize, Deserialize)]
pub struct EventFrame {
    pub event: Event,
}

/// Any frame the core sends: a response or an event.
#[derive(Debug, Deserialize)]
pub struct Incoming {
    #[serde(default)]
    pub id: Option<u64>,
    #[serde(default)]
    pub ok: Option<Reply>,
    #[serde(default)]
    pub err: Option<ErrorBody>,
    #[serde(default)]
    pub event: Option<Event>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Locked,
    NeedsConsent,
    Denied,
    NotFound,
    Exists,
    Invalid,
    RateLimited,
    Unsupported,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
#[error("{code:?}: {msg}")]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub msg: String,
    /// For `needs_consent`: the consent level that would satisfy the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    /// For `needs_consent` on a request about one item: that item. A
    /// request that replaces an item by its attributes learns here which
    /// item to ask for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<Id>,
    /// Why a security key gave nothing, when that is why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<crate::token::TokenError>,
}

impl ErrorBody {
    pub fn new(code: ErrorCode, msg: impl Into<String>) -> Self {
        ErrorBody {
            code,
            msg: msg.into(),
            level: None,
            item: None,
            token: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    /// The peer is the requester.
    Direct,
    /// The peer forwards requests and attaches the requester's pidfd.
    Relayed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    User,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StoreState {
    Uninitialised,
    Locked,
    Unlocked,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Hello {
    pub version: u32,
    pub channel: Channel,
    /// Free-form client name, for logs only.
    pub client: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HelloReply {
    #[serde(default)]
    pub admin: bool,
    pub version: u32,
    pub mode: Mode,
    pub state: StoreState,
    /// What the client sends back in [`Confirm`], its next request.
    #[serde(default)]
    pub token: String,
}

/// The second request on a connection: the value the core's greeting
/// carried. Only a program that read the greeting can write it, which is
/// how the core knows what program its requests come from. A process
/// that wrote its requests ahead and then became another program could
/// not have written this one.
#[derive(Debug, Serialize, Deserialize)]
pub struct Confirm {
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StatusReply {
    pub state: StoreState,
    pub mode: Mode,
    pub collections: u64,
    pub items: u64,
    /// Whether this connection holds a fresh password authentication.
    pub authenticated: bool,
    /// Remaining lifetime at status sampling time, never extended by polling.
    pub verification_ms: u64,
    /// Security keys that unlock the store.
    #[serde(default)]
    pub keys: u32,
    /// Whether consent takes a security key instead of the password.
    /// Known only while the store is unlocked.
    #[serde(default)]
    pub touch: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Init {
    pub password: Secret,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InitReply {
    /// Shown once. Unlocks the store if the password is lost.
    pub recovery_code: String,
    pub default_collection: Id,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum Credential {
    Password(Secret),
    Recovery(Secret),
    /// A touch of one of the store's security keys.
    Key(KeyPin),
}

/// The PIN a security key without a fingerprint reader wants. Most keys
/// ask for it; leave it out to learn whether this one does.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct KeyPin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Secret>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Unlock {
    pub credential: Credential,
}

/// Why the session front end locks the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LockReason {
    SystemSleep,
    Logout,
    Exit,
}

impl LockReason {
    /// The tag the audit log shows.
    pub fn tag(self) -> &'static str {
        match self {
            LockReason::SystemSleep => "system sleep",
            LockReason::Logout => "logout",
            LockReason::Exit => "exit",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LockWith {
    pub reason: LockReason,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Authenticate {
    pub password: Secret,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SetPassword {
    pub password: Secret,
}

/// Writes everything the store holds into the regular file whose
/// descriptor comes with the request. Needs the password presented on this
/// connection a moment ago, and the direct channel.
#[derive(Debug, Serialize, Deserialize)]
pub struct Export {
    /// What the backup is encrypted under. Without one the contents are
    /// written in the clear, as CBOR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Secret>,
}

/// Reads a backup from the regular file whose descriptor comes with the
/// request and adds what the store does not have. Same conditions as
/// [`Export`].
#[derive(Debug, Serialize, Deserialize)]
pub struct Import {
    /// What the backup is encrypted under. Without one the file holds the
    /// contents in the clear, as [`Export`] writes them without one: this
    /// is how items read from another keyring arrive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Secret>,
    /// Bring back standing permissions as well.
    pub grants: bool,
}

/// What `Check` found. It reads every row and changes none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReply {
    pub ok: bool,
    /// The format of the store on disk.
    pub format: u32,
    pub collections: u64,
    pub items: u64,
    pub grants: u64,
    pub audit_records: u64,
    /// One line for each thing that is wrong. Empty when `ok`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ById {
    pub id: Id,
}

/// A secret that is read to be handed to a command the caller is about
/// to start. The command is what the caller says it is: it goes into the
/// log beside the caller's own name, which the kernel gave.
#[derive(Debug, Serialize, Deserialize)]
pub struct GetSecretFor {
    pub id: Id,
    pub command: String,
}

/// How much a caller without a grant may learn about a collection's items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MetadataMode {
    /// Items can be found by exact attributes; labels and attributes stay hidden.
    Private,
    /// Labels and attributes are readable by every caller.
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    /// The collection key is wrapped under the master key and opens at unlock.
    Login,
    /// The collection key needs its own hardware gesture.
    Gesture,
}

/// A collection named by id or by alias (`default`, ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CollectionRef {
    Id(Id),
    Alias(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateCollection {
    pub label: String,
    pub metadata: MetadataMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionInfo {
    pub id: Id,
    /// Absent while the store is locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub metadata: MetadataMode,
    pub protection: Protection,
    pub locked: bool,
    pub aliases: Vec<String>,
    pub items: u64,
    /// Seconds since the epoch; zero while the store is locked.
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub modified: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SetAlias {
    pub name: String,
    /// `None` removes the alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<Id>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Search {
    /// An item matches when it carries every one of these attributes.
    pub attrs: Attrs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<CollectionRef>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListItems {
    pub collection: CollectionRef,
}

/// What the calling subject may do with an item right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    Granted,
    Ask,
    Denied,
    Locked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemRef {
    pub id: Id,
    pub collection: Id,
    pub access: Access,
    /// For conditional operations. The core checks permissions again at mutation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    /// Withheld in private collections until the caller holds a grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Box<ItemMeta>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemMeta {
    /// Original portal ID observed from the recognized broker. Never authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal: Option<String>,
    pub label: String,
    pub attrs: Attrs,
    pub content_type: String,
    pub created: i64,
    pub modified: i64,
    /// Application responsible for this item. Absent for user-managed
    /// credentials and unassigned imports. Ownership grants no operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<SubjectMatch>,
    /// Original creator, independent of subsequent assignments and writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<SubjectMatch>,
    /// Last secret writer and the grant cutoff for that version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<Written>,
}

/// The program that last put a secret into an item, and when.
///
/// A permission to read is good for the secret that was there when it was
/// given. Once another program has put its own in, permissions given
/// before that no longer read the item without asking: only the program
/// that wrote it does, and whoever is given permission after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Written {
    pub by: SubjectMatch,
    /// The number of the last grant the store had given when the item
    /// became this program's (see [`GrantInfo::seq`]): grants up to it
    /// were given for another program's secret. 0 where the item was this
    /// program's before items noted whose they are, which is before
    /// every grant.
    pub at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateItem {
    pub collection: CollectionRef,
    pub label: String,
    pub attrs: Attrs,
    pub secret: Secret,
    pub content_type: String,
    /// Overwrite an item with exactly these attributes instead of adding one.
    pub replace: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateItem {
    pub id: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<Attrs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Op {
    Read,
    Write,
    Delete,
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Op::Read => "read",
            Op::Write => "write",
            Op::Delete => "delete",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Ops {
    pub read: bool,
    pub write: bool,
    pub delete: bool,
}

impl Ops {
    pub const ALL: Ops = Ops {
        read: true,
        write: true,
        delete: true,
    };

    pub const READ: Ops = Ops {
        read: true,
        write: false,
        delete: false,
    };

    pub fn allows(&self, op: Op) -> bool {
        match op {
            Op::Read => self.read,
            Op::Write => self.write,
            Op::Delete => self.delete,
        }
    }

    pub fn list(&self) -> Vec<Op> {
        [Op::Read, Op::Write, Op::Delete]
            .into_iter()
            .filter(|op| self.allows(*op))
            .collect()
    }
}

/// How long a grant lasts. Ordered from shortest to longest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Lifetime {
    /// Consumed by the next read from the same process.
    Once,
    /// Until the process exits.
    Process,
    /// Until the store locks.
    Session,
    /// Until revoked.
    Persistent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    Password,
    Touch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestAccess {
    pub items: Vec<Id>,
    pub ops: Ops,
    /// Longest lifetime wanted. Policy may shorten it.
    pub lifetime: Lifetime,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccessReply {
    pub granted: Vec<Id>,
    /// Lifetime actually given.
    pub lifetime: Lifetime,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SecretReply {
    pub secret: Secret,
    pub content_type: String,
}

/// Content type of an item that is an SSH key. The core signs with such a
/// key for a program that may read the item, and gives its secret to
/// nobody: reading it is using it.
pub const SSH_KEY_TYPE: &str = "application/vnd.vaultd.ssh-key";
/// The attribute every such item has, to be found by.
pub const SSH_KEY_ATTR: (&str, &str) = ("vaultd:type", "ssh-key");
/// The attribute that holds the public key, in base64 as `ssh-keygen`
/// prints it.
pub const SSH_PUBLIC_ATTR: &str = "public";
/// Alias of the collection keys are put in.
pub const SSH_COLLECTION: &str = "ssh";

/// Makes a new key in the core. Its private half never leaves.
#[derive(Debug, Serialize, Deserialize)]
pub struct SshGenerate {
    pub label: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeyAdd {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Secret>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AuthenticateKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Secret>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SetKeyConsent {
    /// Whether consent takes a touch of a security key, and the password
    /// only unlocks.
    pub touch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    #[serde(default)]
    pub kind: crate::token::KeyKind,
    pub id: Id,
    pub label: String,
    /// What the key called itself when it was added.
    pub product: String,
    /// The model, as its maker's identifier, in hex.
    pub aaguid: String,
    /// Unix seconds.
    pub added: i64,
    /// Unix seconds, if it was used after being added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeysReply {
    pub keys: Vec<KeyInfo>,
    /// Whether consent takes a touch of one of them.
    pub touch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyInfo {
    pub id: Id,
    pub label: String,
    /// The kind of key, as SSH names it: `ssh-ed25519`.
    pub algorithm: String,
    /// The public key as a line of `authorized_keys` without a comment.
    pub public: String,
    /// `SHA256:` and the digest of the public key, as `ssh-add -l` shows it.
    pub fingerprint: String,
    /// Whether the caller may use it without being asked.
    pub access: Access,
}

/// What a signature a program asks for is for, as far as the request for
/// it says. The program wrote the request, so this is its word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyUse {
    /// Logging in over SSH as this user of the other machine.
    Login { user: String },
    /// A signature over a file or a message, in a namespace such as `git`.
    Signature { namespace: String },
    /// Something the core does not recognise.
    Other,
}

/// Asks the user. The reply comes at once; the outcome follows as an
/// [`Event::ConsentCompleted`] on the same connection unless the reply
/// already carries it.
#[derive(Debug, Serialize, Deserialize)]
pub struct StartConsent {
    pub what: ConsentWhat,
    /// Where the requester's session shows windows: display variables such
    /// as `WAYLAND_DISPLAY`. The core may have been started before the
    /// session existed and then has none of its own. Unknown names are
    /// dropped.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub display: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentWhat {
    /// Open the store.
    Unlock,
    /// Grants for the calling subject on these items.
    Access(RequestAccess),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentState {
    Pending,
    /// The user agreed, or nothing needed asking.
    Granted,
    /// The user declined, did not answer in time, or the request was
    /// withdrawn.
    Dismissed,
    /// Policy refuses the request; asking again will not help.
    Denied,
}

/// Why a consent request ended without the access it asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentClose {
    /// Declined at the prompt or from a terminal, or refused by policy.
    Denied,
    /// Nobody answered in time.
    TimedOut,
    /// The program that asked went away or withdrew.
    RequesterExited,
    /// The request no longer applies, as when the store was locked.
    Withdrawn,
    /// The prompt could not be shown.
    PrompterFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentInfo {
    /// Proof required for a pending access request, once policy is available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<Level>,
    pub id: Id,
    pub state: ConsentState,
    /// The request is for unlocking the store, not for items.
    pub unlock: bool,
    pub subject: Box<SubjectSummary>,
    /// Name of the forwarding service, for a relayed request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayer: Option<String>,
    /// How many items were asked for.
    pub items: u32,
    /// The items asked for. Empty for an unlock, and when the asker may
    /// not see them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub item_ids: Vec<Id>,
    pub ops: Ops,
    /// Lifetimes the user may choose from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifetimes: Vec<Lifetime>,
    /// Items the subject may now use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted: Vec<Id>,
    /// Lifetime of the grants given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime: Option<Lifetime>,
    /// Seconds since the request was made.
    pub age: u32,
    /// The request is to sign with a key, and this is what for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<KeyUse>,
    /// Set once the request has ended without being granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<ConsentClose>,
}

/// Answers a pending request from a terminal.
#[derive(Debug, Serialize, Deserialize)]
pub struct AnswerConsent {
    pub id: Id,
    /// The store password. `None`, without `key`, declines the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    /// Answer with a touch of a security key instead, giving its PIN if
    /// it wants one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeyPin>,
    /// Defaults to the shortest lifetime on offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime: Option<Lifetime>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SubjectMatch {
    /// A file installed by a package, wherever its contents change to.
    Package { name: String, exe: String },
    /// One exact build of an executable.
    Digest { sha256: String, exe: String },
    /// An application inside a sandbox.
    Sandbox { engine: String, app_id: String },
    /// One running process.
    Instance(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObjectMatch {
    Item(Id),
    Collection(Id),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    /// The subject created the item.
    Creator,
    /// The user approved a request.
    Consent,
    /// Assigned through an administrative command.
    Admin,
}

/// Move one private key between reviewed builds at the same path.
/// The daemon independently resolves the executable before committing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveUpdate {
    pub item: Id,
    pub previous: SubjectMatch,
    pub sha256: String,
}

/// Gives the program in an executable file a standing permission, without
/// it having asked. Needs the password presented a moment ago on the direct
/// channel: this is the user deciding ahead of time.
#[derive(Debug, Serialize, Deserialize)]
pub struct AddGrant {
    /// Path of the executable, as a process running it would show it.
    pub exe: String,
    pub object: ObjectMatch,
    pub ops: Ops,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantInfo {
    pub id: Id,
    pub subject: SubjectMatch,
    pub object: ObjectMatch,
    pub ops: Ops,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    pub lifetime: Lifetime,
    pub origin: Origin,
    pub created: i64,
    pub last_used: i64,
    pub uses: u64,
    /// Grants are numbered from 2 in the order the store gave them, which
    /// says whether one was given before or after an item changed hands
    /// ([`Written::at`]). 1 for a grant a store of format 1 gave.
    #[serde(default = "before_grants_were_numbered")]
    pub seq: u64,
}

impl GrantInfo {
    /// Scope and writer cutoff only. Identity, policy, key ownership and
    /// freshness still have to be evaluated by the core on each operation.
    pub fn covers(&self, id: Id, collection: Id, written: Option<&Written>, op: Op) -> bool {
        self.ops.allows(op)
            && (self.object == ObjectMatch::Item(id)
                || self.object == ObjectMatch::Collection(collection))
            && written.is_none_or(|w| w.by == self.subject || self.seq > w.at)
    }
}

fn before_grants_were_numbered() -> u64 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    Package,
    System,
    Sandboxed,
    UserBinary,
    Interpreter,
    Opaque,
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Class::Package => "package",
            Class::System => "system",
            Class::Sandboxed => "sandboxed",
            Class::UserBinary => "user-binary",
            Class::Interpreter => "interpreter",
            Class::Opaque => "opaque",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Allow,
    Ask,
    /// Ask every time. Standing permission does not count, the creator's
    /// included: each use is allowed by an answer to a prompt and by
    /// nothing else.
    AskAlways,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(rename = "rule", default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
}

/// One policy rule. An absent match key matches everything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "SubjectRule::is_empty")]
    pub subject: SubjectRule,
    #[serde(default, skip_serializing_if = "ObjectRule::is_empty")]
    pub object: ObjectRule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<Vec<Op>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<Vec<Channel>>,
    pub action: Action,
    /// Consent level for `ask`. Defaults to `password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    /// Longest grant an approval may create. Defaults to `once`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lifetime: Option<Lifetime>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notify: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<Vec<Class>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<Vec<String>>,
    /// Glob over the executable path; `*` and `?` are supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<Vec<String>>,
}

impl SubjectRule {
    pub fn is_empty(&self) -> bool {
        *self == SubjectRule::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRule {
    /// Collection ids (hex) or aliases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<Vec<String>>,
}

impl ObjectRule {
    pub fn is_empty(&self) -> bool {
        *self == ObjectRule::default()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SetPolicy {
    pub policy: Policy,
}

impl SubjectSummary {
    /// Exact attribution for display only. In particular, legacy summaries
    /// without an engine cannot establish a specific sandbox identity.
    pub fn identifies(&self, identity: &SubjectMatch) -> bool {
        match identity {
            SubjectMatch::Instance(i) => self.instance == *i,
            SubjectMatch::Package { name, exe } => {
                self.class == Class::Package
                    && self.package.as_ref() == Some(name)
                    && self.exe == *exe
            }
            SubjectMatch::Digest { exe, sha256 } => {
                matches!(self.class, Class::System | Class::UserBinary)
                    && self.exe == *exe
                    && self.sha256.as_ref() == Some(sha256)
            }
            SubjectMatch::Sandbox { engine, app_id } => {
                self.class == Class::Sandboxed
                    && self.engine.as_ref() == Some(engine)
                    && self.app_id.as_ref() == Some(app_id)
            }
        }
    }
}

/// The core's view of a calling process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectSummary {
    pub class: Class,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub exe: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Older audit records omitted the sandbox engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// pidfs inode: unique for one process instance.
    pub instance: u64,
    pub pid: u32,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Parent chain, nearest first. Display only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestry: Vec<String>,
    /// Reasons the subject was downgraded, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalAttribution {
    pub app_id: String,
    pub service_owner: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Reported client, distinct from the inspected subject even for sandboxes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal: Option<PortalAttribution>,
    pub event: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<Channel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<Op>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Policy asks for the user to be told of it. The journal copy is a
    /// warning then.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: i64,
    pub record: AuditRecord,
    /// Current labels of the record's items, those the caller may see
    /// while the store is unlocked. Never stored with the record.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<Id, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditTail {
    pub count: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditVerifyReply {
    pub ok: bool,
    pub records: u64,
    /// Sequence number of the first record whose chain value does not match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_bad: Option<u64>,
    /// Number of the newest record, or of the last one removed when none
    /// are left. The chain cannot tell that records were cut from its end;
    /// the journal's copy, which carries the same numbers, can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<u64>,
    /// The store the records belong to, as the journal's copy names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
}

mod desktop;
pub use desktop::*;

mod management;
pub use management::*;

/// Evaluate for a new connection or a pending single-operation request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Preview {
    Application {
        application: crate::application::Application,
        item: Id,
        op: Op,
        channel: Channel,
    },
    Request(Id),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionKind {
    Allow,
    Ask,
    Deny,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPreview {
    pub decision: DecisionKind,
    pub reason: String,
    pub grant: Option<Id>,
    pub approval: Option<Level>,
    pub channel: Channel,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditQuery {
    pub after: u64,
    pub through: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditPage {
    pub pruned_through: u64,
    pub through: u64,
    pub entries: Vec<AuditEntry>,
    pub unreadable: Vec<u64>,
    pub next: Option<u64>,
}
