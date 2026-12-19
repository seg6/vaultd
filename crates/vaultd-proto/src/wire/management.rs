//! Operator inventory, personal credential edits and exact lookup connections.

use super::{Attrs, Id, ItemRef, Lifetime, Secret, SubjectMatch};
use serde::{Deserialize, Serialize};

/// Management of application-specific Secret Service searches. Attributes
/// can only come from an observed search on the same connection.
#[derive(Debug, Serialize, Deserialize)]
pub enum LookupCall {
    Listen {
        exe: String,
    },
    Stop,
    Status,
    Connect {
        observation: Id,
        target: PersonalTarget,
        read: Option<Lifetime>,
    },
    Disconnect {
        connection: Id,
        revoke: Option<Id>,
    },
    Grant {
        connection: Id,
        target: PersonalTarget,
        read: Lifetime,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lookup {
    pub id: Id,
    pub subject: SubjectMatch,
    pub collection: Option<Id>,
    pub attrs: Attrs,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub lookup: Lookup,
    pub item: Id,
    /// Counters for the current unlocked session only.
    pub matches: u64,
    pub releases: u64,
    pub last_release: Option<i64>,
    pub conflict: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LookupStatus {
    pub listening: Option<SubjectMatch>,
    pub remaining: u64,
    pub observed: Vec<Lookup>,
    pub connections: Vec<ConnectionInfo>,
}

/// The exact credential reviewed by the user. Checked while holding the
/// core state lock, before any mutation, read or grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRevision {
    pub id: Id,
    pub revision: u64,
}

pub type PersonalTarget = ItemRevision;

/// Replace a personal value and retire previous grants in one transaction.
/// Only explicitly selected read grants can carry forward.
#[derive(Debug, Serialize, Deserialize)]
pub struct EditPersonal {
    pub target: PersonalTarget,
    /// Optional new service (token) or username (password). Empty clears it.
    pub detail: Option<String>,
    pub label: String,
    pub value: Option<Secret>,
    pub keep: Vec<Id>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct InventoryQuery {
    pub after: Option<Id>,
    pub revision: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InventoryPage {
    pub revision: u64,
    pub items: Vec<ItemRef>,
    pub more: bool,
}
