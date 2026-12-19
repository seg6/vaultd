//! What a backup holds.
//!
//! The core writes this as CBOR: encrypted for a backup, in the clear into
//! a memory file for a plain export, which the command line then turns
//! into the documented JSON. Nothing here is specific to one installation:
//! no keyslots, no keys, no audit log.

use serde::{Deserialize, Serialize};

use crate::{Attrs, GrantInfo, Id, MetadataMode, Policy, Protection, Secret};

/// Version 2 preserves owner and creator. A version 1 reader must refuse
/// these contents because it would restore private keys as shared items.
pub const BACKUP_FORMAT: u32 = 2;

#[derive(Debug, Serialize, Deserialize)]
pub struct Backup {
    pub format: u32,
    /// When it was made, seconds since 1970.
    pub created: i64,
    pub collections: Vec<BackupCollection>,
    /// The policy the user set. `None` when the store uses the built-in
    /// rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    /// Standing permissions. Only those that outlive a session are kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<GrantInfo>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupCollection {
    pub id: Id,
    pub label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub protection: Protection,
    pub metadata: MetadataMode,
    pub created: i64,
    pub modified: i64,
    pub items: Vec<BackupItem>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupItem {
    pub id: Id,
    pub label: String,
    pub attrs: Attrs,
    pub secret: Secret,
    pub content_type: String,
    pub created: i64,
    pub modified: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<crate::SubjectMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<crate::SubjectMatch>,
    /// Last secret writer and grant cutoff, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<crate::Written>,
}

/// What an import did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Imported {
    pub collections_added: u64,
    /// Collections the store already had, by id.
    pub collections_kept: u64,
    /// Collections removed because the import left them empty and unnamed.
    pub collections_removed: u64,
    pub items_added: u64,
    /// Items the store already had, by id.
    pub items_kept: u64,
    pub grants_added: u64,
    pub policy_restored: bool,
}

/// What an export wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exported {
    pub collections: u64,
    pub items: u64,
    pub grants: u64,
}
