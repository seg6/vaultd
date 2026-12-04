//! Messages between the core and the prompter.
//!
//! The core hands the prompter it starts one end of a socket pair and
//! speaks the same framing as on the main socket. Where the core cannot
//! start one (system mode), the prompter is started in the session and
//! connects to the core's socket; after `ShowConsent` that connection
//! carries the same messages. The exchange is: one [`PromptRequest`], then
//! any number of [`PromptAnswer`] / [`PromptVerdict`] rounds until the core
//! accepts an answer, the user cancels, or the core closes the prompt.
//!
//! The request carries facts, never sentences: the prompter owns every word
//! shown to the user, so the core cannot be talked into displaying text that
//! a requester chose, apart from the labels the user gave their own items.

use serde::{Deserialize, Serialize};

use crate::{Class, KeyUse, Lifetime, Ops, Secret};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptRequest {
    pub what: PromptWhat,
    /// The process the answer will apply to.
    pub subject: PromptSubject,
    /// Name of the service that forwarded the request, when it did not come
    /// from the subject's own connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relayer: Option<String>,
    /// Grant lifetimes the user may pick, shortest first. Empty for an unlock.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifetimes: Vec<Lifetime>,
    /// The lifetime selected when the prompt opens.
    pub lifetime: Lifetime,
    /// Seconds the user has to answer.
    pub timeout: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptWhat {
    /// Open the store.
    Unlock,
    /// Let the subject use items.
    Access(PromptAccess),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptAccess {
    /// Label of the collection holding the items; absent when they span several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    /// Labels of the first few items.
    pub labels: Vec<String>,
    /// How many items the request covers, including those without a label here.
    pub count: u32,
    pub ops: Ops,
    /// The store is locked: the password opens it as well, and until then
    /// the items have no names to show.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub locked: bool,
    /// The items are keys and the request is to sign with them, for this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<KeyUse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptSubject {
    pub class: Class,
    /// Package name, sandbox application id or file name: the best short name
    /// the core could establish.
    pub name: String,
    pub exe: String,
    pub pid: u32,
    /// Nearest ancestors, for subjects such as interpreters whose own name
    /// says little.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestry: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptAnswer {
    Password {
        password: Secret,
        lifetime: Lifetime,
    },
    Cancel,
    /// There is nowhere to show the prompt. Said by a prompter that
    /// connected to the core by itself; one the core started says it
    /// with its exit status. The request then waits for a terminal.
    NoDisplay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptVerdict {
    /// The answer was accepted; the prompter exits.
    Accepted,
    /// The password was wrong; the user may try again.
    WrongPassword,
    /// Too many wrong passwords; no further answer is taken for this long.
    Throttled { seconds: u32 },
    /// The request was withdrawn, answered elsewhere or timed out.
    Closed,
}

/// Exit status of a prompter that could not put a window on screen. The core
/// then leaves the request to be answered from a terminal.
pub const EXIT_NO_DISPLAY: u8 = 3;
