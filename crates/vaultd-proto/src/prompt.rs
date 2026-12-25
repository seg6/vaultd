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
    /// Whether a security key answers too, or instead of the password.
    #[serde(default, skip_serializing_if = "PromptKey::is_none")]
    pub key: PromptKey,
}

/// What a security key has to do with a prompt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptKey {
    /// Nothing: the password answers.
    #[default]
    None,
    /// The password answers, or a touch of one of the store's keys.
    Offer,
    /// Only a touch answers. The store takes a key for consent.
    Only,
}

impl PromptKey {
    pub fn is_none(&self) -> bool {
        *self == PromptKey::None
    }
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
    /// The program that created the item, named as [`PromptSubject::name`]
    /// names one, when the request is about one item and that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<String>,
    /// The collection is the one the `default` alias points to, where items
    /// usually are.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptSubject {
    pub class: Class,
    /// The program's name: the sandbox's application id for a sandboxed
    /// app, otherwise the file name of the executable (for a script, the
    /// interpreter's). Never a package name.
    pub name: String,
    pub exe: String,
    pub pid: u32,
    /// Nearest ancestors, for subjects such as interpreters whose own name
    /// says little.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestry: Vec<String>,
    /// For an interpreter, the script it was started with, as a path. This
    /// is what the process's arguments claim, which nothing verifies: it
    /// names the script and does not identify it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptAnswer {
    Password {
        password: Secret,
        lifetime: Lifetime,
    },
    /// Answer with a touch of a security key. The core starts asking the
    /// key and says so with [`PromptVerdict::Touch`].
    Key {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        lifetime: Lifetime,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin: Option<Secret>,
    },
    Cancel,
    /// There is nowhere to show the prompt. Said by a prompter that
    /// connected to the core by itself; one the core started says it
    /// with its exit status. The request then waits for a terminal.
    NoDisplay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PromptVerdict {
    /// The answer was accepted; the prompter exits.
    Accepted,
    /// The password was wrong; the user may try again.
    WrongPassword,
    /// Too many wrong passwords; no further answer is taken for this long.
    Throttled {
        seconds: u32,
    },
    /// The request was withdrawn, answered elsewhere or timed out.
    Closed,
    /// No security key is plugged in; the core waits a while for one.
    Insert,
    /// A security key waits for a touch or a fingerprint.
    Touch,
    Choices(crate::token::KeyChoices),
    Using(crate::token::KeyKind),
    /// The password opened the store, and what is asked takes a touch of
    /// a security key: the prompt asks for one now.
    NeedsKey,
    /// The key gave nothing, for this reason; the user may try again,
    /// with a PIN if that is what it wants.
    KeyFailed(crate::token::TokenError),
}

/// Exit status of a prompter that could not put a window on screen. The core
/// then leaves the request to be answered from a terminal.
pub const EXIT_NO_DISPLAY: u8 = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame;

    /// [`PromptSubject`] as prompters before `script` knew it.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct OldSubject {
        class: Class,
        name: String,
        exe: String,
        pid: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ancestry: Vec<String>,
    }

    fn subject(script: Option<&str>) -> PromptSubject {
        PromptSubject {
            class: Class::Interpreter,
            name: "python3".into(),
            exe: "/usr/bin/python3.13".into(),
            pid: 42,
            ancestry: Vec::new(),
            script: script.map(str::to_owned),
        }
    }

    #[test]
    fn the_new_facts_are_left_out_when_unknown_and_ignored_by_old_prompters() {
        // Without a script the message is what it was.
        let new = frame::encode(&subject(None)).unwrap();
        let old = frame::encode(&OldSubject {
            class: Class::Interpreter,
            name: "python3".into(),
            exe: "/usr/bin/python3.13".into(),
            pid: 42,
            ancestry: Vec::new(),
        })
        .unwrap();
        assert_eq!(*new, *old);
        assert_eq!(frame::decode::<PromptSubject>(&old).unwrap(), subject(None));

        // With one, an old prompter reads the rest as before.
        let new = frame::encode(&subject(Some("/home/u/sync.py"))).unwrap();
        let read: OldSubject = frame::decode(&new).unwrap();
        assert_eq!(read.name, "python3");
        assert_eq!(
            frame::decode::<PromptSubject>(&new).unwrap(),
            subject(Some("/home/u/sync.py"))
        );

        let access = PromptAccess {
            collection: None,
            labels: vec!["mail".into()],
            count: 1,
            ops: Ops::READ,
            locked: false,
            key_use: None,
            creator: Some("git-credential-vaultd".into()),
            default: true,
        };
        let back: PromptAccess = frame::decode(&frame::encode(&access).unwrap()).unwrap();
        assert_eq!(back, access);
        let none = PromptAccess {
            creator: None,
            default: false,
            ..access
        };
        let encoded = frame::encode(&none).unwrap();
        assert!(!encoded.windows(7).any(|bytes| bytes == b"creator"));
        assert!(!encoded.windows(7).any(|bytes| bytes == b"default"));
    }

    /// [`PromptAccess`] as prompters before `creator` and `default` knew it.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct OldAccess {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        collection: Option<String>,
        labels: Vec<String>,
        count: u32,
        ops: Ops,
    }

    #[test]
    fn old_prompters_ignore_the_default_collection_and_new_ones_read_it() {
        let access = PromptAccess {
            collection: Some("Default".into()),
            labels: vec!["mail".into()],
            count: 1,
            ops: Ops::READ,
            locked: false,
            key_use: None,
            creator: None,
            default: true,
        };
        let new = frame::encode(&access).unwrap();
        let old: OldAccess = frame::decode(&new).unwrap();
        assert_eq!(old.collection.as_deref(), Some("Default"));
        assert_eq!(frame::decode::<PromptAccess>(&new).unwrap(), access);
        // What an old core sends reads as not the default collection.
        let from_old = frame::encode(&old).unwrap();
        assert!(!frame::decode::<PromptAccess>(&from_old).unwrap().default);
    }
}
