//! Every word the prompter shows.
//!
//! The core sends facts and this module turns them into sentences, so a
//! requester cannot put words of its own choosing in front of the user.

use vaultd_proto::prompt::{PromptAccess, PromptRequest, PromptSubject, PromptWhat};
use vaultd_proto::{Class, Lifetime, Ops};

pub const APP_TITLE: &str = "Vault";
pub const PASSWORD: &str = "Vault password";
pub const CANCEL: &str = "Cancel";
pub const DENY: &str = "Deny";
pub const ALLOW: &str = "Allow";
pub const UNLOCK: &str = "Unlock";
pub const CHECKING: &str = "Checking\u{2026}";
pub const WRONG_PASSWORD: &str = "That password is not right.";
pub const HOW_LONG: &str = "Allow";

pub fn window_title(request: &PromptRequest) -> &'static str {
    match request.what {
        PromptWhat::Unlock => "Unlock the vault",
        PromptWhat::Access(_) => "Allow access to the vault",
    }
}

/// The one sentence that says what is being asked. `name` is the requesting
/// program as the user knows it.
pub fn title(request: &PromptRequest, name: &str) -> String {
    match &request.what {
        PromptWhat::Unlock => "Unlock the vault".to_owned(),
        PromptWhat::Access(access) => {
            let verbs = verbs(access.ops);
            match access.count {
                0 | 1 => format!("{name} wants to {verbs} a secret"),
                n => format!("{name} wants to {verbs} {n} secrets"),
            }
        }
    }
}

/// For an unlock, why the prompt appeared.
pub fn unlock_reason(name: &str) -> String {
    format!("{name} asked for a secret, and the vault is locked.")
}

/// The name used for a subject nothing better is known about.
pub fn fallback_name(subject: &PromptSubject) -> String {
    match subject.class {
        Class::Opaque => "An unidentified process".to_owned(),
        _ => subject.name.clone(),
    }
}

fn verbs(ops: Ops) -> String {
    let mut verbs = Vec::new();
    if ops.read {
        verbs.push("read");
    }
    if ops.write {
        verbs.push("change");
    }
    if ops.delete {
        verbs.push("delete");
    }
    match verbs.as_slice() {
        [] => "use".to_owned(),
        [one] => (*one).to_owned(),
        [first, second] => format!("{first} and {second}"),
        [first, second, third, ..] => format!("{first}, {second} and {third}"),
    }
}

/// The line for items the request covers beyond those named.
pub fn unnamed_items(access: &PromptAccess) -> Option<String> {
    let named = access.labels.len() as u32;
    let rest = access.count.checked_sub(named).filter(|rest| *rest > 0)?;
    Some(match (named, rest) {
        (0, 1) if access.locked => "One secret, hidden while the vault is locked".to_owned(),
        (0, n) if access.locked => format!("{n} secrets, hidden while the vault is locked"),
        (0, 1) => "One secret, name hidden from this program".to_owned(),
        (0, n) => format!("{n} secrets, names hidden from this program"),
        (_, 1) => "and one more".to_owned(),
        (_, n) => format!("and {n} more"),
    })
}

/// What is established about the subject, in a few words.
pub fn provenance(request: &PromptRequest) -> String {
    let subject = &request.subject;
    let mut parts = vec![match subject.class {
        Class::Package => format!("Package {}", subject.name),
        Class::System => "System program outside any package".to_owned(),
        Class::Sandboxed => format!("Sandboxed app {}", subject.name),
        Class::UserBinary => "From your own files".to_owned(),
        Class::Interpreter => "Script runner".to_owned(),
        Class::Opaque => "Not identified".to_owned(),
    }];
    if let Some(parent) = subject.ancestry.first() {
        parts.push(format!("started by {parent}"));
    }
    if let Some(relayer) = &request.relayer {
        parts.push(format!("asked through {relayer}"));
    }
    parts.join(" \u{00b7} ")
}

/// A caution for subjects whose name proves little; `None` when there is none.
pub fn caution(subject: &PromptSubject) -> Option<&'static str> {
    match subject.class {
        Class::Package | Class::System | Class::Sandboxed => None,
        Class::UserBinary => Some(
            "This program was not installed by the system, and anything running as you can \
             replace it. Access ends if the file changes.",
        ),
        Class::Interpreter => Some(
            "A script runner\u{2019}s name says nothing about the script behind it. Access is \
             limited to this one running process.",
        ),
        Class::Opaque => Some(
            "This process could not be identified. Access can only be given for this one \
             request.",
        ),
    }
}

/// How a lifetime is read out and described in full.
pub fn lifetime(lifetime: Lifetime) -> &'static str {
    match lifetime {
        Lifetime::Once => "Allow this time only",
        Lifetime::Process => "Allow until this program exits",
        Lifetime::Session => "Allow until the vault is locked",
        Lifetime::Persistent => "Always allow, until revoked",
    }
}

/// The same choice in the space of a button.
pub fn lifetime_short(lifetime: Lifetime) -> &'static str {
    match lifetime {
        Lifetime::Once => "Once",
        Lifetime::Process => "While it runs",
        Lifetime::Session => "Until locked",
        Lifetime::Persistent => "Always",
    }
}

pub fn throttled(seconds: u64) -> String {
    match seconds {
        0 | 1 => "Too many wrong passwords. Wait a moment.".to_owned(),
        n => format!("Too many wrong passwords. Try again in {n} seconds."),
    }
}

pub fn closes_in(seconds: u64) -> String {
    format!("This request closes in {seconds} s")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(what: PromptWhat, class: Class) -> PromptRequest {
        PromptRequest {
            what,
            subject: PromptSubject {
                class,
                name: "chromium".to_owned(),
                exe: "/usr/lib/chromium/chromium".to_owned(),
                pid: 7,
                ancestry: Vec::new(),
            },
            relayer: None,
            lifetimes: Vec::new(),
            lifetime: Lifetime::Once,
            timeout: 120,
        }
    }

    fn access(labels: &[&str], count: u32, ops: Ops) -> PromptAccess {
        PromptAccess {
            collection: None,
            labels: labels.iter().map(|label| (*label).to_owned()).collect(),
            count,
            ops,
            locked: false,
        }
    }

    #[test]
    fn the_title_says_who_and_how_many() {
        let one = request(
            PromptWhat::Access(access(&["a"], 1, Ops::READ)),
            Class::Package,
        );
        assert_eq!(title(&one, "Chromium"), "Chromium wants to read a secret");
        let many = request(
            PromptWhat::Access(access(&["a"], 4, Ops::ALL)),
            Class::Package,
        );
        assert_eq!(
            title(&many, "Chromium"),
            "Chromium wants to read, change and delete 4 secrets"
        );
        let unlock = request(PromptWhat::Unlock, Class::Package);
        assert_eq!(title(&unlock, "Chromium"), "Unlock the vault");
    }

    #[test]
    fn items_without_a_name_are_counted() {
        assert_eq!(unnamed_items(&access(&["a", "b"], 2, Ops::READ)), None);
        assert_eq!(
            unnamed_items(&access(&["a", "b"], 3, Ops::READ)).as_deref(),
            Some("and one more")
        );
        assert_eq!(
            unnamed_items(&access(&[], 5, Ops::READ)).as_deref(),
            Some("5 secrets, names hidden from this program")
        );
        let mut locked = access(&[], 2, Ops::READ);
        locked.locked = true;
        assert_eq!(
            unnamed_items(&locked).as_deref(),
            Some("2 secrets, hidden while the vault is locked")
        );
        // A count below the number of labels is the core's mistake, not a panic.
        assert_eq!(unnamed_items(&access(&["a", "b"], 1, Ops::READ)), None);
    }

    #[test]
    fn provenance_lists_what_is_known() {
        let mut request = request(PromptWhat::Unlock, Class::Interpreter);
        request.subject.ancestry = vec!["bash".to_owned(), "foot".to_owned()];
        request.relayer = Some("the bridge".to_owned());
        assert_eq!(
            provenance(&request),
            "Script runner \u{b7} started by bash \u{b7} asked through the bridge"
        );
    }

    #[test]
    fn only_weakly_named_subjects_carry_a_caution() {
        for class in [Class::Package, Class::System, Class::Sandboxed] {
            assert!(caution(&request(PromptWhat::Unlock, class).subject).is_none());
        }
        for class in [Class::UserBinary, Class::Interpreter, Class::Opaque] {
            assert!(caution(&request(PromptWhat::Unlock, class).subject).is_some());
        }
    }
}
