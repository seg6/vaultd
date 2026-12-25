//! Audit records in the words people read them in.
//!
//! Stored records are never rewritten: the chain covers them. These words
//! are put on them when they are shown, by `vaultctl audit tail` and in
//! the copy the core sends to the journal, so both read the same and old
//! records read like new ones.

use crate::{AuditRecord, Channel, Id, Level, Op, SubjectSummary};

/// The front end installed with vaultd. A record relayed by it says
/// nothing that the channel does not.
const FRONT_END: &str = "vault-session";

/// Words that came from somewhere else, fit to put in front of the user:
/// a `?` for each line break and other control character and for each
/// character that hides, or reorders what stands around it, and no more
/// than `most` characters, with an ellipsis where that cut some. Such
/// words cannot then write lines of their own into a prompt, or read as
/// something other than what they are.
pub fn legible(text: &str, most: usize) -> String {
    let hidden = |c: char| {
        matches!(
            c,
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        )
    };
    let mut chars = text.chars();
    let mut shown: String = chars
        .by_ref()
        .take(most)
        .map(|c| if c.is_control() || hidden(c) { '?' } else { c })
        .collect();
    if chars.next().is_some() {
        shown.push('…');
    }
    shown
}

/// An id as it is shown: its first 12 hex digits.
pub fn short(id: &Id) -> String {
    let mut text = id.to_string();
    text.truncate(12);
    text
}

/// The last part of a path.
pub fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// What a record calls the program: a Flatpak or snap app, or an app
/// that xdg-desktop-portal asked for, by its app id, anything else by the
/// file name of what it runs. A record without one is vaultd's own.
pub fn program(subject: Option<&SubjectSummary>) -> &str {
    match subject {
        Some(SubjectSummary {
            app_id: Some(app_id),
            ..
        }) => app_id,
        Some(subject) => file_name(&subject.exe),
        None => "vaultd",
    }
}

/// The event, as the operation it was.
pub fn event(record: &AuditRecord) -> String {
    let word = match record.event.as_str() {
        "Consent" => {
            if stored_tags(record).any(|tag| tag == "unlock") {
                "unlock"
            } else {
                match record.op {
                    Some(op) => op_word(op),
                    None => "consent",
                }
            }
        }
        "GetSecret" | "RequestAccess" => "read",
        "CreateItem" | "SshGenerate" | "SshAdd" | "CreateCollection" => "create",
        "UpdateItem" => "change",
        "DeleteItem" | "DeleteCollection" => "delete",
        "Unlock" => "unlock",
        "Lock" => "lock",
        "AuthenticateKey" => "verify key",
        "KeyAuth" => "login with key",
        "KeyVerify" => "verify key for PAM",
        "KeyAdd" => "add key",
        "KeyRemove" => "remove key",
        "SetKeyConsent" => "change approval",
        "ConnectLookup" => "connect lookup",
        "DisconnectLookup" => "disconnect lookup",
        "GrantLookup" => "grant read",
        "CreatePersonal" => "create secret",
        "EditPersonal" => "edit secret",
        "Authenticate" => "password",
        "SetPassword" => "passwd",
        "NewRecoveryCode" => "recovery",
        "AddGrant" => "grant",
        "ApproveUpdate" => "approve update",
        "RevokeGrant" => "revoke",
        "SetAlias" => "alias",
        "SetPolicy" => "policy",
        "Export" => "export",
        "Import" => "import",
        "AuditPrune" => "prune",
        "SshSign" => "sign",
        "Init" => "init",
        other => return other.to_lowercase(),
    };
    word.to_owned()
}

/// What an operation is called in a record.
pub fn op_word(op: Op) -> &'static str {
    match op {
        Op::Read => "read",
        Op::Write => "change",
        Op::Delete => "delete",
    }
}

/// The outcome: ok, denied, failed, refused, asked or closed.
pub fn outcome(record: &AuditRecord) -> String {
    let word = match record.outcome.as_str() {
        "ok" | "released" | "granted" | "signed" => "ok",
        "dismissed" => "closed",
        "needs-consent" if refused(record) => "refused",
        "needs-consent" => "asked",
        other => other,
    };
    word.to_owned()
}

/// A request turned away until the program presents the password on its
/// own connection. One a front end relays for, one that asked for access,
/// and one that a touch answers are asked at a prompt instead.
fn refused(record: &AuditRecord) -> bool {
    record.outcome == "needs-consent"
        && record.channel != Some(Channel::Relayed)
        && record.event != "RequestAccess"
        && record.level != Some(Level::Touch)
}

/// Whether a stored tag names what the record is about and goes before
/// its items: the program a grant is for, the name of an alias.
fn leads(record: &AuditRecord, stored: &str) -> bool {
    (record.event == "AddGrant" && stored.starts_with("for /"))
        || (record.event == "SetAlias" && stored.starts_with("alias "))
}

/// The tags that go before the record's items, as they are shown.
pub fn lead(record: &AuditRecord) -> Vec<String> {
    stored_tags(record)
        .filter(|stored| leads(record, stored))
        .filter_map(tag)
        .collect()
}

fn stored_tags(record: &AuditRecord) -> impl Iterator<Item = &str> {
    record
        .detail
        .as_deref()
        .into_iter()
        .flat_map(|detail| detail.split("; "))
        .filter(|tag| !tag.is_empty())
}

/// The record's tags as they are shown, in the order they were written,
/// after its items. The ones in [`lead`] are not among them.
pub fn tags(record: &AuditRecord) -> Vec<String> {
    let mut shown: Vec<String> = stored_tags(record)
        .filter(|tag| !(record.event == "Consent" && *tag == "unlock"))
        .filter(|stored| !leads(record, stored))
        .filter_map(tag)
        .collect();
    if refused(record) {
        shown.push("password required".to_owned());
    }
    if matches!(record.event.as_str(), "SshGenerate" | "SshAdd") {
        shown.push("SSH key".to_owned());
    }
    shown
}

/// One stored tag as it is shown, or nothing for one that says nothing a
/// reader needs.
pub fn tag(stored: &str) -> Option<String> {
    let plain = |text: &str| Some(text.to_owned());
    match stored {
        "notify" | "password presented on this connection" | "allowed by policy" => None,
        "lifetime once" => None,
        "answered at the prompt" | "denied at the prompt" => plain("at prompt"),
        "cancelled by the requester" | "the requester disconnected" | "the requester exited" => {
            plain("requester left")
        }
        "the store was locked" => plain("store locked"),
        "the store was unlocked" => plain("store unlocked"),
        "not answered in time" => plain("no answer"),
        "encrypted backup" => plain("encrypted"),
        "unencrypted backup" => plain("plain"),
        "SSH private key" => plain("SSH key"),
        "the request failed" => plain("request failed"),
        "the prompt exited without an answer" => plain("prompt exited"),
        "too many wrong passwords at the prompt" => plain("wrong passwords at prompt"),
        "the requesting process changed before the request was answered" => {
            plain("requester changed")
        }
        "over data that vaultd does not recognise" => plain("unknown data"),
        _ => {
            if let Some(how) = stored.strip_prefix("wrong password, ") {
                return tag(how);
            }
            if let Some(relayer) = stored.strip_prefix("relayed by ") {
                let name = file_name(relayer);
                return (name != FRONT_END).then(|| format!("relayed by {name}"));
            }
            if let Some(by) = stored
                .strip_prefix("answered from a terminal by ")
                .or_else(|| stored.strip_prefix("denied from a terminal by "))
            {
                return Some(format!("{} consent", file_name(by)));
            }
            if let Some(user) = stored.strip_prefix("to log in as ") {
                return Some(format!("login {user}"));
            }
            if let Some(namespace) = stored.strip_prefix("a signature for ") {
                return Some(format!("signature {namespace}"));
            }
            if let Some(lifetime) = stored.strip_prefix("lifetime ") {
                return plain(lifetime);
            }
            if let Some(command) = stored.strip_prefix("to run ") {
                let command = command
                    .strip_prefix('"')
                    .and_then(|command| command.strip_suffix('"'))
                    .unwrap_or(command);
                return Some(format!("run {command}"));
            }
            if let Some(exe) = stored.strip_prefix("for /") {
                return Some(file_name(exe).to_owned());
            }
            if let Some(alias) = stored.strip_prefix("alias ") {
                return plain(alias);
            }
            if let Some(range) = pruned(stored) {
                return Some(range);
            }
            if let Some(counts) = imported(stored) {
                return Some(counts);
            }
            plain(stored)
        }
    }
}

/// "1 collections, 0 items, 2 grants, policy", as an import notes what
/// it added: the kinds it added none of left out, singular where one.
fn imported(stored: &str) -> Option<String> {
    let mut parts = stored.split(", ");
    let mut shown = Vec::new();
    for kind in ["collection", "item", "grant"] {
        let count: u64 = parts
            .next()?
            .strip_suffix(&format!(" {kind}s"))?
            .parse()
            .ok()?;
        match count {
            0 => {}
            1 => shown.push(format!("1 {kind}")),
            _ => shown.push(format!("{count} {kind}s")),
        }
    }
    match parts.next() {
        None => {}
        Some("policy") => shown.push("policy".to_owned()),
        Some(_) => return None,
    }
    if parts.next().is_some() {
        return None;
    }
    Some(if shown.is_empty() {
        "nothing".to_owned()
    } else {
        shown.join(", ")
    })
}

/// "removed 4210 records up to record 4210", as records were noted
/// before they said which.
fn pruned(stored: &str) -> Option<String> {
    let rest = stored.strip_prefix("removed ")?;
    let (count, last) = rest.split_once(" records up to record ")?;
    let count: u64 = count.parse().ok()?;
    let last: u64 = last.parse().ok()?;
    let first = last.checked_sub(count)? + 1;
    Some(format!("records {first} to {last}"))
}

/// The journal's MESSAGE for a record: the words of the table, with ids
/// alone. Labels stay out: in a private collection they are encrypted in
/// the store, and the journal is plain text.
pub fn journal(record: &AuditRecord) -> String {
    let mut message = format!(
        "{} {} {}",
        event(record),
        outcome(record),
        program(record.subject.as_ref())
    );
    let mut details = lead(record);
    details.extend(record.items.iter().map(short));
    if record.items.is_empty()
        && let Some(collection) = &record.collection
    {
        details.push(short(collection));
    }
    details.extend(tags(record));
    if !details.is_empty() {
        message.push_str(": ");
        message.push_str(&details.join(", "));
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Class;

    fn subject(exe: &str) -> SubjectSummary {
        SubjectSummary {
            class: Class::UserBinary,
            package: None,
            exe: exe.into(),
            sha256: None,
            app_id: None,
            engine: None,
            instance: 1,
            pid: 42,
            uid: 1000,
            unit: None,
            ancestry: Vec::new(),
            flags: Vec::new(),
        }
    }

    fn record(event: &str, outcome: &str, detail: Option<&str>) -> AuditRecord {
        AuditRecord {
            portal: None,
            event: event.into(),
            outcome: outcome.into(),
            subject: Some(subject("/usr/bin/secret-tool")),
            channel: Some(Channel::Relayed),
            items: vec![Id([0x2c; 16])],
            collection: None,
            op: None,
            level: None,
            grant: None,
            detail: detail.map(str::to_owned),
            notify: false,
        }
    }

    #[test]
    fn old_records_read_like_new_ones() {
        let old = record(
            "Consent",
            "granted",
            Some(
                "answered from a terminal by vaultctl; lifetime process; \
                 relayed by /usr/bin/vault-session",
            ),
        );
        let mut new = record("Consent", "granted", Some("vaultctl consent; process"));
        new.op = Some(Op::Read);
        assert_eq!(tags(&old), ["vaultctl consent", "process"]);
        assert_eq!(tags(&new), ["vaultctl consent", "process"]);
        assert_eq!(outcome(&new), "ok");
        assert_eq!(event(&new), "read");
    }

    #[test]
    fn the_journal_says_it_in_the_table_words() {
        let mut denied = record("Consent", "denied", Some("at prompt"));
        denied.op = Some(Op::Read);
        assert_eq!(
            journal(&denied),
            "read denied secret-tool: 2c2c2c2c2c2c, at prompt"
        );
        let mut lock = record("Lock", "ok", Some("exit"));
        lock.items.clear();
        lock.subject = Some(subject("/usr/bin/vault-session"));
        assert_eq!(journal(&lock), "lock ok vault-session: exit");
        let mut plain = record("Lock", "ok", None);
        plain.items.clear();
        assert_eq!(journal(&plain), "lock ok secret-tool");
    }

    #[test]
    fn a_consent_for_an_unlock_is_an_unlock() {
        let mut closed = record("Consent", "dismissed", Some("unlock; not answered in time"));
        closed.items.clear();
        assert_eq!(event(&closed), "unlock");
        assert_eq!(outcome(&closed), "closed");
        assert_eq!(tags(&closed), ["no answer"]);
    }

    #[test]
    fn refused_on_a_direct_connection_asked_on_a_relayed_one() {
        let mut direct = record("GetSecret", "needs-consent", Some("notify"));
        direct.channel = Some(Channel::Direct);
        assert_eq!(outcome(&direct), "refused");
        assert_eq!(tags(&direct), ["password required"]);
        let relayed = record(
            "UpdateItem",
            "needs-consent",
            Some("relayed by /usr/bin/vault-session; notify"),
        );
        assert_eq!(outcome(&relayed), "asked");
        assert!(tags(&relayed).is_empty());
    }

    #[test]
    fn tags_lose_their_sentences() {
        assert_eq!(tag(r#"to run "sh""#).as_deref(), Some("run sh"));
        assert_eq!(tag("for /usr/bin/chromium").as_deref(), Some("chromium"));
        assert_eq!(tag("alias work").as_deref(), Some("work"));
        assert_eq!(tag("encrypted backup").as_deref(), Some("encrypted"));
        assert_eq!(
            tag("removed 4210 records up to record 4210").as_deref(),
            Some("records 1 to 4210")
        );
        assert_eq!(
            tag("relayed by /usr/bin/kwalletd-bridge").as_deref(),
            Some("relayed by kwalletd-bridge")
        );
        assert_eq!(tag("lifetime once"), None);
        assert_eq!(
            tag("wrong password, answered at the prompt").as_deref(),
            Some("at prompt")
        );
    }

    #[test]
    fn a_grant_names_the_program_first_and_a_key_says_it_is_one() {
        let grant = record("AddGrant", "ok", Some("for /usr/bin/chromium"));
        assert_eq!(lead(&grant), ["chromium"]);
        assert!(tags(&grant).is_empty());
        assert_eq!(
            journal(&grant),
            "grant ok secret-tool: chromium, 2c2c2c2c2c2c"
        );
        let key = record("SshAdd", "ok", None);
        assert_eq!(event(&key), "create");
        assert_eq!(tags(&key), ["SSH key"]);
        assert_eq!(tag("to log in as root").as_deref(), Some("login root"));
    }

    #[test]
    fn a_failed_key_check_does_not_imply_a_wrong_credential() {
        let event = record("AuthenticateKey", "failed", None);
        assert_eq!(outcome(&event), "failed");
    }

    #[test]
    fn a_request_for_access_and_a_touch_are_asked() {
        let mut access = record("RequestAccess", "needs-consent", None);
        access.channel = Some(Channel::Direct);
        assert_eq!(outcome(&access), "asked");
        assert!(tags(&access).is_empty());
        let mut touch = record("GetSecret", "needs-consent", None);
        touch.channel = Some(Channel::Direct);
        touch.level = Some(Level::Touch);
        assert_eq!(outcome(&touch), "asked");
    }

    #[test]
    fn sandbox_attribution_requires_engine_id_and_class() {
        let mut s = subject("/bin/app");
        let target = crate::SubjectMatch::Sandbox {
            engine: "flatpak".into(),
            app_id: "org.example.App".into(),
        };
        s.class = Class::Sandboxed;
        s.app_id = Some("org.example.App".into());
        assert!(!s.identifies(&target));
        s.engine = Some("snap".into());
        assert!(!s.identifies(&target));
        s.engine = Some("flatpak".into());
        assert!(s.identifies(&target));
        s.class = Class::Opaque;
        assert!(!s.identifies(&target));
    }

    #[test]
    fn an_app_is_named_by_its_app_id() {
        let mut portal = subject("/usr/lib/xdg-desktop-portal");
        assert_eq!(program(Some(&portal)), "xdg-desktop-portal");
        portal.app_id = Some("com.example.App".into());
        assert_eq!(program(Some(&portal)), "com.example.App");
        assert_eq!(program(None), "vaultd");
    }

    #[test]
    fn an_import_names_only_what_it_added() {
        assert_eq!(tag("0 collections, 0 items, 0 grants").unwrap(), "nothing");
        assert_eq!(
            tag("1 collections, 5 items, 0 grants, policy").unwrap(),
            "1 collection, 5 items, policy"
        );
        assert_eq!(
            tag("2 collections, 1 items").unwrap(),
            "2 collections, 1 items"
        );
    }
}
