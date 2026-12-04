//! Plain-text rendering of what the core returns.

use std::fmt::Debug;

use vaultd_proto::{
    AuditEntry, ConsentInfo, GrantInfo, KeyUse, Lifetime, ObjectMatch, SubjectMatch, SubjectSummary,
};

/// Number of id digits shown in tables. Commands accept any unique prefix.
const SHORT: usize = 12;

pub fn short(id: impl ToString) -> String {
    id.to_string().chars().take(SHORT).collect()
}

/// `UserBinary` → `user-binary`, the spelling the protocol and policy use.
pub fn word(value: impl Debug) -> String {
    let mut out = String::new();
    for c in format!("{value:?}").chars() {
        if c.is_uppercase() && !out.is_empty() {
            out.push('-');
        }
        out.extend(c.to_lowercase());
    }
    out
}

pub fn time(ts: i64) -> String {
    if ts == 0 {
        return "never".into();
    }
    let mut buf = [0u8; 32];
    // SAFETY: tm is plain data filled by localtime_r; strftime writes at most
    // `buf.len()` bytes and returns how many it wrote.
    let written = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let clock = ts as libc::time_t;
        if libc::localtime_r(&clock, &mut tm).is_null() {
            return ts.to_string();
        }
        libc::strftime(
            buf.as_mut_ptr().cast(),
            buf.len(),
            c"%Y-%m-%d %H:%M:%S".as_ptr(),
            &tm,
        )
    };
    String::from_utf8_lossy(&buf[..written]).into_owned()
}

/// Text from the store, fit to print. Paths, labels and names are chosen
/// by the programs they belong to, and a terminal acts on control
/// characters: a name could otherwise wipe the line above it or write one
/// of its own, right where the user is about to type the password. Those
/// characters, and the ones that reorder text, come out as `?`.
pub fn plain(text: &str) -> String {
    let reorders = |c: char| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    text.chars()
        .map(|c| {
            if c.is_control() || reorders(c) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Prints rows under headers, padding every column but the last.
pub fn table(headers: &[&str], rows: &[Vec<String>]) {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|cell| plain(cell)).collect())
        .collect();
    let rows = &rows;
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let mut out = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index + 1 == cells.len() {
                out.push_str(cell);
            } else {
                out.push_str(&format!("{cell:<width$}  ", width = widths[index]));
            }
        }
        println!("{}", out.trim_end());
    };
    line(headers.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
}

/// Prints `name: value` pairs with the values aligned.
pub fn fields(pairs: &[(&str, String)]) {
    let width = pairs.iter().map(|(name, _)| name.len()).max().unwrap_or(0) + 1;
    for (name, value) in pairs {
        println!("{:<width$} {}", format!("{name}:"), plain(value));
    }
}

pub fn subject_match(subject: &SubjectMatch) -> String {
    match subject {
        SubjectMatch::Package { name, exe } => format!("package {name} ({exe})"),
        SubjectMatch::Digest { sha256, exe } => format!("{exe} (sha256 {})", short(sha256)),
        SubjectMatch::Sandbox { engine, app_id } => format!("{engine} {app_id}"),
        SubjectMatch::Instance(instance) => format!("process #{instance}"),
    }
}

pub fn object_match(object: &ObjectMatch) -> String {
    match object {
        ObjectMatch::Item(id) => format!("item {}", short(id)),
        ObjectMatch::Collection(id) => format!("collection {}", short(id)),
    }
}

pub fn subject(subject: &SubjectSummary) {
    let mut pairs = vec![
        ("class", subject.class.to_string()),
        ("executable", subject.exe.clone()),
    ];
    if let Some(package) = &subject.package {
        pairs.push(("package", package.clone()));
    }
    if let Some(app_id) = &subject.app_id {
        pairs.push(("application", app_id.clone()));
    }
    if let Some(digest) = &subject.sha256 {
        pairs.push(("sha256", digest.clone()));
    }
    pairs.push(("pid", subject.pid.to_string()));
    pairs.push(("instance", subject.instance.to_string()));
    if let Some(unit) = &subject.unit {
        pairs.push(("unit", unit.clone()));
    }
    if !subject.ancestry.is_empty() {
        pairs.push(("started by", subject.ancestry.join(" ← ")));
    }
    if !subject.flags.is_empty() {
        pairs.push(("flags", subject.flags.join(", ")));
    }
    fields(&pairs);
}

/// `1 item`, `3 items`.
pub fn count(n: usize, what: &str) -> String {
    match n {
        1 => format!("1 {what}"),
        n => format!("{n} {what}s"),
    }
}

/// How long access of a lifetime lasts, to end a sentence with.
pub fn lasting(lifetime: Lifetime) -> &'static str {
    match lifetime {
        Lifetime::Once => "for one read",
        Lifetime::Process => "until the program exits",
        Lifetime::Session => "until the store locks",
        Lifetime::Persistent => "until revoked",
    }
}

/// Who is asking, on one line.
fn requester(info: &ConsentInfo) -> String {
    let subject = &info.subject;
    let name = match (&subject.package, &subject.app_id) {
        (Some(package), _) => format!("{} (package {package})", subject.exe),
        (None, Some(app_id)) => format!("{} (sandboxed app {app_id})", subject.exe),
        (None, None) if subject.exe.is_empty() => "an unidentified process".to_owned(),
        (None, None) => format!("{} ({})", subject.exe, subject.class),
    };
    match &info.relayer {
        Some(relayer) => format!("{name}, asking through {relayer}"),
        None => name,
    }
}

fn wanted(info: &ConsentInfo) -> String {
    if info.unlock {
        return "unlock the store".to_owned();
    }
    match &info.key_use {
        Some(KeyUse::Login { user }) => return format!("log in as {user} with an SSH key"),
        Some(KeyUse::Signature { namespace }) => {
            return format!("sign for {namespace} with an SSH key");
        }
        Some(KeyUse::Other) => return "sign something with an SSH key".to_owned(),
        None => {}
    }
    let ops: Vec<String> = info.ops.list().iter().map(ToString::to_string).collect();
    format!("{} {}", ops.join(", "), count(info.items as usize, "item"))
}

pub fn consents(waiting: &[ConsentInfo]) {
    let rows: Vec<Vec<String>> = waiting
        .iter()
        .map(|info| {
            vec![
                short(info.id),
                format!("{} s", info.age),
                wanted(info),
                requester(info),
            ]
        })
        .collect();
    table(&["REQUEST", "WAITING", "WANTS TO", "PROGRAM"], &rows);
}

/// One request in full, as shown before it is allowed.
pub fn consent(info: &ConsentInfo) {
    let mut pairs = vec![
        ("program", requester(info)),
        ("pid", info.subject.pid.to_string()),
        ("wants to", wanted(info)),
    ];
    if !info.subject.ancestry.is_empty() {
        pairs.push(("started by", info.subject.ancestry.join(" ← ")));
    }
    if !info.lifetimes.is_empty() {
        let offered: Vec<String> = info.lifetimes.iter().map(|l| word(*l)).collect();
        pairs.push(("can last", offered.join(", ")));
    }
    fields(&pairs);
}

pub fn grants(grants: &[GrantInfo]) {
    let rows: Vec<Vec<String>> = grants
        .iter()
        .map(|grant| {
            vec![
                short(grant.id),
                object_match(&grant.object),
                grant
                    .ops
                    .list()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                word(grant.lifetime),
                word(grant.origin),
                grant.uses.to_string(),
                time(grant.last_used),
                subject_match(&grant.subject),
            ]
        })
        .collect();
    table(
        &[
            "GRANT",
            "OBJECT",
            "OPS",
            "LIFETIME",
            "ORIGIN",
            "USES",
            "LAST USED",
            "SUBJECT",
        ],
        &rows,
    );
}

pub fn audit(entries: &[AuditEntry]) {
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|entry| {
            let record = &entry.record;
            let who = record.subject.as_ref().map_or(String::new(), |subject| {
                format!("{} ({}, pid {})", subject.exe, subject.class, subject.pid)
            });
            let mut what: Vec<String> = record.items.iter().map(short).collect();
            if let Some(detail) = &record.detail {
                what.push(detail.clone());
            }
            vec![
                entry.seq.to_string(),
                time(entry.ts),
                record.event.clone(),
                record.outcome.clone(),
                who,
                what.join("; "),
            ]
        })
        .collect();
    table(
        &["SEQ", "TIME", "EVENT", "OUTCOME", "SUBJECT", "DETAIL"],
        &rows,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_store_holds_cannot_drive_the_terminal() {
        assert_eq!(plain("GitHub token"), "GitHub token");
        assert_eq!(plain("naïve ключ 鍵"), "naïve ключ 鍵");
        assert_eq!(
            plain("x\x1b[1A\x1b[2Kpassword: \r\n\x07"),
            "x?[1A?[2Kpassword: ???"
        );
        assert_eq!(plain("a\u{202e}b\u{200b}c\u{feff}"), "a?b?c?");
    }
}
