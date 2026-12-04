//! Rendering of what vaultd returns: tables, fields, colour.

use std::fmt::Debug;
use std::io::IsTerminal;
use std::sync::OnceLock;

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

/// The few styles the output uses. Each is applied only on a terminal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Paint {
    Bold,
    Dim,
    Green,
    Yellow,
    Red,
    Cyan,
}

/// Whether a stream gets colour: it is a terminal, `NO_COLOR` is not set
/// and the terminal is not a dumb one.
fn wants_colour(terminal: bool) -> bool {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    terminal && !set("NO_COLOR") && std::env::var_os("TERM").is_none_or(|term| term != "dumb")
}

fn colour_out() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| wants_colour(std::io::stdout().is_terminal()))
}

fn colour_err() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| wants_colour(std::io::stderr().is_terminal()))
}

fn styled(on: bool, paint: Paint, text: &str) -> String {
    if !on || text.is_empty() {
        return text.to_owned();
    }
    let code = match paint {
        Paint::Bold => "1",
        Paint::Dim => "2",
        Paint::Green => "32",
        Paint::Yellow => "33",
        Paint::Red => "31",
        Paint::Cyan => "36",
    };
    format!("\x1b[{code}m{text}\x1b[0m")
}

/// `text` in a style, for standard output.
pub fn paint(paint: Paint, text: &str) -> String {
    styled(colour_out(), paint, text)
}

/// Prints an error the way every command does: `vaultctl: message`.
pub fn error(message: &str) {
    let on = colour_err();
    eprintln!(
        "{} {}",
        styled(on, Paint::Red, &styled(on, Paint::Bold, "vaultctl:")),
        plain(message)
    );
}

/// The colour of a word in a column that holds a state.
fn tint(header: &str, cell: &str) -> Option<Paint> {
    if !matches!(header, "ACCESS" | "OUTCOME") {
        return None;
    }
    match cell {
        "granted" | "ok" | "released" => Some(Paint::Green),
        "ask" | "needs-consent" => Some(Paint::Yellow),
        "denied" | "failed" | "refused" => Some(Paint::Red),
        "locked" => Some(Paint::Dim),
        _ => None,
    }
}

/// Prints rows under headers, padding every column but the last. With no
/// rows it prints `none`, a sentence, and no headers.
pub fn table(headers: &[&str], rows: &[Vec<String>], none: &str) {
    if rows.is_empty() {
        println!("{none}");
        return;
    }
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
    // Padding is counted on the bare text and the style goes on after.
    let line = |cells: Vec<&str>, style: &dyn Fn(usize, &str) -> Option<Paint>| {
        let mut out = String::new();
        for (index, cell) in cells.iter().enumerate() {
            let shown = match style(index, cell) {
                Some(style) => paint(style, cell),
                None => (*cell).to_owned(),
            };
            out.push_str(&shown);
            if index + 1 < cells.len() {
                let pad = widths[index] - cell.chars().count() + 2;
                out.push_str(&" ".repeat(pad));
            }
        }
        println!("{}", out.trim_end());
    };
    line(headers.to_vec(), &|_, _| Some(Paint::Bold));
    for row in rows {
        line(row.iter().map(String::as_str).collect(), &|index, cell| {
            tint(headers.get(index).copied().unwrap_or(""), cell)
        });
    }
}

/// Prints a line that says a command did what it was asked, in green.
pub fn done(message: &str) {
    println!("{}", paint(Paint::Green, &plain(message)));
}

/// The same, on a terminal only. For commands that scripts run and that
/// have nothing to print but that they worked.
pub fn quiet_done(message: &str) {
    if std::io::stdout().is_terminal() {
        done(message);
    }
}

/// Prints `name: value` pairs with the values aligned.
pub fn fields(pairs: &[(&str, String)]) {
    let width = pairs.iter().map(|(name, _)| name.len()).max().unwrap_or(0) + 1;
    for (name, value) in pairs {
        let name = format!("{:<width$}", format!("{name}:"));
        println!("{} {}", paint(Paint::Dim, &name), plain(value));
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
        pairs.push(("started by", subject.ancestry.join(" < ")));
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
        Lifetime::Once => "for one use",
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
        Some(relayer) => format!("{name}, through {relayer}"),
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
    table(
        &["REQUEST", "WAITING", "WANTS TO", "PROGRAM"],
        &rows,
        "No pending requests.",
    );
}

/// One request in full, as shown before it is allowed.
pub fn consent(info: &ConsentInfo) {
    let mut pairs = vec![
        ("program", requester(info)),
        ("pid", info.subject.pid.to_string()),
        ("wants to", wanted(info)),
    ];
    if !info.subject.ancestry.is_empty() {
        pairs.push(("started by", info.subject.ancestry.join(" < ")));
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
        "No grants.",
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
        "No audit records.",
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
