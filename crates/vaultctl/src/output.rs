//! Rendering of what vaultd returns: tables, fields, colour.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::OnceLock;

use vaultd_proto::shown;
use vaultd_proto::{
    AuditEntry, ConsentInfo, GrantInfo, Id, KeyUse, ObjectMatch, SubjectMatch, SubjectSummary,
};

pub fn json(value: &impl serde::Serialize) -> crate::session::Result<()> {
    let data = serde_json::to_string(value)
        .map_err(|_| crate::session::Failure::new("cannot encode result"))?;
    writeln!(io::stdout().lock(), "{data}")?;
    Ok(())
}

pub fn structured() -> bool {
    crate::interaction::options().json
}

pub fn confirm(question: &str) -> io::Result<bool> {
    let tty = crate::interaction::terminal()?;
    ask(question, io::BufReader::new(tty.try_clone()?), tty)
}

fn ask(question: &str, mut input: impl BufRead, mut output: impl Write) -> io::Result<bool> {
    write!(output, "{question} [y/N] ")?;
    output.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes"))
}

/// Number of id digits shown in tables. Commands accept any unique prefix.
const SHORT: usize = 12;

/// The first digits of an id, or of a digest. Ids are cut as
/// [`shown::short`] cuts them.
pub fn short(id: impl ToString) -> String {
    id.to_string().chars().take(SHORT).collect()
}

/// Use the shortest unambiguous prefix of at least twelve digits. Only
/// adjacent IDs in sorted order can force a longer prefix.
pub fn identifiers(ids: impl IntoIterator<Item = Id>) -> BTreeMap<Id, String> {
    let mut ids = ids.into_iter().collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    let mut labels = ids
        .iter()
        .map(|id| (*id, short(id)))
        .collect::<BTreeMap<_, _>>();
    for pair in ids.windows(2) {
        let [a, b] = [pair[0], pair[1]];
        if a.0[..6] != b.0[..6] {
            continue;
        }
        let (one, two) = (a.to_string(), b.to_string());
        let length = one
            .bytes()
            .zip(two.bytes())
            .take_while(|(a, b)| a == b)
            .count()
            + 1;
        for (id, text) in [(a, one), (b, two)] {
            if let Some(label) = labels.get_mut(&id)
                && length > label.len()
            {
                *label = text[..length].to_string();
            }
        }
    }
    labels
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

/// A time with the date in full: `2026-12-05 10:58:06`.
pub fn time_zone(ts: i64) -> String {
    strftime(ts, c"%Y-%m-%d %H:%M:%S %z")
}

pub fn time(ts: i64) -> String {
    strftime(ts, c"%Y-%m-%d %H:%M:%S")
}

/// A time without the year, as recent records have it: `12-05 10:58:06`.
pub fn time_short(ts: i64) -> String {
    strftime(ts, c"%m-%d %H:%M:%S")
}

fn strftime(ts: i64, format: &std::ffi::CStr) -> String {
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
        libc::strftime(buf.as_mut_ptr().cast(), buf.len(), format.as_ptr(), &tm)
    };
    String::from_utf8_lossy(&buf[..written]).into_owned()
}

/// Escape untrusted input before measurement. Keep machine and raw output separate.
pub fn plain(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if ch.is_ascii_graphic() && ch != '\\' || ch == ' ' {
            out.push(ch)
        } else {
            out.extend(ch.escape_default())
        }
    }
    out
}

fn columns() -> usize {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: size points to a writable winsize for the duration of ioctl.
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0
        && size.ws_col >= 24
    {
        usize::from(size.ws_col)
    } else {
        if std::io::stdout().is_terminal() {
            80
        } else {
            usize::MAX
        }
    }
}

fn wrapped(label: &str, width: usize, value: &str, columns: usize) {
    let step = columns.saturating_sub(width + 2).max(1);
    let value = plain(value);
    if value.is_empty() {
        println!("{label}");
        return;
    }
    for (i, line) in value.as_bytes().chunks(step).enumerate() {
        let key = if i == 0 { label } else { "" };
        println!("{:width$}  {}", key, String::from_utf8_lossy(line));
    }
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

pub(super) fn colour_out() -> bool {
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

/// Keep an error on one line even if the message contains control characters.
pub fn error(message: &str) {
    let on = colour_err();
    eprintln!(
        "{} {}",
        styled(on, Paint::Red, &styled(on, Paint::Bold, "error:")),
        plain(message)
    );
}

/// Reserve warnings for conditions that require attention.
pub fn note(message: &str) {
    let on = colour_err();
    eprintln!("{} {}", styled(on, Paint::Bold, "warning:"), plain(message));
}

pub use vaultd_proto::os_error;

/// The same for a message of several lines that this program wrote
/// itself, about a file the user gave it. Only the line breaks are kept.
pub fn error_lines(message: &str) {
    let on = colour_err();
    let lines: Vec<String> = message.lines().map(plain).collect();
    eprintln!(
        "{} {}",
        styled(on, Paint::Red, &styled(on, Paint::Bold, "error:")),
        lines.join("\n")
    );
}

/// The colour of a word in a column that holds a state.
fn tint(header: &str, cell: &str) -> Option<Paint> {
    match header {
        "ACCESS" => match cell {
            "granted" => Some(Paint::Green),
            "ask" => Some(Paint::Yellow),
            "denied" => Some(Paint::Red),
            "locked" => Some(Paint::Dim),
            _ => None,
        },
        "OUTCOME" => match cell {
            "ok" => Some(Paint::Green),
            "denied" | "failed" | "wrong" => Some(Paint::Red),
            "refused" | "asked" => Some(Paint::Yellow),
            _ => None,
        },
        // Ids, sequence numbers and times: there to look things up by,
        // not to read first.
        "ITEM" | "COLLECTION" | "KEY" | "GRANT" | "REQUEST" | "SEQ" | "TIME" => Some(Paint::Dim),
        _ => None,
    }
}

/// A part of a table cell and the style it is shown in.
pub type Part = (String, Option<Paint>);

/// Prints rows under headers, padding every column but the last. With no
/// rows it prints `none`, dimmed, and no headers.
pub fn table(headers: &[&str], rows: &[Vec<String>], none: &str) {
    let rows: Vec<Vec<Vec<Part>>> = rows
        .iter()
        .map(|row| {
            row.iter()
                .enumerate()
                .map(|(index, cell)| {
                    let style = tint(headers.get(index).copied().unwrap_or(""), cell);
                    vec![(cell.clone(), style)]
                })
                .collect()
        })
        .collect();
    table_parts(headers, &rows, none);
}

/// The same for cells made of parts in different styles.
pub fn table_parts(headers: &[&str], rows: &[Vec<Vec<Part>>], _none: &str) {
    if rows.is_empty() {
        return;
    }
    let rows: Vec<Vec<Vec<Part>>> = rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|cell| {
                    cell.iter()
                        .map(|(text, style)| (plain(text), *style))
                        .collect()
                })
                .collect()
        })
        .collect();
    let len = |cell: &[Part]| {
        cell.iter()
            .map(|(text, _)| text.chars().count())
            .sum::<usize>()
    };
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(len(cell));
        }
    }
    let width = columns();
    if widths.iter().sum::<usize>() + 2 * widths.len().saturating_sub(1) > width {
        let label_width = headers.iter().map(|h| h.len()).max().unwrap_or(0);
        for (i, row) in rows.iter().enumerate() {
            if i != 0 {
                println!()
            }
            for (name, cell) in headers.iter().zip(row) {
                let value = cell
                    .iter()
                    .map(|(text, _)| text.as_str())
                    .collect::<String>();
                if value.is_empty() {
                    continue;
                }
                let step = width.saturating_sub(label_width + 2).max(1);
                for (n, part) in value.as_bytes().chunks(step).enumerate() {
                    println!(
                        "{:label_width$}  {}",
                        if n == 0 { *name } else { "" },
                        String::from_utf8_lossy(part)
                    );
                }
            }
        }
        return;
    }
    // Padding is counted on the bare text and the style goes on after.
    let line = |cells: &[Vec<Part>]| {
        let mut out = String::new();
        for (index, cell) in cells.iter().enumerate() {
            let numeric = matches!(
                headers[index],
                "ITEMS" | "GRANTS" | "USES" | "RELEASES" | "DENIED" | "CREATED" | "UPDATES"
            );
            if numeric {
                out.push_str(&" ".repeat(widths[index] - len(cell)))
            }
            for (text, style) in cell {
                match style {
                    Some(style) => out.push_str(&paint(*style, text)),
                    None => out.push_str(text),
                }
            }
            if index + 1 < cells.len() {
                let pad = if numeric {
                    2
                } else {
                    widths[index] - len(cell) + 2
                };
                out.push_str(&" ".repeat(pad));
            }
        }
        println!("{}", out.trim_end());
    };
    let header: Vec<Vec<Part>> = headers
        .iter()
        .map(|h| vec![((*h).to_owned(), Some(Paint::Bold))])
        .collect();
    line(&header);
    for row in &rows {
        line(row);
    }
}

/// Prints `name: value` pairs with the values aligned.
pub fn fields(pairs: &[(&str, String)]) {
    let width = pairs.iter().map(|(name, _)| name.len()).max().unwrap_or(0) + 1;
    for (name, value) in pairs {
        let mut label = name.to_string();
        if let Some(first) = label.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        wrapped(&label, width - 1, value, columns())
    }
}

/// Where the values of an import report start: after `skipped: `.
pub const REPORT_WIDTH: usize = "skipped:".len();

/// The same with the values at a set column, for fields printed in
/// several goes or that may be left out.
pub fn fields_at(pairs: &[(&str, String)], width: usize) {
    for (name, value) in pairs {
        let name = format!("{:<width$}", format!("{name}:"));
        println!("{} {}", paint(Paint::Dim, &name), plain(value));
    }
}

pub use shown::file_name;

/// A program by its name, as the audit log names it: the app id of a
/// Flatpak or snap app, otherwise the file name of its executable. One
/// whose executable could not be read goes by its pid.
pub fn program(subject: &SubjectSummary) -> String {
    match shown::program(Some(subject)) {
        "" => format!("process {}", subject.pid),
        name => name.to_owned(),
    }
}

/// The program a grant is for, by name.
pub fn grant_program(subject: &SubjectMatch) -> String {
    match subject {
        SubjectMatch::Package { exe, .. } | SubjectMatch::Digest { exe, .. } => {
            file_name(exe).to_owned()
        }
        SubjectMatch::Sandbox { app_id, .. } => app_id.clone(),
        SubjectMatch::Instance(instance) => format!("process #{instance}"),
    }
}

/// What a grant matches the program on.
pub fn subject_match(subject: &SubjectMatch) -> String {
    match subject {
        SubjectMatch::Package { exe, .. } => exe.clone(),
        SubjectMatch::Digest { sha256, exe } => format!("{exe} sha256 {}", short(sha256)),
        SubjectMatch::Sandbox { engine, app_id } => format!("{engine} {app_id}"),
        SubjectMatch::Instance(instance) => format!("process #{instance}"),
    }
}

/// `Label (2c0d37f0dca9)`, or the short id alone when the label is not
/// known.
pub fn labelled(id: &Id, labels: &BTreeMap<Id, String>) -> String {
    match labels.get(id) {
        Some(label) => format!("{label} ({})", short(id)),
        None => short(id),
    }
}

/// The same as parts: the id is dimmed.
fn labelled_parts(id: &Id, labels: &BTreeMap<Id, String>) -> Vec<Part> {
    match labels.get(id) {
        Some(label) => vec![
            (format!("{label} ("), None),
            (short(id), Some(Paint::Dim)),
            (")".to_owned(), None),
        ],
        None => vec![(short(id), Some(Paint::Dim))],
    }
}

pub fn object_match(object: &ObjectMatch, labels: &BTreeMap<Id, String>) -> String {
    match object {
        ObjectMatch::Item(id) => labelled(id, labels),
        ObjectMatch::Collection(id) => format!("collection {}", labelled(id, labels)),
    }
}

/// The programs a process was started by, nearest first. One that could
/// not be read at the top of the chain says nothing and is left out.
fn ancestry(subject: &SubjectSummary) -> Vec<&str> {
    let mut chain: Vec<&str> = subject.ancestry.iter().map(String::as_str).collect();
    while chain.last().is_some_and(|top| *top == "?") {
        chain.pop();
    }
    chain
}

pub fn subject(subject: &SubjectSummary) {
    let mut pairs = vec![("program", program(subject)), ("path", subject.exe.clone())];
    pairs.push(("class", subject.class.to_string()));
    if let Some(package) = &subject.package {
        pairs.push(("package", package.clone()));
    }
    if let Some(app_id) = &subject.app_id {
        pairs.push(("app id", app_id.clone()));
    }
    if let Some(digest) = &subject.sha256 {
        pairs.push(("sha256", digest.clone()));
    }
    pairs.push(("pid", subject.pid.to_string()));
    pairs.push(("instance", subject.instance.to_string()));
    if let Some(unit) = &subject.unit {
        pairs.push(("unit", unit.clone()));
    }
    let chain = ancestry(subject);
    if !chain.is_empty() {
        pairs.push(("started by", chain.join(" < ")));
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

/// Who is asking, by name.
fn requester(info: &ConsentInfo) -> String {
    program(&info.subject)
}

/// The relayer to name for a request, by the rule of the audit log:
/// vault-session, which relays for most programs, goes unmentioned.
fn relayer(info: &ConsentInfo) -> Option<String> {
    let relayer = info.relayer.as_deref()?;
    shown::tag(&format!("relayed by {relayer}"))?;
    Some(file_name(relayer).to_owned())
}

pub fn wanted(info: &ConsentInfo) -> String {
    if info.unlock {
        return "unlock".to_owned();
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
    let what = if info.item_ids.is_empty() {
        count(info.items as usize, "item")
    } else {
        info.item_ids
            .iter()
            .map(short)
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!("{} {what}", ops.join(", "))
}

pub fn consents(waiting: &[ConsentInfo]) {
    let rows: Vec<Vec<String>> = waiting
        .iter()
        .map(|info| {
            let mut who = requester(info);
            if let Some(relayer) = relayer(info) {
                who = format!("{who}, relayed by {relayer}");
            }
            vec![short(info.id), format!("{}s", info.age), who, wanted(info)]
        })
        .collect();
    table(
        &["REQUEST", "WAITING", "PROGRAM", "WANTS TO"],
        &rows,
        "no pending requests",
    );
}

/// One request in full, as shown before it is allowed.
pub fn consent(info: &ConsentInfo) {
    let mut pairs = vec![("program", requester(info))];
    if !info.subject.exe.is_empty() {
        pairs.push(("path", info.subject.exe.clone()));
    }
    if let Some(relayer) = relayer(info) {
        pairs.push(("relayed by", relayer));
    }
    pairs.push(("pid", info.subject.pid.to_string()));
    pairs.push(("wants to", wanted(info)));
    let chain: Vec<&str> = ancestry(&info.subject).into_iter().map(file_name).collect();
    if !chain.is_empty() {
        pairs.push(("started by", chain.join(" < ")));
    }
    if !info.lifetimes.is_empty() {
        let offered: Vec<String> = info.lifetimes.iter().map(|l| word(*l)).collect();
        pairs.push(("can last", offered.join(", ")));
    }
    fields(&pairs);
}

/// `grant list`, with what each grant matches on when `verbose`.
pub fn grants(grants: &[GrantInfo], labels: &BTreeMap<Id, String>, verbose: bool) {
    let rows: Vec<Vec<String>> = grants
        .iter()
        .map(|grant| {
            let mut row = vec![
                short(grant.id),
                grant_program(&grant.subject),
                object_match(&grant.object, labels),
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
            ];
            if verbose {
                row.push(subject_match(&grant.subject));
            }
            row
        })
        .collect();
    let mut headers = vec![
        "GRANT",
        "PROGRAM",
        "OBJECT",
        "OPS",
        "LIFETIME",
        "ORIGIN",
        "USES",
        "LAST USED",
    ];
    if verbose {
        headers.push("MATCHES");
    }
    table(&headers, &rows, "no grants");
}

/// One audit record as table cells: SEQ, TIME, EVENT, OUTCOME, PROGRAM
/// and DETAIL. The words are those of [`shown`], which the journal copy
/// uses too; `labels` names the items and collections that may be named.
fn audit_row(entry: &AuditEntry, labels: &BTreeMap<Id, String>, verbose: bool) -> Vec<Vec<Part>> {
    let record = &entry.record;
    let mut objects: Vec<Vec<Part>> = record
        .items
        .iter()
        .map(|id| labelled_parts(id, labels))
        .collect();
    if objects.is_empty()
        && let Some(collection) = &record.collection
    {
        let mut parts = labelled_parts(collection, labels);
        if matches!(record.event.as_str(), "AddGrant" | "RevokeGrant") {
            parts.insert(0, ("collection ".to_owned(), None));
        }
        objects.push(parts);
    }
    let words = |tags: Vec<String>| tags.into_iter().map(|tag| vec![(tag, None)]);
    let mut detail: Vec<Part> = Vec::new();
    let pieces = words(shown::lead(record))
        .chain(objects)
        .chain(words(shown::tags(record)));
    for (index, piece) in pieces.enumerate() {
        if index > 0 {
            detail.push((", ".to_owned(), None));
        }
        detail.extend(piece);
    }

    let who = match &record.subject {
        None => shown::program(None).to_owned(),
        Some(subject) if verbose => {
            let path = if subject.exe.is_empty() {
                "process"
            } else {
                subject.exe.as_str()
            };
            format!("{path} (pid {})", subject.pid)
        }
        Some(_) => vaultd_proto::application::actor_name(&entry.record),
    };
    let when = if verbose {
        time(entry.ts)
    } else {
        time_short(entry.ts)
    };
    let outcome = shown::outcome(record);
    let outcome_style = tint("OUTCOME", &outcome);
    vec![
        vec![(entry.seq.to_string(), Some(Paint::Dim))],
        vec![(when, Some(Paint::Dim))],
        vec![(shown::event(record), None)],
        vec![(outcome, outcome_style)],
        vec![(who, None)],
        detail,
    ]
}

/// `audit tail`: the newest records in plain words. Each entry brings the
/// labels of its items the caller may see; `collections` holds those of
/// the collections.
pub fn audit(entries: &[AuditEntry], collections: &BTreeMap<Id, String>, verbose: bool) {
    let rows: Vec<Vec<Vec<Part>>> = entries
        .iter()
        .map(|entry| {
            let mut labels = collections.clone();
            labels.extend(entry.labels.iter().map(|(id, label)| (*id, label.clone())));
            audit_row(entry, &labels, verbose)
        })
        .collect();
    table_parts(
        &["SEQ", "TIME", "EVENT", "OUTCOME", "PROGRAM", "DETAIL"],
        &rows,
        "no audit records",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record from JSON, which has no bytes for ids: `"items": true`
    /// stands for `item`.
    fn entry(mut record: serde_json::Value) -> AuditEntry {
        let with_item = record.as_object_mut().unwrap().remove("items").is_some();
        let mut entry: AuditEntry = serde_json::from_value(serde_json::json!({
            "seq": 85,
            "ts": 1_796_000_000,
            "record": record,
        }))
        .unwrap();
        if with_item {
            entry.record.items.push(ITEM.parse().unwrap());
        }
        entry
    }

    const ITEM: &str = "2c0d37f0dca97b72326576e9ad158576";

    fn subject(exe: &str) -> serde_json::Value {
        serde_json::json!({
            "class": "interpreter", "exe": exe, "instance": 1, "pid": 10218, "uid": 1000,
        })
    }

    /// EVENT, OUTCOME, PROGRAM and DETAIL as plain text.
    fn shown(entry: &AuditEntry, labels: &BTreeMap<Id, String>) -> [String; 4] {
        let row = audit_row(entry, labels, false);
        let text = |cell: &Vec<Part>| cell.iter().map(|(t, _)| t.as_str()).collect::<String>();
        [text(&row[2]), text(&row[3]), text(&row[4]), text(&row[5])]
    }

    #[test]
    fn audit_records_read_in_plain_words() {
        let item: Id = ITEM.parse().unwrap();
        let labels = BTreeMap::from([(item, "Chromium Safe Storage".to_owned())]);
        let consent = entry(serde_json::json!({
            "event": "Consent", "outcome": "granted", "subject": subject("/usr/bin/secret-tool"),
            "channel": "relayed", "items": true, "op": "read",
            "detail": "answered from a terminal by vaultctl; lifetime process; \
                       relayed by /usr/bin/vault-session",
        }));
        assert_eq!(
            shown(&consent, &labels),
            [
                "read",
                "ok",
                "secret-tool",
                "Chromium Safe Storage (2c0d37f0dca9), vaultctl consent, process"
            ]
        );
        // Without the label, the id alone; a foreign relayer is named.
        let read = entry(serde_json::json!({
            "event": "GetSecret", "outcome": "released", "subject": subject("/usr/bin/python3.14"),
            "channel": "relayed", "items": true,
            "detail": "relayed by /usr/lib/kwalletd-bridge; notify",
        }));
        assert_eq!(
            shown(&read, &BTreeMap::new()),
            [
                "read",
                "ok",
                "python3.14",
                "2c0d37f0dca9, relayed by kwalletd-bridge"
            ]
        );
        let refused = entry(serde_json::json!({
            "event": "GetSecret", "outcome": "needs-consent", "subject": subject("/usr/bin/vaultctl"),
            "channel": "direct", "items": true, "level": "password", "detail": "notify",
        }));
        assert_eq!(
            shown(&refused, &labels)[1..],
            [
                "refused",
                "vaultctl",
                "Chromium Safe Storage (2c0d37f0dca9), password required"
            ]
        );
        let unlock = entry(serde_json::json!({
            "event": "Consent", "outcome": "dismissed",
            "subject": subject("/usr/bin/git-credential-vaultd"), "channel": "direct",
            "detail": "unlock; not answered in time",
        }));
        assert_eq!(
            shown(&unlock, &labels),
            ["unlock", "closed", "git-credential-vaultd", "no answer"]
        );
        let export = entry(serde_json::json!({
            "event": "Export", "outcome": "ok", "subject": subject("/usr/bin/vaultctl"),
            "detail": "encrypted backup; 8 items",
        }));
        assert_eq!(shown(&export, &labels)[3], "encrypted, 8 items");
        let run = entry(serde_json::json!({
            "event": "GetSecret", "outcome": "released", "subject": subject("/usr/bin/vaultctl"),
            "items": true, "detail": "password presented on this connection; notify; to run \"sh\"",
        }));
        assert_eq!(
            shown(&run, &labels)[3],
            "Chromium Safe Storage (2c0d37f0dca9), run sh"
        );
        let grant = entry(serde_json::json!({
            "event": "AddGrant", "outcome": "ok", "subject": subject("/usr/bin/vaultctl"),
            "items": true, "detail": "for /usr/bin/chromium",
        }));
        assert_eq!(shown(&grant, &labels)[..2], ["grant", "ok"]);
        assert_eq!(
            shown(&grant, &labels)[3],
            "chromium, Chromium Safe Storage (2c0d37f0dca9)"
        );
        let prune = entry(serde_json::json!({
            "event": "AuditPrune", "outcome": "ok",
            "detail": "removed 4210 records up to record 4210",
        }));
        assert_eq!(
            shown(&prune, &labels),
            ["prune", "ok", "vaultd", "records 1 to 4210"]
        );
        let lock = entry(serde_json::json!({
            "event": "Lock", "outcome": "ok", "subject": subject("/usr/bin/vault-session"),
            "detail": "exit",
        }));
        assert_eq!(
            shown(&lock, &labels),
            ["lock", "ok", "vault-session", "exit"]
        );
        // With -v: the path and pid, and the full date.
        let row = audit_row(&lock, &labels, true);
        assert_eq!(row[4][0].0, "/usr/bin/vault-session (pid 10218)");
        assert_eq!(row[1][0].0.len(), "2026-12-05 10:58:06".len());
    }

    #[test]
    fn colliding_ids_grow_only_as_far_as_needed() {
        let a = Id([0; 16]);
        let mut b = a;
        b.0[6] = 1;
        let c = Id([1; 16]);
        let labels = identifiers([b, c, a, a]);
        assert_eq!(labels[&a], "00000000000000");
        assert_eq!(labels[&b], "00000000000001");
        assert_eq!(labels[&c], "010101010101");
    }

    #[test]
    fn os_errors_lose_their_number() {
        let missing = std::io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(os_error(&missing), "no such file");
        let busy = std::io::Error::from_raw_os_error(libc::EBUSY);
        assert_eq!(os_error(&busy), "device or resource busy");
    }

    #[test]
    fn what_the_store_holds_cannot_drive_the_terminal() {
        assert_eq!(plain("GitHub token"), "GitHub token");
        assert_eq!(
            plain("naïve ключ 鍵"),
            r"na\u{ef}ve \u{43a}\u{43b}\u{44e}\u{447} \u{9375}"
        );
        assert_eq!(
            plain("x\x1b[1A\x1b[2Kpassword: \r\n\x07"),
            r"x\u{1b}[1A\u{1b}[2Kpassword: \r\n\u{7}"
        );
        assert_eq!(
            plain("a\u{202e}b\u{200b}c\u{feff}"),
            r"a\u{202e}b\u{200b}c\u{feff}"
        );
    }
}

#[cfg(test)]
mod confirmation {
    use super::*;

    #[test]
    fn an_unwritten_question_cannot_consume_an_answer() {
        let mut answer = &b"yes\n"[..];
        let error = ask("Proceed?", &mut answer, &mut [0u8; 1][..]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(answer, b"yes\n");
        assert!(!ask("Proceed?", io::empty(), io::sink()).unwrap());
        assert!(ask("Proceed?", answer, io::sink()).unwrap());
    }
}
