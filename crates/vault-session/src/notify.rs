//! Desktop notifications for the core's alerts.
//!
//! The core tells the front end of a record a rule marked with `notify`,
//! and of a program that read many secrets in a short time. They are
//! shown through `org.freedesktop.Notifications`, which every desktop's
//! notification daemon answers.

use std::collections::HashMap;

use vaultd_proto::{Alert, AuditRecord, shown};
use zbus::blocking::Connection;
use zbus::message::{Flags, Message};
use zbus::zvariant::Value;

const NAME: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";

/// Urgency hint values of the specification.
const NORMAL: u8 = 1;
const CRITICAL: u8 = 2;

/// Shows an alert. Nothing waits for the notification daemon, which may
/// be slow or absent: the call expects no reply.
pub fn show(bus: &Connection, alert: &Alert) {
    let (summary, body) = words(alert);
    let urgency = if alert.record.event == "Sweep" {
        CRITICAL
    } else {
        NORMAL
    };
    let hints = HashMap::from([("urgency", Value::from(urgency))]);
    let actions: Vec<&str> = Vec::new();
    let sent = Message::method_call(PATH, "Notify")
        .and_then(|call| call.destination(NAME))
        .and_then(|call| call.interface(NAME))
        .and_then(|call| call.with_flags(Flags::NoReplyExpected))
        .and_then(|call| {
            call.build(&(
                "vaultd",
                0u32,
                "dialog-password",
                summary.as_str(),
                body.as_str(),
                actions,
                hints,
                -1i32,
            ))
        })
        .and_then(|message| bus.send(&message));
    if let Err(err) = sent {
        eprintln!("vault-session: cannot show a notification: {err}");
    }
}

/// The notification's summary and body.
pub fn words(alert: &Alert) -> (String, String) {
    let record = &alert.record;
    let program = vaultd_proto::application::actor_name(record);
    let items = named(alert);
    if record.event == "Sweep" {
        let summary = format!("{program} is reading many secrets");
        let mut body = format!("It read {} secrets in a minute", record.items.len());
        if !items.is_empty() {
            body.push_str(": ");
            body.push_str(&items);
        }
        body.push_str(". Check `vaultctl audit tail` and its grants.");
        return (summary, body);
    }
    let summary = format!(
        "{program}: {} {}",
        shown::event(record),
        shown::outcome(record)
    );
    let mut details = Vec::new();
    if !items.is_empty() {
        details.push(items);
    }
    details.extend(shown::tags(record));
    if let Some(subject) = &record.subject {
        details.push(subject.exe.clone());
    }
    (summary, details.join(", "))
}

/// The record's items by label where the alert carries one, by short id
/// where not. The collection when there are no items.
fn named(alert: &Alert) -> String {
    let record: &AuditRecord = &alert.record;
    let name = |id| {
        alert
            .labels
            .get(id)
            .map(|label| format!("\u{201c}{label}\u{201d}"))
            .unwrap_or_else(|| shown::short(id))
    };
    let mut names: Vec<String> = record.items.iter().map(name).collect();
    if names.is_empty()
        && let Some(collection) = &record.collection
    {
        names.push(name(collection));
    }
    names.join(", ")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use vaultd_proto::{Class, Id, Op, SubjectSummary};

    use super::*;

    fn record(event: &str, outcome: &str) -> AuditRecord {
        AuditRecord {
            portal: None,
            event: event.into(),
            outcome: outcome.into(),
            subject: Some(SubjectSummary {
                class: Class::UserBinary,
                package: None,
                exe: "/usr/bin/grab".into(),
                sha256: None,
                app_id: None,
                engine: None,
                instance: 1,
                pid: 2,
                uid: 1000,
                unit: None,
                ancestry: Vec::new(),
                flags: Vec::new(),
            }),
            channel: None,
            items: vec![Id([0x11; 16]), Id([0x22; 16])],
            collection: None,
            op: Some(Op::Read),
            level: None,
            grant: None,
            detail: None,
            notify: true,
        }
    }

    #[test]
    fn a_release_names_the_program_and_the_items_it_may() {
        let alert = Alert {
            record: record("GetSecret", "released"),
            labels: BTreeMap::from([(Id([0x11; 16]), "GitHub token".to_owned())]),
        };
        let (summary, body) = words(&alert);
        assert_eq!(summary, "grab: read ok");
        assert_eq!(
            body,
            "\u{201c}GitHub token\u{201d}, 222222222222, /usr/bin/grab"
        );
    }

    #[test]
    fn a_sweep_says_how_many() {
        let mut sweep = record("Sweep", "alarm");
        sweep.detail = Some("2 secrets in 60 seconds".into());
        let (summary, body) = words(&Alert {
            record: sweep,
            labels: BTreeMap::new(),
        });
        assert_eq!(summary, "grab is reading many secrets");
        assert!(body.starts_with("It read 2 secrets in a minute: 111111111111, 222222222222."));
    }
}
