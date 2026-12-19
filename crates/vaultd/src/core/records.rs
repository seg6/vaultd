//! Audit context, journal forwarding, alerts and display labels.

use super::{Cx, State};
use crate::alarm;
use crate::error::Result;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use vaultd_proto::{
    Alert, AuditEntry, AuditRecord, Event, Id, MetadataMode, Op, StoreState, is_private_key,
};

/// How often old audit records are looked for.
const PRUNE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// Words a program supplied, as they go into the log: one line, of a
/// length, with nothing in it that moves or hides what stands around it.
fn said(text: &str) -> String {
    const LONGEST: usize = 200;
    let mut shown: String = text
        .chars()
        .map(|c| {
            let hidden = matches!(
                c,
                '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            );
            if c.is_control() || hidden { '?' } else { c }
        })
        .take(LONGEST)
        .collect();
    if text.chars().count() > LONGEST {
        shown.push('…');
    }
    format!("{shown:?}")
}

/// Words a program supplied, as one tag of a record: [`said`] without
/// the quotes, and with nothing in it that reads as the end of the tag.
pub(super) fn bare(text: &str) -> String {
    let quoted = said(text);
    let inner = quoted
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(&quoted);
    inner.replace(';', "?").replace("\\\"", "\"")
}

pub(crate) fn note(record: &mut AuditRecord, text: impl AsRef<str>) {
    match &mut record.detail {
        Some(detail) => {
            detail.push_str("; ");
            detail.push_str(text.as_ref());
        }
        None => record.detail = Some(text.as_ref().to_owned()),
    }
}

/// How an audit record names the program that passed a request on: by
/// the path of its executable, the same in every record.
pub(crate) fn relayed_by(exe: &str) -> String {
    format!("relayed by {exe}")
}

impl Cx<'_> {
    pub(crate) fn record(&self, event: &str, outcome: &str) -> AuditRecord {
        let mut record = AuditRecord {
            portal: None,
            event: event.to_owned(),
            outcome: outcome.to_owned(),
            subject: Some(self.caller.subject.summary()),
            channel: Some(self.session.channel),
            items: Vec::new(),
            collection: None,
            op: None,
            level: None,
            grant: None,
            detail: None,
            notify: false,
        };
        if let Some(app) = self.caller.portal_app {
            record.portal = Some(vaultd_proto::PortalAttribution {
                app_id: app.to_owned(),
                service_owner: self.caller.portal_owner
                    && vaultd_proto::application::broker(&self.caller.subject.matcher()),
            });
            note(&mut record, "via portal");
        }
        if let Some(relayer) = self.caller.relayer {
            note(&mut record, relayed_by(&relayer.exe));
        }
        record
    }
}

impl State {
    pub(crate) fn log(&self, record: AuditRecord) {
        if let Err(err) = self.record(record) {
            eprintln!("vaultd: cannot write the audit log: {err}");
        }
    }

    /// Writes a record that a change depends on: inside [`State::atomically`]
    /// the change is undone when its record cannot be written.
    pub(crate) fn record(&self, record: AuditRecord) -> Result<()> {
        self.audit.append(&self.vault, &record)?;
        self.written(&record);
        Ok(())
    }

    /// What follows a record: the user hears of one a rule marked, and of
    /// a program that has read many secrets in a short time.
    fn written(&self, record: &AuditRecord) {
        if record.notify {
            // The program, what it did and to what: the same again within
            // a while is not news. A sweep always is.
            let what = format!(
                "{}\0{}\0{}\0{:?}",
                record
                    .subject
                    .as_ref()
                    .map_or("vaultd", vaultd_proto::application::actor),
                record.event,
                record.outcome,
                record.items
            );
            if record.event == "Sweep" || self.repeats.borrow_mut().news(what, Instant::now()) {
                self.alert(record.clone());
            }
        }
        if record.outcome != "released" || record.op != Some(Op::Read) {
            return;
        }
        let Some(subject) = &record.subject else {
            return;
        };
        // A sandboxed app by its id: its path is the runtime's.
        let program = vaultd_proto::application::actor(subject);
        let now = Instant::now();
        for item in &record.items {
            let Some(items) = self.sweeps.borrow_mut().read(program, *item, now) else {
                continue;
            };
            let mut sweep = record.clone();
            sweep.portal = None;
            sweep.event = "Sweep".into();
            sweep.outcome = "alarm".into();
            sweep.detail = Some(format!(
                "{} secrets in {} seconds",
                items.len(),
                alarm::WINDOW.as_secs()
            ));
            sweep.items = items;
            sweep.collection = None;
            sweep.grant = None;
            sweep.level = None;
            sweep.notify = true;
            // Its outcome is not a release, so this does not come back here
            // but for the alert.
            self.log(sweep);
        }
    }

    /// Tells the subscribed front ends, with the labels the user knows the
    /// items by. Never blocks.
    ///
    /// Only labels that are plain text in the store go along: a desktop's
    /// notifications are kept in its history, which no key protects.
    fn alert(&self, record: AuditRecord) {
        let mut labels = BTreeMap::new();
        let open = |collection: &Id| {
            self.vault
                .collection_mode(collection)
                .is_ok_and(|mode| mode == MetadataMode::Open)
        };
        if self.vault.state() == StoreState::Unlocked {
            for id in &record.items {
                let shown = self.vault.item_collection(id).is_ok_and(|c| open(&c));
                if shown
                    && let Ok(meta) = self.vault.item_meta(id)
                    && !is_private_key(&meta.attrs)
                {
                    labels.insert(*id, meta.label);
                }
            }
            if let Some(id) = &record.collection
                && open(id)
                && let Some(label) = self
                    .vault
                    .collection_info(id)
                    .ok()
                    .and_then(|info| info.label)
            {
                labels.insert(*id, label);
            }
        }
        let event = Event::Alert(Box::new(Alert { record, labels }));
        for sink in &self.subscribers {
            sink.push(event.clone());
        }
    }

    /// Drops audit records that are older than they are kept for. Looked
    /// at when the core starts and about once a day after that.
    pub(super) fn prune_audit(&mut self) {
        let Some(keep) = self.audit_keep else {
            return;
        };
        if self.pruned.is_some_and(|at| at.elapsed() < PRUNE_EVERY) {
            return;
        }
        self.pruned = Some(Instant::now());
        let keep = i64::try_from(keep.as_secs()).unwrap_or(i64::MAX);
        if let Err(err) = self.audit.prune(&self.vault, keep) {
            eprintln!("vaultd: cannot remove old audit records: {err}");
        }
    }

    /// Puts the current labels next to audit records, of the items whose
    /// metadata the caller may see and of their collections. Only while
    /// the store is unlocked, and never into the records themselves.
    pub(super) fn label_entries(&self, cx: &Cx<'_>, entries: &mut [AuditEntry]) {
        if self.vault.state() != StoreState::Unlocked {
            return;
        }
        let mut known: BTreeMap<Id, Option<String>> = BTreeMap::new();
        for entry in entries {
            let record = &entry.record;
            for id in &record.items {
                let label = known
                    .entry(*id)
                    .or_insert_with(|| self.item_label(cx, id))
                    .clone();
                if let Some(label) = label {
                    entry.labels.insert(*id, label);
                }
            }
            if let Some(id) = &record.collection {
                let label = known
                    .entry(*id)
                    .or_insert_with(|| {
                        self.vault
                            .collection_info(id)
                            .ok()
                            .and_then(|info| info.label)
                    })
                    .clone();
                if let Some(label) = label {
                    entry.labels.insert(*id, label);
                }
            }
        }
    }

    /// The label of an item that still exists, if the caller may see it.
    fn item_label(&self, cx: &Cx<'_>, id: &Id) -> Option<String> {
        let collection = self.vault.item_collection(id).ok()?;
        let item = self.item_ref(cx, *id, collection).ok()?;
        item.meta.map(|meta| meta.label)
    }
}
