//! The decision log.
//!
//! Records are chained with an HMAC under a key that does not depend on the
//! store being unlocked, so refusals while locked are logged too. Each record
//! is also sent to the journal, which the user cannot rewrite.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;

use vaultd_proto::frame::{decode, encode};
use vaultd_proto::{AuditEntry, AuditRecord, AuditVerifyReply, shown};

use crate::crypto;
use crate::db::AuditRow;
use crate::error::{Error, Result};
use crate::secmem::Key;
use crate::vault::{Vault, now};

/// Where journald takes records.
pub const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

#[derive(Clone)]
pub struct Audit {
    /// The socket records are copied to, and one to send them from.
    journal: Option<(std::sync::Arc<UnixDatagram>, PathBuf)>,
}

fn chain(key: &Key, previous: &[u8], seq: u64, ts: i64, record: &[u8]) -> [u8; 32] {
    crypto::mac(
        key,
        &[previous, &seq.to_le_bytes(), &ts.to_le_bytes(), record],
    )
}

/// Where in `meta` the start of the chain is kept once old records have
/// been removed: the number of the last one removed and its chain value.
const BASE: &str = "audit_base";

/// The record the chain continues from: its number and chain value. Zero
/// and zeros for a log nothing was ever removed from.
fn base(vault: &Vault) -> Result<(u64, Vec<u8>)> {
    match vault.db().meta_get(BASE)? {
        None => Ok((0, vec![0u8; 32])),
        Some(bytes) => match bytes.split_first_chunk::<8>() {
            Some((seq, mac)) if mac.len() == 32 => Ok((u64::from_le_bytes(*seq), mac.to_vec())),
            _ => Err(Error::Corrupt("audit log")),
        },
    }
}

impl Audit {
    pub fn new(journal: Option<PathBuf>) -> Audit {
        Audit {
            journal: journal.and_then(|to| {
                let socket = UnixDatagram::unbound().ok()?;
                // A journal that has stopped reading holds only so many
                // records for one socket, and the next send would wait
                // for room that may never come.
                socket.set_nonblocking(true).ok()?;
                Some((std::sync::Arc::new(socket), to))
            }),
        }
    }

    /// Appends a record. Before the store exists there is no chain key, and
    /// the record only reaches the journal.
    pub fn append(&self, vault: &Vault, record: &AuditRecord) -> Result<()> {
        self.append_at(vault, record, now())
    }

    fn append_at(&self, vault: &Vault, record: &AuditRecord, ts: i64) -> Result<()> {
        let Some(key) = vault.audit_key() else {
            self.to_journal(record, None);
            return Ok(());
        };
        let seq = self.chain_append(vault, key, record, ts)?;
        if self.journal.is_some() {
            let store = vault.store_name();
            let audit = self.clone();
            let record = record.clone();
            vault.db().after_commit(move || {
                audit.to_journal(&record, store.as_deref().map(|name| (name, seq)));
            });
        }
        Ok(())
    }

    fn chain_append(&self, vault: &Vault, key: &Key, record: &AuditRecord, ts: i64) -> Result<u64> {
        let bytes = encode(record)?;
        let (last, previous) = match vault.db().audit_last()? {
            Some(row) => (row.seq, row.mac),
            None => base(vault)?,
        };
        let seq = last + 1;
        let previous = previous.as_slice();
        vault.db().audit_append(&AuditRow {
            seq,
            ts,
            mac: chain(key, previous, seq, ts, &bytes).to_vec(),
            record: bytes.to_vec(),
        })?;
        Ok(seq)
    }

    pub fn page(
        &self,
        vault: &Vault,
        query: vaultd_proto::AuditQuery,
    ) -> Result<vaultd_proto::AuditPage> {
        let pruned_through = base(vault)?.0;
        let through = match query.through {
            Some(high) => high,
            None => vault.db().audit_last()?.map_or(pruned_through, |r| r.seq),
        };
        let rows = vault.db().audit_range(query.after, through)?;
        let mut page = vaultd_proto::AuditPage {
            pruned_through,
            through,
            entries: Vec::new(),
            unreadable: Vec::new(),
            next: None,
        };
        let mut previous = query.after;
        let mut size = 0;
        for (index, row) in rows.into_iter().enumerate() {
            if index == 128 || (index > 0 && size + row.record.len() > vaultd_proto::MAX_REPLY / 4)
            {
                page.next = Some(previous);
                break;
            }
            previous = row.seq;
            size += row.record.len();
            match decode(&row.record) {
                Ok(record) => page.entries.push(AuditEntry {
                    seq: row.seq,
                    ts: row.ts,
                    record,
                    labels: BTreeMap::new(),
                }),
                Err(_) => page.unreadable.push(row.seq),
            }
        }
        Ok(page)
    }

    pub fn tail(&self, vault: &Vault, count: u32) -> Result<Vec<AuditEntry>> {
        let rows = vault.db().audit_tail(count.min(10_000))?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                Some(AuditEntry {
                    seq: row.seq,
                    ts: row.ts,
                    record: decode(&row.record).ok()?,
                    labels: BTreeMap::new(),
                })
            })
            .collect())
    }

    /// Walks the whole chain. Reports the first record that was altered,
    /// reordered, or follows a gap.
    pub fn verify(&self, vault: &Vault) -> Result<AuditVerifyReply> {
        let mut reply = AuditVerifyReply {
            ok: true,
            records: 0,
            first_bad: None,
            last: None,
            store: None,
        };
        let Some(key) = vault.audit_key() else {
            return Ok(reply);
        };
        let (pruned, mut previous) = base(vault)?;
        reply.store = vault.store_name();
        reply.last = Some(vault.db().audit_last()?.map_or(pruned, |row| row.seq));
        vault.db().audit_walk(|row| {
            let expected = chain(key, &previous, row.seq, row.ts, &row.record);
            if row.seq != pruned + reply.records + 1 || !crypto::mac_eq(&expected, &row.mac) {
                reply.ok = false;
                reply.first_bad = Some(row.seq);
                return false;
            }
            reply.records += 1;
            previous = row.mac;
            true
        })?;
        Ok(reply)
    }

    /// Removes records older than `keep_secs` and notes where the chain
    /// starts now, so what is left still verifies. Returns how many went.
    pub fn prune(&self, vault: &Vault, keep_secs: i64) -> Result<u64> {
        if vault.audit_key().is_none() {
            return Ok(0);
        }
        let before = now().saturating_sub(keep_secs);
        // The usual case, answered from the first row: nothing is that old.
        if vault.db().audit_oldest()?.is_none_or(|ts| ts >= before) {
            return Ok(0);
        }
        let Some(last_old) = vault.db().audit_last_before(before)? else {
            return Ok(0);
        };
        let mut start = last_old.seq.to_le_bytes().to_vec();
        start.extend_from_slice(&last_old.mac);
        vault.db().transaction(|db| {
            db.meta_set(BASE, &start)?;
            let removed = db.audit_delete_through(last_old.seq)?;
            let mut record = AuditRecord {
                portal: None,
                event: "AuditPrune".into(),
                outcome: "ok".into(),
                subject: None,
                channel: None,
                items: Vec::new(),
                collection: None,
                op: None,
                level: None,
                grant: None,
                detail: None,
                notify: false,
            };
            record.detail = Some(format!(
                "records {} to {}",
                last_old.seq.saturating_sub(removed) + 1,
                last_old.seq
            ));
            self.append(vault, &record)?;
            Ok(removed)
        })
    }

    /// Sends a copy to the journal. `numbered` is the store and the
    /// record's number in its chain, for a record the chain kept.
    fn to_journal(&self, record: &AuditRecord, numbered: Option<(&str, u64)>) {
        let Some((socket, journal)) = &self.journal else {
            return;
        };
        let quiet = matches!(record.outcome.as_str(), "ok" | "released" | "granted");
        let priority = if quiet && !record.notify { 6 } else { 4 };
        // The words of `vaultctl audit tail`, with ids alone. The whole
        // path, the pid and the rest are in the fields below.
        let message = shown::journal(record);

        let mut datagram = String::new();
        let mut field = |name: &str, value: &str| {
            // The plain form of the protocol is one line per field.
            let value: String = value
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let _ = writeln!(datagram, "{name}={value}");
        };
        field("MESSAGE", &message);
        field("PRIORITY", &priority.to_string());
        field("SYSLOG_IDENTIFIER", "vaultd");
        field("VAULTD_EVENT", &record.event);
        field("VAULTD_OUTCOME", &record.outcome);
        if let Some((store, seq)) = numbered {
            field("VAULTD_STORE", store);
            field("VAULTD_SEQ", &seq.to_string());
        }
        if let Some(subject) = &record.subject {
            field("VAULTD_SUBJECT_EXE", &subject.exe);
            field("VAULTD_SUBJECT_CLASS", &subject.class.to_string());
            field("VAULTD_SUBJECT_PID", &subject.pid.to_string());
            field("VAULTD_SUBJECT_INSTANCE", &subject.instance.to_string());
            if let Some(package) = &subject.package {
                field("VAULTD_SUBJECT_PACKAGE", package);
            }
            if let Some(digest) = &subject.sha256 {
                field("VAULTD_SUBJECT_SHA256", digest);
            }
        }
        for item in &record.items {
            field("VAULTD_ITEM", &item.to_string());
        }
        if let Some(grant) = &record.grant {
            field("VAULTD_GRANT", &grant.to_string());
        }
        // Losing the copy must not block the store; the chained log is the
        // record of truth.
        let _ = socket.send_to(datagram.as_bytes(), journal);
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use vaultd_proto::{Id, Op};

    use super::*;
    use crate::vault::tests::new_vault;

    fn record(event: &str) -> AuditRecord {
        AuditRecord {
            portal: None,
            event: event.into(),
            outcome: "released".into(),
            subject: None,
            channel: None,
            items: vec![Id::random()],
            collection: None,
            op: Some(Op::Read),
            level: None,
            grant: None,
            detail: None,
            notify: false,
        }
    }

    #[test]
    fn a_journal_that_reads_nothing_does_not_hold_the_store_up() {
        let dir = std::env::temp_dir().join(format!("vaultd-journal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("journal");
        let _ = std::fs::remove_file(&path);
        // Bound and never read: what journald is while it is stopped.
        let _journal = UnixDatagram::bind(&path).unwrap();
        let audit = Audit::new(Some(path));

        let (done, waited) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // More than the kernel queues for one socket anywhere: 10 where
            // nothing raised the limit, 512 on most installed systems.
            for _ in 0..2000 {
                audit.to_journal(&record("item.read"), None);
            }
            let _ = done.send(());
        });
        let finished = waited.recv_timeout(std::time::Duration::from_secs(20));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(finished.is_ok(), "sending to a full journal waited");
    }

    #[test]
    fn the_journal_gets_the_table_words_and_a_warning_when_policy_asks() {
        let dir = std::env::temp_dir().join(format!("vaultd-journal-words-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("journal");
        let _ = std::fs::remove_file(&path);
        let journal = UnixDatagram::bind(&path).unwrap();
        let audit = Audit::new(Some(path));
        let fields = |record: &AuditRecord| {
            audit.to_journal(record, None);
            let mut buf = [0u8; 4096];
            let n = journal.recv(&mut buf).unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        };

        let mut read = record("GetSecret");
        read.items = vec![Id([0x26; 16])];
        // A tag that only reads like the old marker decides nothing.
        read.detail = Some("run notify-send".into());
        let quiet = fields(&read);
        assert!(
            quiet.contains("MESSAGE=read ok vaultd: 262626262626, run notify-send\n"),
            "{quiet}"
        );
        assert!(quiet.contains("PRIORITY=6\n"), "{quiet}");

        read.notify = true;
        assert!(fields(&read).contains("PRIORITY=4\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_journal_copy_carries_the_numbers_the_chain_gave() {
        let (dir, vault, _code, _default) = new_vault("audit-numbers");
        let path = dir.0.join("journal");
        let journal = UnixDatagram::bind(&path).unwrap();
        let audit = Audit::new(Some(path));
        let store = vault.store_name().unwrap();
        for expected in 1..=2u64 {
            audit.append(&vault, &record("GetSecret")).unwrap();
            let mut buf = [0u8; 4096];
            let n = journal.recv(&mut buf).unwrap();
            let fields = String::from_utf8_lossy(&buf[..n]);
            assert!(
                fields.contains(&format!("VAULTD_SEQ={expected}\n")),
                "{fields}"
            );
            assert!(
                fields.contains(&format!("VAULTD_STORE={store}\n")),
                "{fields}"
            );
        }

        // Cutting the newest record leaves a chain that verifies, and a
        // last number below the one the journal saw.
        let raw = Connection::open(dir.0.join("store.db")).unwrap();
        raw.execute("DELETE FROM audit WHERE seq = 2", []).unwrap();
        let verdict = audit.verify(&vault).unwrap();
        assert!(verdict.ok);
        assert_eq!(verdict.last, Some(1));
        assert_eq!(verdict.store.as_deref(), Some(store.as_str()));
    }

    #[test]
    fn history_pages_are_pinned_across_appends_and_report_damage() {
        let (dir, vault, _, _) = new_vault("audit-pages");
        let audit = Audit::new(None);
        let sample = record("GetSecret");
        for _ in 0..10_010 {
            audit.append(&vault, &sample).unwrap();
        }
        let raw = Connection::open(dir.0.join("store.db")).unwrap();
        raw.execute("UPDATE audit SET record=x'ff' WHERE seq=141", [])
            .unwrap();
        let mut after = 0;
        let mut through = None;
        let mut bad = Vec::new();
        let mut count = 0;
        loop {
            let page = audit
                .page(&vault, vaultd_proto::AuditQuery { after, through })
                .unwrap();
            if through.is_none() {
                through = Some(page.through);
                audit.append(&vault, &sample).unwrap();
            }
            assert_eq!(page.through, 10_010);
            bad.extend(page.unreadable);
            assert!(
                page.entries
                    .iter()
                    .all(|e| e.seq > after && e.seq <= page.through)
            );
            count += page.entries.len();
            let Some(next) = page.next else { break };
            assert!(next > after);
            after = next;
        }
        assert_eq!(count, 10_009);
        assert_eq!(bad, [141]);
    }

    #[test]
    fn the_chain_notices_edits_and_gaps() {
        let (dir, mut vault, _code, _default) = new_vault("audit");
        let audit = Audit::new(None);
        for event in ["GetSecret", "DeleteItem", "GetSecret"] {
            audit.append(&vault, &record(event)).unwrap();
        }
        // Records are written while locked as well.
        vault.lock();
        audit.append(&vault, &record("Unlock")).unwrap();

        let verdict = audit.verify(&vault).unwrap();
        assert!(verdict.ok);
        assert_eq!(verdict.records, 4);
        let tail = audit.tail(&vault, 2).unwrap();
        assert_eq!(tail.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 4]);
        assert_eq!(tail[1].record.event, "Unlock");

        let raw = Connection::open(dir.0.join("store.db")).unwrap();
        raw.execute("UPDATE audit SET ts = ts + 1 WHERE seq = 2", [])
            .unwrap();
        let verdict = audit.verify(&vault).unwrap();
        assert!(!verdict.ok);
        assert_eq!(verdict.first_bad, Some(2));

        raw.execute("UPDATE audit SET ts = ts - 1 WHERE seq = 2", [])
            .unwrap();
        assert!(audit.verify(&vault).unwrap().ok);
        raw.execute("DELETE FROM audit WHERE seq = 3", []).unwrap();
        assert_eq!(audit.verify(&vault).unwrap().first_bad, Some(4));
    }

    #[test]
    fn old_records_go_and_the_rest_still_verifies() {
        let (dir, vault, _code, _default) = new_vault("audit-prune");
        let audit = Audit::new(None);
        let day = 24 * 60 * 60;
        let today = now();
        for age in [400, 399, 30, 1] {
            audit
                .append_at(&vault, &record("GetSecret"), today - age * day)
                .unwrap();
        }

        // Nothing is as old as that.
        assert_eq!(audit.prune(&vault, 500 * day).unwrap(), 0);
        assert_eq!(audit.verify(&vault).unwrap().records, 4);

        assert_eq!(audit.prune(&vault, 365 * day).unwrap(), 2);
        let verdict = audit.verify(&vault).unwrap();
        assert!(verdict.ok, "{verdict:?}");
        // The two that were kept, and the note that the others went.
        assert_eq!(verdict.records, 3);
        let tail = audit.tail(&vault, 10).unwrap();
        assert_eq!(tail.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 4, 5]);
        assert_eq!(tail[2].record.event, "AuditPrune");

        // Records keep their numbers, and what is left is still a chain:
        // an edit or a gap shows as before.
        let raw = Connection::open(dir.0.join("store.db")).unwrap();
        raw.execute("DELETE FROM audit WHERE seq = 3", []).unwrap();
        assert_eq!(audit.verify(&vault).unwrap().first_bad, Some(4));
    }

    #[test]
    fn a_log_that_was_emptied_goes_on_where_it_stopped() {
        let (_dir, vault, _code, _default) = new_vault("audit-empty");
        let audit = Audit::new(None);
        let long_ago = now() - 1000;
        for _ in 0..3 {
            audit
                .append_at(&vault, &record("GetSecret"), long_ago)
                .unwrap();
        }
        assert_eq!(audit.prune(&vault, 10).unwrap(), 3);
        audit.append(&vault, &record("GetSecret")).unwrap();

        let verdict = audit.verify(&vault).unwrap();
        assert!(verdict.ok, "{verdict:?}");
        let tail = audit.tail(&vault, 10).unwrap();
        assert_eq!(tail.iter().map(|e| e.seq).collect::<Vec<_>>(), [4, 5]);
    }

    #[test]
    fn review_clock_correction_keeps_recent_entries() {
        let (_dir, vault, _, _) = new_vault("review-prune");
        let audit = Audit::new(None);
        let day = 86400;
        for age in [400, 1, 399, 2] {
            audit
                .append_at(&vault, &record("GetSecret"), now() - day * age)
                .unwrap();
        }
        let count = audit.prune(&vault, 365 * day).unwrap();
        assert_eq!(count, 1);
        assert!(audit.verify(&vault).unwrap().ok);
        assert_eq!(audit.tail(&vault, 10).unwrap()[0].seq, 2);
    }

    #[test]
    fn review_journal_does_not_number_uncommitted_events() {
        let (dir, vault, _, _) = new_vault("review-rollback");
        let path = dir.0.join("journal");
        let j = UnixDatagram::bind(&path).unwrap();
        j.set_nonblocking(true).unwrap();
        let audit = Audit::new(Some(path));
        let result = vault.db().transaction(|_| {
            audit.append(&vault, &record("GetSecret"))?;
            Err::<(), _>(crate::error::Error::invalid("rollback"))
        });
        assert!(result.is_err());
        assert_eq!(audit.verify(&vault).unwrap().records, 0);
        let mut buf = [0u8; 4096];
        if let Ok(n) = j.recv(&mut buf) {
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(!text.contains("VAULTD_SEQ="), "{text}");
        }
    }
}
