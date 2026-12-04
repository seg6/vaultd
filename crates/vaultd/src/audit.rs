//! The decision log.
//!
//! Records are chained with an HMAC under a key that does not depend on the
//! store being unlocked, so refusals while locked are logged too. Each record
//! is also sent to the journal, which the user cannot rewrite.

use std::fmt::Write;
use std::os::unix::net::UnixDatagram;

use vaultd_proto::frame::{decode, encode};
use vaultd_proto::{AuditEntry, AuditRecord, AuditVerifyReply};

use crate::crypto;
use crate::db::AuditRow;
use crate::error::Result;
use crate::secmem::Key;
use crate::vault::{Vault, now};

const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

pub struct Audit {
    journal: Option<UnixDatagram>,
}

fn chain(key: &Key, previous: &[u8], seq: u64, ts: i64, record: &[u8]) -> [u8; 32] {
    crypto::mac(
        key,
        &[previous, &seq.to_le_bytes(), &ts.to_le_bytes(), record],
    )
}

impl Audit {
    pub fn new(journal: bool) -> Audit {
        Audit {
            journal: journal.then(|| UnixDatagram::unbound().ok()).flatten(),
        }
    }

    /// Appends a record. Before the store exists there is no chain key, and
    /// the record only reaches the journal.
    pub fn append(&self, vault: &Vault, record: &AuditRecord) -> Result<()> {
        self.to_journal(record);
        let Some(key) = vault.audit_key() else {
            return Ok(());
        };
        let bytes = encode(record)?;
        let last = vault.db().audit_last()?;
        let (seq, previous) = match &last {
            Some(row) => (row.seq + 1, row.mac.as_slice()),
            None => (1, [0u8; 32].as_slice()),
        };
        let ts = now();
        vault.db().audit_append(&AuditRow {
            seq,
            ts,
            mac: chain(key, previous, seq, ts, &bytes).to_vec(),
            record: bytes.to_vec(),
        })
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
        };
        let Some(key) = vault.audit_key() else {
            return Ok(reply);
        };
        let mut previous = [0u8; 32].to_vec();
        vault.db().audit_walk(|row| {
            let expected = chain(key, &previous, row.seq, row.ts, &row.record);
            if row.seq != reply.records + 1 || !crypto::mac_eq(&expected, &row.mac) {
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

    fn to_journal(&self, record: &AuditRecord) {
        let Some(socket) = &self.journal else {
            return;
        };
        let quiet = matches!(record.outcome.as_str(), "ok" | "released" | "granted");
        let loud = record
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("notify"));
        let priority = if quiet && !loud { 6 } else { 4 };

        let mut message = format!("{} {}", record.event, record.outcome);
        if let Some(subject) = &record.subject {
            let _ = write!(
                message,
                " for {} ({}, pid {})",
                subject.exe, subject.class, subject.pid
            );
        }
        if let Some(detail) = &record.detail {
            let _ = write!(message, ": {detail}");
        }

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
        let _ = socket.send_to(datagram.as_bytes(), JOURNAL_SOCKET);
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
        }
    }

    #[test]
    fn the_chain_notices_edits_and_gaps() {
        let (dir, mut vault, _code, _default) = new_vault("audit");
        let audit = Audit::new(false);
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
}
