//! The SQLite file. This layer stores and fetches rows; it never sees a key
//! or a plaintext.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use vaultd_proto::Id;

use crate::error::Result;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS keyslots (
    id          BLOB PRIMARY KEY,
    target_kind INTEGER NOT NULL,
    target_id   BLOB,
    type        INTEGER NOT NULL,
    params      BLOB NOT NULL,
    wrapped     BLOB NOT NULL,
    label       TEXT NOT NULL,
    created     INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS collections (
    id         BLOB PRIMARY KEY,
    version    INTEGER NOT NULL,
    protection INTEGER NOT NULL,
    metadata   INTEGER NOT NULL,
    meta_ct    BLOB NOT NULL
) WITHOUT ROWID;

-- A cache of the aliases recorded inside each collection's encrypted
-- metadata, so an alias resolves while the store is locked.
CREATE TABLE IF NOT EXISTS aliases (
    name          TEXT PRIMARY KEY,
    collection_id BLOB NOT NULL REFERENCES collections(id) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS items (
    id            BLOB PRIMARY KEY,
    collection_id BLOB NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    version       INTEGER NOT NULL,
    meta_ct       BLOB NOT NULL,
    secret_ct     BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS items_collection ON items(collection_id);

CREATE TABLE IF NOT EXISTS attr_tags (
    tag     BLOB NOT NULL,
    item_id BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    PRIMARY KEY (tag, item_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS attr_tags_item ON attr_tags(item_id);

CREATE TABLE IF NOT EXISTS grants (
    id        BLOB PRIMARY KEY,
    version   INTEGER NOT NULL,
    ct        BLOB NOT NULL,
    last_used INTEGER NOT NULL DEFAULT 0,
    uses      INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sealed (
    name       TEXT PRIMARY KEY,
    generation INTEGER NOT NULL,
    ct         BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS audit (
    seq    INTEGER PRIMARY KEY,
    ts     INTEGER NOT NULL,
    record BLOB NOT NULL,
    mac    BLOB NOT NULL
);
";

pub const FORMAT_VERSION: u8 = 1;

pub const SLOT_PASSWORD: i64 = 0;
pub const SLOT_FIDO2: i64 = 1;
pub const SLOT_RECOVERY: i64 = 2;
pub const SLOT_MASTER: i64 = 3;

pub const TARGET_STORE: i64 = 0;
pub const TARGET_COLLECTION: i64 = 1;

pub struct Keyslot {
    pub id: Id,
    pub target_kind: i64,
    pub target_id: Option<Id>,
    pub kind: i64,
    pub params: Vec<u8>,
    pub wrapped: Vec<u8>,
    pub label: String,
    pub created: i64,
}

pub struct CollectionRow {
    pub id: Id,
    pub version: u64,
    pub protection: i64,
    pub metadata: i64,
    pub meta_ct: Vec<u8>,
}

pub struct ItemRow {
    pub id: Id,
    pub collection: Id,
    pub version: u64,
    pub meta_ct: Vec<u8>,
    pub secret_ct: Vec<u8>,
}

pub struct GrantRow {
    pub id: Id,
    pub ct: Vec<u8>,
    pub last_used: i64,
    pub uses: u64,
}

pub struct AuditRow {
    pub seq: u64,
    pub ts: i64,
    pub record: Vec<u8>,
    pub mac: Vec<u8>,
}

pub struct Db {
    conn: Connection,
}

fn id_at(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Id> {
    let bytes: Vec<u8> = row.get(index)?;
    Id::from_slice(&bytes).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Blob,
            "identifier is not 16 bytes".into(),
        )
    })
}

impl Db {
    /// Opens or creates the database, readable by its owner only.
    pub fn open(path: &Path) -> Result<Db> {
        // Create the file ourselves so its mode never depends on the umask;
        // SQLite gives its journal files the same mode as the database.
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;

        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        // Overwrite deleted rows instead of leaving them in free pages.
        conn.pragma_update(None, "secure_delete", "ON")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Db { conn })
    }

    /// Runs `work` in one transaction, rolling back if it fails.
    pub fn transaction<T>(&mut self, work: impl FnOnce(&Db) -> Result<T>) -> Result<T> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match work(self) {
            Ok(value) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(value)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    // --- meta ---

    pub fn meta_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn meta_set(&self, key: &str, value: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    // --- keyslots ---

    pub fn keyslot_insert(&self, slot: &Keyslot) -> Result<()> {
        self.conn.execute(
            "INSERT INTO keyslots (id, target_kind, target_id, type, params, wrapped, label, created)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                slot.id.as_bytes(),
                slot.target_kind,
                slot.target_id.as_ref().map(|id| id.as_bytes().to_vec()),
                slot.kind,
                slot.params,
                slot.wrapped,
                slot.label,
                slot.created
            ],
        )?;
        Ok(())
    }

    pub fn keyslots(&self, target_kind: i64) -> Result<Vec<Keyslot>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, target_kind, target_id, type, params, wrapped, label, created
             FROM keyslots WHERE target_kind = ?1 ORDER BY created, id",
        )?;
        let rows = stmt.query_map([target_kind], |r| {
            let target: Option<Vec<u8>> = r.get(2)?;
            Ok(Keyslot {
                id: id_at(r, 0)?,
                target_kind: r.get(1)?,
                target_id: target.as_deref().and_then(Id::from_slice),
                kind: r.get(3)?,
                params: r.get(4)?,
                wrapped: r.get(5)?,
                label: r.get(6)?,
                created: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn keyslots_delete_kind(&self, target_kind: i64, kind: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM keyslots WHERE target_kind = ?1 AND type = ?2",
            params![target_kind, kind],
        )?;
        Ok(())
    }

    pub fn keyslots_delete_target(&self, target: &Id) -> Result<()> {
        self.conn.execute(
            "DELETE FROM keyslots WHERE target_id = ?1",
            [target.as_bytes()],
        )?;
        Ok(())
    }

    // --- collections ---

    pub fn collection_put(&self, row: &CollectionRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO collections (id, version, protection, metadata, meta_ct)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (id) DO UPDATE SET
                 version = excluded.version,
                 protection = excluded.protection,
                 metadata = excluded.metadata,
                 meta_ct = excluded.meta_ct",
            params![
                row.id.as_bytes(),
                row.version as i64,
                row.protection,
                row.metadata,
                row.meta_ct
            ],
        )?;
        Ok(())
    }

    fn collection_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<CollectionRow> {
        Ok(CollectionRow {
            id: id_at(r, 0)?,
            version: r.get::<_, i64>(1)? as u64,
            protection: r.get(2)?,
            metadata: r.get(3)?,
            meta_ct: r.get(4)?,
        })
    }

    pub fn collection(&self, id: &Id) -> Result<Option<CollectionRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, version, protection, metadata, meta_ct FROM collections WHERE id = ?1",
                [id.as_bytes()],
                Self::collection_from,
            )
            .optional()?)
    }

    pub fn collections(&self) -> Result<Vec<CollectionRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, version, protection, metadata, meta_ct FROM collections ORDER BY id",
        )?;
        let rows = stmt.query_map([], Self::collection_from)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn collection_delete(&self, id: &Id) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM collections WHERE id = ?1", [id.as_bytes()])?
            > 0)
    }

    pub fn collection_count(&self) -> Result<u64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM collections", [], |r| {
                r.get::<_, i64>(0)
            })? as u64)
    }

    // --- aliases ---

    pub fn alias_get(&self, name: &str) -> Result<Option<Id>> {
        Ok(self
            .conn
            .query_row(
                "SELECT collection_id FROM aliases WHERE name = ?1",
                [name],
                |r| id_at(r, 0),
            )
            .optional()?)
    }

    pub fn aliases_of(&self, collection: &Id) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name FROM aliases WHERE collection_id = ?1 ORDER BY name")?;
        let rows = stmt.query_map([collection.as_bytes()], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn aliases_replace(&self, aliases: &[(String, Id)]) -> Result<()> {
        self.conn.execute("DELETE FROM aliases", [])?;
        let mut stmt = self
            .conn
            .prepare("INSERT OR REPLACE INTO aliases (name, collection_id) VALUES (?1, ?2)")?;
        for (name, id) in aliases {
            stmt.execute(params![name, id.as_bytes()])?;
        }
        Ok(())
    }

    // --- items ---

    pub fn item_put(&self, row: &ItemRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO items (id, collection_id, version, meta_ct, secret_ct)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (id) DO UPDATE SET
                 version = excluded.version,
                 meta_ct = excluded.meta_ct,
                 secret_ct = excluded.secret_ct",
            params![
                row.id.as_bytes(),
                row.collection.as_bytes(),
                row.version as i64,
                row.meta_ct,
                row.secret_ct
            ],
        )?;
        Ok(())
    }

    pub fn item(&self, id: &Id) -> Result<Option<ItemRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, collection_id, version, meta_ct, secret_ct FROM items WHERE id = ?1",
                [id.as_bytes()],
                |r| {
                    Ok(ItemRow {
                        id: id_at(r, 0)?,
                        collection: id_at(r, 1)?,
                        version: r.get::<_, i64>(2)? as u64,
                        meta_ct: r.get(3)?,
                        secret_ct: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn item_collection(&self, id: &Id) -> Result<Option<Id>> {
        Ok(self
            .conn
            .query_row(
                "SELECT collection_id FROM items WHERE id = ?1",
                [id.as_bytes()],
                |r| id_at(r, 0),
            )
            .optional()?)
    }

    pub fn item_ids(&self, collection: &Id) -> Result<Vec<Id>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM items WHERE collection_id = ?1 ORDER BY id")?;
        let rows = stmt.query_map([collection.as_bytes()], |r| id_at(r, 0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn item_delete(&self, id: &Id) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM items WHERE id = ?1", [id.as_bytes()])?
            > 0)
    }

    pub fn item_count(&self, collection: Option<&Id>) -> Result<u64> {
        let count: i64 = match collection {
            Some(id) => self.conn.query_row(
                "SELECT COUNT(*) FROM items WHERE collection_id = ?1",
                [id.as_bytes()],
                |r| r.get(0),
            )?,
            None => self
                .conn
                .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))?,
        };
        Ok(count as u64)
    }

    // --- attribute tags ---

    pub fn tags_replace(&self, item: &Id, tags: &[[u8; 16]]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM attr_tags WHERE item_id = ?1",
            [item.as_bytes()],
        )?;
        let mut stmt = self
            .conn
            .prepare("INSERT OR IGNORE INTO attr_tags (tag, item_id) VALUES (?1, ?2)")?;
        for tag in tags {
            stmt.execute(params![&tag[..], item.as_bytes()])?;
        }
        Ok(())
    }

    /// Items carrying one tag, optionally within one collection.
    pub fn items_with_tag(&self, tag: &[u8; 16], collection: Option<&Id>) -> Result<Vec<(Id, Id)>> {
        let mut stmt = self.conn.prepare(
            "SELECT i.id, i.collection_id FROM attr_tags t JOIN items i ON i.id = t.item_id
             WHERE t.tag = ?1 AND (?2 IS NULL OR i.collection_id = ?2) ORDER BY i.id",
        )?;
        let rows = stmt.query_map(
            params![&tag[..], collection.map(|id| id.as_bytes().to_vec())],
            |r| Ok((id_at(r, 0)?, id_at(r, 1)?)),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn item_tag_count(&self, item: &Id) -> Result<u64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM attr_tags WHERE item_id = ?1",
            [item.as_bytes()],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    /// Every item, optionally within one collection.
    pub fn all_items(&self, collection: Option<&Id>) -> Result<Vec<(Id, Id)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, collection_id FROM items
             WHERE (?1 IS NULL OR collection_id = ?1) ORDER BY id",
        )?;
        let rows = stmt.query_map(params![collection.map(|id| id.as_bytes().to_vec())], |r| {
            Ok((id_at(r, 0)?, id_at(r, 1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // --- grants ---

    pub fn grant_put(&self, id: &Id, ct: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO grants (id, version, ct) VALUES (?1, 0, ?2)
             ON CONFLICT (id) DO UPDATE SET ct = excluded.ct",
            params![id.as_bytes(), ct],
        )?;
        Ok(())
    }

    pub fn grants(&self) -> Result<Vec<GrantRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, ct, last_used, uses FROM grants ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok(GrantRow {
                id: id_at(r, 0)?,
                ct: r.get(1)?,
                last_used: r.get(2)?,
                uses: r.get::<_, i64>(3)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn grant_touch(&self, id: &Id, now: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE grants SET last_used = ?2, uses = uses + 1 WHERE id = ?1",
            params![id.as_bytes(), now],
        )?;
        Ok(())
    }

    pub fn grant_delete(&self, id: &Id) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM grants WHERE id = ?1", [id.as_bytes()])?
            > 0)
    }

    // --- sealed blobs ---

    pub fn sealed_get(&self, name: &str) -> Result<Option<(u64, Vec<u8>)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT generation, ct FROM sealed WHERE name = ?1",
                [name],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn sealed_put(&self, name: &str, generation: u64, ct: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sealed (name, generation, ct) VALUES (?1, ?2, ?3)
             ON CONFLICT (name) DO UPDATE SET generation = excluded.generation, ct = excluded.ct",
            params![name, generation as i64, ct],
        )?;
        Ok(())
    }

    // --- audit ---

    pub fn audit_append(&self, row: &AuditRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO audit (seq, ts, record, mac) VALUES (?1, ?2, ?3, ?4)",
            params![row.seq as i64, row.ts, row.record, row.mac],
        )?;
        Ok(())
    }

    fn audit_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRow> {
        Ok(AuditRow {
            seq: r.get::<_, i64>(0)? as u64,
            ts: r.get(1)?,
            record: r.get(2)?,
            mac: r.get(3)?,
        })
    }

    pub fn audit_last(&self) -> Result<Option<AuditRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT seq, ts, record, mac FROM audit ORDER BY seq DESC LIMIT 1",
                [],
                Self::audit_from,
            )
            .optional()?)
    }

    /// The newest `count` records, oldest first.
    pub fn audit_tail(&self, count: u32) -> Result<Vec<AuditRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, ts, record, mac FROM
                 (SELECT seq, ts, record, mac FROM audit ORDER BY seq DESC LIMIT ?1)
             ORDER BY seq",
        )?;
        let rows = stmt.query_map([count], Self::audit_from)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Calls `visit` for every record in order, stopping when it returns false.
    pub fn audit_walk(&self, mut visit: impl FnMut(AuditRow) -> bool) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare("SELECT seq, ts, record, mac FROM audit ORDER BY seq")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if !visit(Self::audit_from(row)?) {
                break;
            }
        }
        Ok(())
    }
}
