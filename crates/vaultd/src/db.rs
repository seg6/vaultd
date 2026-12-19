//! The SQLite file. This layer stores and fetches rows; it never sees a key
//! or a plaintext.

use std::cell::{Cell, RefCell};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params};
use vaultd_proto::Id;

use crate::error::{Error, Result};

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

/// The format this code writes. It goes up whenever a store written by
/// this version could not be read by the one before.
pub const FORMAT_VERSION: u8 = 3;

/// One step from a format to the next. It runs inside the transaction that
/// brings a store up to date, so it either happens or does not.
pub struct Step {
    pub from: u8,
    pub run: fn(&Connection) -> rusqlite::Result<()>,
}

/// How a store of each older format becomes the next one. A step, once
/// released, is never changed: stores out there have been through it.
///
/// Format 2 notes inside each item which program last wrote its secret,
/// and numbers grants in the order they were given. Both are read where
/// they are and taken as absent where they are not, so no row changes
/// here. The number goes up all the same: a version that knows nothing
/// of the note would write an item back without it, and a permission
/// that was no longer good for the item would be again.
///
/// Format 3 keeps the creator and owner apart from the writer. Older
/// cores would ignore and then erase this boundary. Existing rows stay
/// unassigned until reviewed, so the step only advances the format.
pub const STEPS: &[Step] = &[
    Step {
        from: 1,
        run: |_| Ok(()),
    },
    Step {
        from: 2,
        run: |_| Ok(()),
    },
];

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
    /// How many transactions are open inside one another. Only the
    /// outermost one is SQLite's.
    depth: Cell<u32>,
    /// Set when an inner transaction failed: the outermost one then rolls
    /// back whatever its own work came to.
    failed: Cell<bool>,
    /// `total_changes` when the outermost transaction began.
    changes: Cell<u64>,
    after_commit: RefCell<Vec<Box<dyn FnOnce() + Send>>>,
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

/// Keep the owner available to nested operations while a transaction is
/// active. Only this scope can finish it. An unwind always rolls it back.
struct Transaction<T> {
    owner: T,
    db: fn(&T) -> &Db,
    active: bool,
}

impl<T> Drop for Transaction<T> {
    fn drop(&mut self) {
        if self.active {
            // The caller is already unwinding. Never run commit effects.
            let _ = (self.db)(&self.owner).end(false);
        }
    }
}

/// On failure, tell the owner whether SQLite undid writes or failed to
/// finish the transaction. Either can invalidate cached state.
pub(crate) fn transaction_on<T, R>(
    owner: T,
    db: fn(&T) -> &Db,
    work: impl FnOnce(&mut T) -> Result<R>,
    failed: impl FnOnce(&mut T, bool),
) -> Result<R> {
    db(&owner).begin()?;
    let mut transaction = Transaction {
        owner,
        db,
        active: true,
    };
    let result = work(&mut transaction.owner);
    transaction.active = false;
    match db(&transaction.owner).end(result.is_ok()) {
        Err(err) => {
            failed(&mut transaction.owner, true);
            Err(err)
        }
        Ok(undone) => {
            if result.is_err() {
                failed(&mut transaction.owner, undone);
            }
            result
        }
    }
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

        Db::open_as(path, FORMAT_VERSION, STEPS)
    }

    /// [`Db::open`] for a given current format and the steps that lead to
    /// it, so the machinery can be tested before a second format exists.
    fn open_as(path: &Path, current: u8, steps: &[Step]) -> Result<Db> {
        let conn = Connection::open(path)?;
        // Before anything is written: a store from a newer version is left
        // exactly as it was found.
        let found = Self::format_of(&conn)?;
        if let Some(found) = found
            && found > current
        {
            return Err(Error::invalid(format!(
                "the store has format {found}, but this vaultd reads up to format {current}. \
                 It was written by a newer vaultd."
            )));
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        // Overwrite deleted rows instead of leaving them in free pages.
        conn.pragma_update(None, "secure_delete", "ON")?;
        if let Some(found) = found
            && found < current
        {
            Self::bring_up(&conn, path, found, current, steps)?;
        }
        conn.execute_batch(SCHEMA)?;
        Ok(Db {
            conn,
            depth: Cell::new(0),
            failed: Cell::new(false),
            changes: Cell::new(0),
            after_commit: RefCell::default(),
        })
    }

    /// The format a store says it has. `None` for a file that holds no
    /// store yet.
    fn format_of(conn: &Connection) -> Result<Option<u8>> {
        let has_meta: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta')",
            [],
            |r| r.get(0),
        )?;
        if !has_meta {
            return Ok(None);
        }
        let format: Option<Vec<u8>> = conn
            .query_row("SELECT value FROM meta WHERE key = 'format'", [], |r| {
                r.get(0)
            })
            .optional()?;
        match format.as_deref() {
            None => Ok(None),
            Some([format]) if *format >= 1 => Ok(Some(*format)),
            Some(_) => Err(Error::Corrupt("format version")),
        }
    }

    /// Where the store is copied before it is changed to a newer format.
    pub fn aside(path: &Path, format: u8) -> PathBuf {
        let mut name = path.file_name().unwrap_or_default().to_owned();
        name.push(format!(".format-{format}"));
        path.with_file_name(name)
    }

    /// Takes a store from format `found` to `current`, after copying the
    /// file aside. Every step and the new version number are one
    /// transaction.
    fn bring_up(
        conn: &Connection,
        path: &Path,
        found: u8,
        current: u8,
        steps: &[Step],
    ) -> Result<()> {
        // Everything into the main file, so the copy is the whole store.
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        let aside = Self::aside(path, found);
        let mut copy = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&aside)?;
        io::copy(&mut File::open(path)?, &mut copy)?;
        copy.sync_all()?;

        conn.execute_batch("BEGIN IMMEDIATE")?;
        let stepped = (|| {
            for format in found..current {
                let step = steps
                    .iter()
                    .find(|step| step.from == format)
                    .ok_or(Error::Corrupt("format version"))?;
                (step.run)(conn)?;
            }
            conn.execute(
                "UPDATE meta SET value = ?1 WHERE key = 'format'",
                [&[current][..]],
            )?;
            Ok(())
        })();
        match stepped {
            Ok(()) => {
                conn.execute_batch("COMMIT")?;
                eprintln!(
                    "vaultd: migrated the store from format {found} to {current}. \
                     The old store is kept as {}.",
                    aside.display()
                );
                Ok(())
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    /// What SQLite itself finds wrong with the file. Empty when nothing.
    pub fn self_check(&self) -> Result<Vec<String>> {
        let mut problems = Vec::new();
        let mut stmt = self.conn.prepare("PRAGMA integrity_check")?;
        let lines = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for line in lines {
            let line = line?;
            if line != "ok" {
                problems.push(format!("database integrity check: {line}"));
            }
        }
        let mut stmt = self.conn.prepare("PRAGMA foreign_key_check")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let table: String = row.get(0)?;
            problems.push(format!("a row in table {table} references a missing row"));
        }
        Ok(problems)
    }

    /// Effects visible outside SQLite must wait for the outermost commit.
    pub(crate) fn after_commit(&self, effect: impl FnOnce() + Send + 'static) {
        if self.depth.get() == 0 {
            effect();
        } else {
            self.after_commit.borrow_mut().push(Box::new(effect));
        }
    }

    /// Starts a transaction, or joins the one that is open. Every `begin`
    /// is followed by one [`Db::end`].
    fn begin(&self) -> Result<()> {
        if self.depth.get() == 0 {
            self.conn.execute_batch("BEGIN IMMEDIATE")?;
            self.failed.set(false);
            self.changes.set(self.conn.total_changes());
        }
        self.depth.set(self.depth.get() + 1);
        Ok(())
    }

    /// Ends what the matching [`Db::begin`] started. The outermost end
    /// commits if every part of the work succeeded and rolls everything
    /// back otherwise.
    ///
    /// Returns true when rows that had already been changed were put back:
    /// whoever keeps a picture of the store in memory has to refresh it.
    fn end(&self, ok: bool) -> Result<bool> {
        let depth = self
            .depth
            .get()
            .checked_sub(1)
            .ok_or_else(|| Error::Internal("no active transaction".into()))?;
        self.depth.set(depth);
        if !ok {
            self.failed.set(true);
        }
        if depth > 0 {
            return Ok(false);
        }
        let effects = self.after_commit.take();
        let touched = self.conn.total_changes() != self.changes.get();
        if !self.failed.get() {
            match self.conn.execute_batch("COMMIT") {
                Ok(()) => {
                    for effect in effects {
                        effect();
                    }
                    return Ok(false);
                }
                Err(err) => {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    return Err(err.into());
                }
            }
        }
        self.conn.execute_batch("ROLLBACK")?;
        if ok {
            // The caller believes it worked, and it did not.
            return Err(Error::Internal(
                "part of a change failed, and the whole change was rolled back".into(),
            ));
        }
        Ok(touched)
    }

    /// Runs `work` in one transaction, rolling back if it fails. Inside
    /// another transaction it becomes part of that one.
    pub fn transaction<T>(&self, work: impl FnOnce(&Db) -> Result<T>) -> Result<T> {
        transaction_on(self, |db| db, |db| work(db), |_, _| {})
    }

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

    /// Deletes one keyslot of the store. Says whether there was one.
    pub fn keyslot_delete(&self, id: &Id) -> Result<bool> {
        let deleted = self.conn.execute(
            "DELETE FROM keyslots WHERE id = ?1 AND target_kind = ?2",
            params![id.as_bytes(), TARGET_STORE],
        )?;
        Ok(deleted > 0)
    }

    pub fn keyslots_delete_target(&self, target: &Id) -> Result<()> {
        self.conn.execute(
            "DELETE FROM keyslots WHERE target_id = ?1",
            [target.as_bytes()],
        )?;
        Ok(())
    }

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

    /// Every alias in the cache, sorted by name.
    pub fn aliases(&self) -> Result<Vec<(String, Id)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, collection_id FROM aliases ORDER BY name")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, id_at(r, 1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn aliases_of(&self, collection: &Id) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name FROM aliases WHERE collection_id = ?1 ORDER BY name")?;
        let rows = stmt.query_map([collection.as_bytes()], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn aliases_replace(&self, aliases: &[(String, Id)]) -> Result<()> {
        self.transaction(|db| {
            db.conn.execute("DELETE FROM aliases", [])?;
            let mut stmt = db
                .conn
                .prepare("INSERT OR REPLACE INTO aliases (name, collection_id) VALUES (?1, ?2)")?;
            for (name, id) in aliases {
                stmt.execute(params![name, id.as_bytes()])?;
            }
            Ok(())
        })
    }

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
        self.item_row(
            id,
            "SELECT id, collection_id, version, meta_ct, secret_ct FROM items WHERE id = ?1",
        )
    }

    pub(super) fn descriptor(&self, id: &Id) -> Result<Option<ItemRow>> {
        self.item_row(
            id,
            "SELECT id, collection_id, version, meta_ct, X'' FROM items WHERE id = ?1",
        )
    }

    fn item_row(&self, id: &Id, query: &str) -> Result<Option<ItemRow>> {
        Ok(self
            .conn
            .query_row(query, [id.as_bytes()], |r| {
                Ok(ItemRow {
                    id: id_at(r, 0)?,
                    collection: id_at(r, 1)?,
                    version: r.get::<_, i64>(2)? as u64,
                    meta_ct: r.get(3)?,
                    secret_ct: r.get(4)?,
                })
            })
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

    pub fn tags_replace(&self, item: &Id, tags: &[[u8; 16]]) -> Result<()> {
        self.transaction(|db| {
            db.conn.execute(
                "DELETE FROM attr_tags WHERE item_id = ?1",
                [item.as_bytes()],
            )?;
            let mut stmt = db
                .conn
                .prepare("INSERT OR IGNORE INTO attr_tags (tag, item_id) VALUES (?1, ?2)")?;
            for tag in tags {
                stmt.execute(params![&tag[..], item.as_bytes()])?;
            }
            Ok(())
        })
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

    /// The index tags stored for an item, sorted.
    pub fn item_tags(&self, item: &Id) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT tag FROM attr_tags WHERE item_id = ?1 ORDER BY tag")?;
        let rows = stmt.query_map([item.as_bytes()], |r| r.get(0))?;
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
    pub fn item_page(&self, after: Option<Id>, limit: usize) -> Result<Vec<(Id, Id)>> {
        let start = after.map(|id| id.as_bytes().to_vec()).unwrap_or_default();
        let mut stmt = self
            .conn
            .prepare("SELECT id,collection_id FROM items WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        let rows = stmt.query_map(params![start, limit as i64], |r| {
            Ok((id_at(r, 0)?, id_at(r, 1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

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

    pub fn audit_range(&self, after: u64, through: u64) -> Result<Vec<AuditRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, ts, record, mac FROM audit
             WHERE seq > ?1 AND seq <= ?2 ORDER BY seq LIMIT 129",
        )?;
        let rows = stmt.query_map(
            [after, through].map(|n| i64::try_from(n).unwrap_or(i64::MAX)),
            Self::audit_from,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// When the oldest record was written.
    pub fn audit_oldest(&self) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row("SELECT ts FROM audit ORDER BY seq LIMIT 1", [], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// The last record in the expired prefix. Wall time can go backwards.
    pub fn audit_last_before(&self, ts: i64) -> Result<Option<AuditRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT seq, ts, record, mac FROM audit
                 WHERE seq < COALESCE((SELECT MIN(seq) FROM audit WHERE ts >= ?1), 9223372036854775807)
                 ORDER BY seq DESC LIMIT 1",
                [ts],
                Self::audit_from,
            )
            .optional()?)
    }

    /// Removes every record up to and including `seq`.
    pub fn audit_delete_through(&self, seq: u64) -> Result<u64> {
        Ok(self
            .conn
            .execute("DELETE FROM audit WHERE seq <= ?1", [seq as i64])? as u64)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::TempDir;

    #[test]
    fn unwinding_discards_writes_and_commit_effects() {
        let dir = TempDir::new("db-unwind");
        std::fs::create_dir_all(&dir.0).unwrap();
        let db = Db::open(&dir.0.join("store.db")).unwrap();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<()> = db.transaction(|db| {
                db.meta_set("pending", b"value")?;
                db.after_commit(|| panic!("rolled back effect ran"));
                panic!("interrupted transaction");
            });
        }));
        assert!(unwound.is_err());
        assert_eq!(db.meta_get("pending").unwrap(), None);
        assert!(db.conn.is_autocommit());
        assert!(db.after_commit.borrow().is_empty());
        db.transaction(|db| db.meta_set("next", b"value")).unwrap();
    }

    #[test]
    fn transactions_nest_and_one_failure_undoes_all_of_it() {
        let dir = TempDir::new("db-nest");
        std::fs::create_dir_all(&dir.0).unwrap();
        let db = Db::open(&dir.0.join("store.db")).unwrap();

        db.transaction(|db| {
            db.meta_set("a", b"1")?;
            db.transaction(|db| db.meta_set("b", b"2"))
        })
        .unwrap();
        assert_eq!(db.meta_get("b").unwrap().as_deref(), Some(&b"2"[..]));

        // The inner part fails and the outer part carries on regardless.
        db.begin().unwrap();
        db.meta_set("c", b"3").unwrap();
        let inner: Result<()> = db.transaction(|db| {
            db.meta_set("d", b"4")?;
            Err(Error::invalid("no"))
        });
        assert!(inner.is_err());
        db.meta_set("e", b"5").unwrap();
        assert!(matches!(db.end(true), Err(Error::Internal(_))));
        for key in ["c", "d", "e"] {
            assert_eq!(db.meta_get(key).unwrap(), None, "{key} was kept");
        }

        // A failure that had changed rows says so; one that had not does not.
        db.begin().unwrap();
        db.meta_set("f", b"6").unwrap();
        assert!(db.end(false).unwrap());
        db.begin().unwrap();
        assert!(!db.end(false).unwrap());
        assert_eq!(db.meta_get("f").unwrap(), None);

        // And the next transaction starts clean.
        db.transaction(|db| db.meta_set("g", b"7")).unwrap();
        assert_eq!(db.meta_get("g").unwrap().as_deref(), Some(&b"7"[..]));
    }

    /// An empty store of format 1 in a directory of its own.
    fn store(name: &str) -> (TempDir, PathBuf) {
        let dir = TempDir::new(name);
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("store.db");
        let db = Db::open_as(&path, 1, &[]).unwrap();
        db.meta_set("format", &[1]).unwrap();
        db.meta_set("kept", b"from format 1").unwrap();
        (dir, path)
    }

    fn format(path: &Path) -> Vec<u8> {
        let conn = Connection::open(path).unwrap();
        conn.query_row("SELECT value FROM meta WHERE key = 'format'", [], |r| {
            r.get(0)
        })
        .unwrap()
    }

    fn has_table(path: &Path, name: &str) -> bool {
        let conn = Connection::open(path).unwrap();
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = ?1)",
            [name],
            |r| r.get(0),
        )
        .unwrap()
    }

    const TWO_STEPS: &[Step] = &[
        Step {
            from: 1,
            run: |conn| conn.execute_batch("CREATE TABLE second (x INTEGER)"),
        },
        Step {
            from: 2,
            run: |conn| conn.execute_batch("CREATE TABLE third (x INTEGER)"),
        },
    ];

    #[test]
    fn a_store_from_a_newer_version_is_refused_and_left_as_it_was() {
        let (_dir, path) = store("db-newer");
        {
            let db = Db::open_as(&path, 1, &[]).unwrap();
            db.meta_set("format", &[9]).unwrap();
            db.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let Err(err) = Db::open_as(&path, 1, &[]) else {
            panic!("a newer store was opened");
        };
        let message = err.to_string();
        assert!(message.contains("format 9"), "{message}");
        assert!(message.contains("newer vaultd"), "{message}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!Db::aside(&path, 9).exists());
    }

    #[test]
    fn an_older_store_is_brought_up_step_by_step_and_a_copy_is_kept() {
        let (_dir, path) = store("db-older");
        let db = Db::open_as(&path, 3, TWO_STEPS).unwrap();
        assert_eq!(db.meta_get("format").unwrap().as_deref(), Some(&[3][..]));
        assert_eq!(
            db.meta_get("kept").unwrap().as_deref(),
            Some(&b"from format 1"[..])
        );
        drop(db);
        assert!(has_table(&path, "second") && has_table(&path, "third"));

        // The copy is the store as it was, and opens as that.
        let aside = Db::aside(&path, 1);
        assert_eq!(
            aside.file_name().unwrap().to_str(),
            Some("store.db.format-1")
        );
        assert_eq!(format(&aside), [1]);
        assert!(!has_table(&aside, "second"));
        let mode = std::fs::metadata(&aside).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
            0o600
        );

        // Opening again changes nothing more.
        drop(Db::open_as(&path, 3, TWO_STEPS).unwrap());
        assert_eq!(format(&path), [3]);
    }

    #[test]
    fn a_step_that_fails_leaves_the_store_in_its_old_format() {
        let (_dir, path) = store("db-failing");
        let steps = [
            Step {
                from: 1,
                run: |conn| conn.execute_batch("CREATE TABLE second (x INTEGER)"),
            },
            Step {
                from: 2,
                run: |conn| conn.execute_batch("CREATE TABLE meta (again INTEGER)"),
            },
        ];
        assert!(Db::open_as(&path, 3, &steps).is_err());
        assert_eq!(format(&path), [1]);
        assert!(!has_table(&path, "second"));

        // So does a format nothing leads away from.
        assert!(matches!(
            Db::open_as(&path, 3, &steps[..1]),
            Err(Error::Corrupt(_))
        ));
        assert_eq!(format(&path), [1]);
        assert!(!has_table(&path, "second"));

        // With the steps that work, the same store comes up.
        drop(Db::open_as(&path, 3, TWO_STEPS).unwrap());
        assert_eq!(format(&path), [3]);
    }
}
