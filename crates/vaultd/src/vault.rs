//! The store itself: keyslots, the key hierarchy, collections and items.
//!
//! Nothing here decides who may do what. Callers are expected to have made
//! that decision already.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use vaultd_proto::frame::{decode, encode};
use vaultd_proto::{
    Attrs, BackupCollection, BackupItem, CollectionInfo, CollectionRef, Credential, Id, ItemMeta,
    MAX_COLLECTIONS, MetadataMode, Protection, Secret, StoreState, Written,
};
use zeroize::Zeroizing;

use crate::crypto::{self, KdfParams, base32};
use crate::db::{self, CollectionRow, Db, ItemRow, Keyslot};
use crate::error::{Error, Result};
use crate::secmem::{KEY_LEN, Key};

const RECOVERY_BYTES: usize = 20;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Keys that exist before unlock. They protect no secret.
struct ServiceKeys {
    index: Key,
    audit: Key,
}

/// Keys that exist only while the store is unlocked.
struct OpenKeys {
    master: Key,
    meta: Key,
    sealed: Key,
    grants: Key,
    wrap: Key,
    collections: HashMap<Id, Key>,
}

#[derive(Serialize, Deserialize)]
enum SlotParams {
    Password {
        salt: Vec<u8>,
        kdf: KdfParams,
    },
    Recovery,
    Master,
    /// A security key's credential. Its hmac-secret output for the
    /// store's unlock salt unwraps the master key.
    Fido2 {
        credential: Vec<u8>,
    },
}

/// The store's security keys, sealed: what checks their signatures, and
/// whether consent takes one.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct KeyRecords {
    pub touch: bool,
    pub keys: Vec<KeyRecord>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeyRecord {
    /// The keyslot the key unlocks.
    pub slot: Id,
    pub label: String,
    pub product: String,
    pub aaguid: Vec<u8>,
    pub credential: Vec<u8>,
    /// P-256, x then y.
    pub public_key: Vec<u8>,
    /// The signature counter last seen.
    pub counter: u32,
    pub added: i64,
    pub last_used: Option<i64>,
}

/// Name of the sealed value that holds [`KeyRecords`].
const KEYS_SEALED: &str = "keys";
/// The `meta` row with the number of the last grant given.
const GRANT_CLOCK: &str = "grant_clock";

#[derive(Serialize, Deserialize)]
struct CollectionMeta {
    label: String,
    aliases: Vec<String>,
    created: i64,
    modified: i64,
}

/// What [`Vault::restore`] did.
#[derive(Debug, Default)]
pub struct Restored {
    pub collections_added: Vec<Id>,
    pub collections_kept: u64,
    pub collections_removed: Vec<Id>,
    /// Item and collection.
    pub items_added: Vec<(Id, Id)>,
    pub items_kept: u64,
}

/// What [`Vault::check`] found.
#[derive(Debug)]
pub struct Checked {
    pub collections: u64,
    pub items: u64,
    pub problems: Vec<String>,
}

/// One decrypted row of the grants table.
pub struct StoredGrant {
    pub id: Id,
    pub plain: Zeroizing<Vec<u8>>,
    pub last_used: i64,
    pub uses: u64,
}

/// Everything needed to try a credential, copied out of the store so the
/// slow part can run without holding the core's lock.
pub struct UnlockMaterial {
    store_id: [u8; 16],
    slots: Vec<Keyslot>,
}

impl UnlockMaterial {
    pub fn store_id(&self) -> &[u8; 16] {
        &self.store_id
    }

    /// The credentials of the store's security keys.
    pub fn key_credentials(&self) -> Vec<Vec<u8>> {
        self.slots
            .iter()
            .filter(|slot| slot.kind == db::SLOT_FIDO2)
            .filter_map(|slot| match decode::<SlotParams>(&slot.params) {
                Ok(SlotParams::Fido2 { credential }) => Some(credential),
                _ => None,
            })
            .collect()
    }

    /// Returns the master key if `hmac` is what the key holding
    /// `credential` gives for the unlock salt.
    pub fn try_key(&self, credential: &[u8], hmac: &[u8]) -> Option<Key> {
        for slot in &self.slots {
            let Ok(SlotParams::Fido2 { credential: ours }) = decode::<SlotParams>(&slot.params)
            else {
                continue;
            };
            if ours != credential {
                continue;
            }
            let kek = crypto::derive_from_bytes(hmac, "fido2", slot.id.as_bytes());
            let aad = slot_aad(&self.store_id, &slot.id, None);
            if let Ok(master) = crypto::open(&kek, &aad, &slot.wrapped)
                && let Ok(bytes) = <&[u8; KEY_LEN]>::try_from(&master[..])
            {
                return Some(Key::from_bytes(bytes));
            }
        }
        None
    }

    /// Returns the master key if the credential opens any keyslot.
    ///
    /// For a password this runs Argon2id once per password keyslot.
    pub fn try_credential(&self, credential: &Credential) -> Option<Key> {
        for slot in &self.slots {
            let Ok(params) = decode::<SlotParams>(&slot.params) else {
                continue;
            };
            let kek = match (&params, credential) {
                (SlotParams::Password { salt, kdf }, Credential::Password(password)) => {
                    if !kdf.is_sane() {
                        continue;
                    }
                    match crypto::stretch(password.expose(), salt, *kdf) {
                        Ok(kek) => kek,
                        Err(_) => continue,
                    }
                }
                (SlotParams::Recovery, Credential::Recovery(code)) => {
                    let Some(bytes) = std::str::from_utf8(code.expose())
                        .ok()
                        .and_then(base32::decode)
                        .map(Zeroizing::new)
                    else {
                        continue;
                    };
                    if bytes.len() != RECOVERY_BYTES {
                        continue;
                    }
                    crypto::derive_from_bytes(&bytes, "recovery", slot.id.as_bytes())
                }
                _ => continue,
            };
            let aad = slot_aad(&self.store_id, &slot.id, None);
            if let Ok(master) = crypto::open(&kek, &aad, &slot.wrapped)
                && let Ok(bytes) = <&[u8; KEY_LEN]>::try_from(&master[..])
            {
                return Some(Key::from_bytes(bytes));
            }
        }
        None
    }
}

fn slot_aad(store_id: &[u8; 16], slot: &Id, target: Option<&Id>) -> Vec<u8> {
    let mut row = slot.as_bytes().to_vec();
    if let Some(target) = target {
        row.extend_from_slice(target.as_bytes());
    }
    crypto::row_aad(store_id, "keyslots", &row, 0)
}

fn protection_code(p: Protection) -> i64 {
    match p {
        Protection::Login => 0,
        Protection::Gesture => 1,
    }
}

fn protection_from(code: i64) -> Result<Protection> {
    match code {
        0 => Ok(Protection::Login),
        1 => Ok(Protection::Gesture),
        _ => Err(Error::Corrupt("collection")),
    }
}

fn metadata_code(m: MetadataMode) -> i64 {
    match m {
        MetadataMode::Private => 0,
        MetadataMode::Open => 1,
    }
}

fn metadata_from(code: i64) -> Result<MetadataMode> {
    match code {
        0 => Ok(MetadataMode::Private),
        1 => Ok(MetadataMode::Open),
        _ => Err(Error::Corrupt("collection")),
    }
}

pub struct Vault {
    db: Db,
    dir: PathBuf,
    store_id: Option<[u8; 16]>,
    service: Option<ServiceKeys>,
    open: Option<OpenKeys>,
    /// Set when the service key had to be replaced; the blind index is
    /// rebuilt at the next unlock.
    reindex: bool,
}

impl Vault {
    /// Opens the store in `dir`, creating an empty one if there is none.
    pub fn open(dir: &Path) -> Result<Vault> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let db = Db::open(&dir.join("store.db"))?;

        let mut vault = Vault {
            db,
            dir: dir.to_owned(),
            store_id: None,
            service: None,
            open: None,
            reindex: false,
        };

        if let Some(id) = vault.db.meta_get("store_id")? {
            let format = vault.db.meta_get("format")?;
            // Opening the database has brought an older store up to date
            // and refused a newer one.
            if format.as_deref() != Some(&[db::FORMAT_VERSION]) {
                return Err(Error::Corrupt("format version"));
            }
            vault.store_id = Some(id.try_into().map_err(|_| Error::Corrupt("store id"))?);

            let service = match vault.read_service_key()? {
                Some(key) => key,
                None => {
                    // Without it old index tags are useless; make a new one
                    // and rebuild them once the metadata can be read.
                    vault.reindex = true;
                    vault.write_service_key()?
                }
            };
            vault.service = Some(ServiceKeys {
                index: crypto::derive(&service, "index", &[]),
                audit: crypto::derive(&service, "audit", &[]),
            });
        }
        Ok(vault)
    }

    fn service_key_path(&self) -> PathBuf {
        self.dir.join("service.key")
    }

    fn read_service_key(&self) -> Result<Option<Key>> {
        match fs::read(self.service_key_path()) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let array = <&[u8; KEY_LEN]>::try_from(&bytes[..])
                    .map_err(|_| Error::Corrupt("service key"))?;
                Ok(Some(Key::from_bytes(array)))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn write_service_key(&self) -> Result<Key> {
        let key = Key::random();
        let tmp = self.dir.join("service.key.tmp");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(key.expose())?;
        file.sync_all()?;
        fs::rename(&tmp, self.service_key_path())?;
        Ok(key)
    }

    pub fn state(&self) -> StoreState {
        match (&self.store_id, &self.open) {
            (None, _) => StoreState::Uninitialised,
            (Some(_), None) => StoreState::Locked,
            (Some(_), Some(_)) => StoreState::Unlocked,
        }
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    /// Key of the audit chain. Available as soon as the store exists.
    /// The store's id in hex, as the journal's copy of the audit log names it.
    pub fn store_name(&self) -> Option<String> {
        self.store_id
            .as_ref()
            .map(|id| vaultd_proto::hex::encode(id))
    }

    pub fn audit_key(&self) -> Option<&Key> {
        self.service.as_ref().map(|s| &s.audit)
    }

    fn store_id(&self) -> Result<&[u8; 16]> {
        self.store_id.as_ref().ok_or(Error::Uninitialised)
    }

    fn service(&self) -> Result<&ServiceKeys> {
        self.service.as_ref().ok_or(Error::Uninitialised)
    }

    fn keys(&self) -> Result<&OpenKeys> {
        self.store_id()?;
        self.open.as_ref().ok_or(Error::Locked)
    }

    // --- keyslots ----------------------------------------------------------

    fn password_slot(
        store_id: &[u8; 16],
        password: &[u8],
        kdf: KdfParams,
        master: &Key,
    ) -> Result<Keyslot> {
        if password.is_empty() {
            return Err(Error::invalid("the password must not be empty"));
        }
        let id = Id::random();
        let mut salt = vec![0u8; 16];
        vaultd_proto::random_bytes(&mut salt);
        let kek = crypto::stretch(password, &salt, kdf)
            .map_err(|e| Error::Internal(format!("argon2: {e}")))?;
        Ok(Keyslot {
            id,
            target_kind: db::TARGET_STORE,
            target_id: None,
            kind: db::SLOT_PASSWORD,
            params: encode(&SlotParams::Password { salt, kdf })?.to_vec(),
            wrapped: crypto::seal(&kek, &slot_aad(store_id, &id, None), master.expose()),
            label: "password".into(),
            created: now(),
        })
    }

    fn recovery_slot(store_id: &[u8; 16], master: &Key) -> Result<(String, Keyslot)> {
        let id = Id::random();
        let mut code = Zeroizing::new([0u8; RECOVERY_BYTES]);
        vaultd_proto::random_bytes(&mut code[..]);
        let kek = crypto::derive_from_bytes(&code[..], "recovery", id.as_bytes());

        let text = base32::encode(&code[..]);
        let grouped = text
            .as_bytes()
            .chunks(4)
            .map(|chunk| std::str::from_utf8(chunk).expect("base32 is ASCII"))
            .collect::<Vec<_>>()
            .join("-");

        let slot = Keyslot {
            id,
            target_kind: db::TARGET_STORE,
            target_id: None,
            kind: db::SLOT_RECOVERY,
            params: encode(&SlotParams::Recovery)?.to_vec(),
            wrapped: crypto::seal(&kek, &slot_aad(store_id, &id, None), master.expose()),
            label: "recovery".into(),
            created: now(),
        };
        Ok((grouped, slot))
    }

    /// Creates the store. Returns the recovery code and the default
    /// collection, and leaves the store unlocked.
    pub fn init(&mut self, password: &[u8], kdf: KdfParams) -> Result<(String, Id)> {
        if self.store_id.is_some() {
            return Err(Error::Exists("the store"));
        }
        let mut store_id = [0u8; 16];
        vaultd_proto::random_bytes(&mut store_id);

        let master = Key::random();
        let password_slot = Self::password_slot(&store_id, password, kdf, &master)?;
        let (code, recovery_slot) = Self::recovery_slot(&store_id, &master)?;

        let service = self.write_service_key()?;
        self.store_id = Some(store_id);
        self.service = Some(ServiceKeys {
            index: crypto::derive(&service, "index", &[]),
            audit: crypto::derive(&service, "audit", &[]),
        });
        // One change to the file: a store that exists has its keyslots and
        // its default collection, and the recovery code was handed out.
        let created = self.atomic(|vault| {
            vault.db.meta_set("format", &[db::FORMAT_VERSION])?;
            vault.db.meta_set("store_id", &store_id)?;
            vault.db.keyslot_insert(&password_slot)?;
            vault.db.keyslot_insert(&recovery_slot)?;
            vault.install_master(master)?;
            vault.create_collection("Default", MetadataMode::Private, Some("default"))
        });
        match created {
            Ok(default) => Ok((code, default.id)),
            Err(err) => {
                self.store_id = None;
                self.service = None;
                self.open = None;
                Err(err)
            }
        }
    }

    /// Runs `work` as one change to the file: all of it or none of it.
    fn atomic<T>(&mut self, work: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
        self.db.begin()?;
        let result = work(self);
        self.db.end(result.is_ok())?;
        result
    }

    pub fn unlock_material(&self) -> Result<UnlockMaterial> {
        Ok(UnlockMaterial {
            store_id: *self.store_id()?,
            slots: self.db.keyslots(db::TARGET_STORE)?,
        })
    }

    /// Whether `candidate` is the master key of the unlocked store.
    pub fn is_master(&self, candidate: &Key) -> bool {
        self.open
            .as_ref()
            .is_some_and(|keys| crypto::mac_eq(keys.master.expose(), candidate.expose()))
    }

    /// Unlocks the store with a master key obtained from
    /// [`UnlockMaterial::try_credential`].
    pub fn install_master(&mut self, master: Key) -> Result<()> {
        let store_id = *self.store_id()?;
        let wrap = crypto::derive(&master, "wrap", &[]);

        let mut collections = HashMap::new();
        for slot in self.db.keyslots(db::TARGET_COLLECTION)? {
            let (db::SLOT_MASTER, Some(target)) = (slot.kind, slot.target_id) else {
                continue;
            };
            let aad = slot_aad(&store_id, &slot.id, Some(&target));
            let key = crypto::open(&wrap, &aad, &slot.wrapped)
                .map_err(|_| Error::Corrupt("collection key"))?;
            let key = <&[u8; KEY_LEN]>::try_from(&key[..])
                .map_err(|_| Error::Corrupt("collection key"))?;
            // More than the core ever writes, and more than there is
            // memory set aside for.
            if collections.len() >= MAX_COLLECTIONS {
                return Err(Error::Corrupt("number of collections"));
            }
            collections.insert(target, Key::from_bytes(key));
        }

        self.open = Some(OpenKeys {
            meta: crypto::derive(&master, "meta", &[]),
            sealed: crypto::derive(&master, "sealed", &[]),
            grants: crypto::derive(&master, "grants", &[]),
            wrap,
            master,
            collections,
        });

        self.rebuild_alias_cache()?;
        if self.reindex {
            self.rebuild_index()?;
            self.reindex = false;
        }
        Ok(())
    }

    /// Drops every key that depends on the master key.
    pub fn lock(&mut self) {
        self.open = None;
    }

    /// Replaces every password keyslot with one for `password`.
    pub fn set_password(&mut self, password: &[u8], kdf: KdfParams) -> Result<()> {
        let store_id = *self.store_id()?;
        let slot = Self::password_slot(&store_id, password, kdf, &self.keys()?.master)?;
        self.db.transaction(|db| {
            db.keyslots_delete_kind(db::TARGET_STORE, db::SLOT_PASSWORD)?;
            db.keyslot_insert(&slot)
        })
    }

    /// Replaces the recovery code with a new one, which it returns. The
    /// one before opens nothing from here on: its keyslot is gone, with
    /// the copy of the master key it wrapped.
    pub fn new_recovery_code(&mut self) -> Result<String> {
        let store_id = *self.store_id()?;
        let (code, slot) = Self::recovery_slot(&store_id, &self.keys()?.master)?;
        self.db.transaction(|db| {
            db.keyslots_delete_kind(db::TARGET_STORE, db::SLOT_RECOVERY)?;
            db.keyslot_insert(&slot)
        })?;
        Ok(code)
    }

    // --- security keys -----------------------------------------------------

    /// The store's id, which names the relying party of its keys.
    pub fn id(&self) -> Result<[u8; 16]> {
        self.store_id().copied()
    }

    /// How many security keys unlock the store. Known while it is locked.
    pub fn key_count(&self) -> Result<u32> {
        Ok(self
            .db
            .keyslots(db::TARGET_STORE)?
            .iter()
            .filter(|slot| slot.kind == db::SLOT_FIDO2)
            .count() as u32)
    }

    pub fn key_records(&self) -> Result<KeyRecords> {
        match self.sealed_get(KEYS_SEALED)? {
            Some(plain) => Ok(decode(&plain)?),
            None => Ok(KeyRecords::default()),
        }
    }

    pub fn put_key_records(&self, records: &KeyRecords) -> Result<()> {
        self.sealed_put(KEYS_SEALED, &encode(records)?)
    }

    /// Adds a keyslot that `hmac`, the key's output for the unlock salt,
    /// opens, and the key to the sealed records. Fills in the record's
    /// slot.
    pub fn add_key(&mut self, hmac: &[u8], mut record: KeyRecord) -> Result<KeyRecord> {
        let store_id = *self.store_id()?;
        let id = Id::random();
        let kek = crypto::derive_from_bytes(hmac, "fido2", id.as_bytes());
        let slot = Keyslot {
            id,
            target_kind: db::TARGET_STORE,
            target_id: None,
            kind: db::SLOT_FIDO2,
            params: encode(&SlotParams::Fido2 {
                credential: record.credential.clone(),
            })?
            .to_vec(),
            wrapped: crypto::seal(
                &kek,
                &slot_aad(&store_id, &id, None),
                self.keys()?.master.expose(),
            ),
            label: "fido2".into(),
            created: record.added,
        };
        record.slot = id;
        let mut records = self.key_records()?;
        records.keys.push(record.clone());
        self.atomic(|vault| {
            vault.db.keyslot_insert(&slot)?;
            vault.put_key_records(&records)
        })?;
        Ok(record)
    }

    /// Removes a key: its keyslot and its record. Consent goes back to the
    /// password with the last one.
    pub fn remove_key(&mut self, slot: &Id) -> Result<()> {
        let mut records = self.key_records()?;
        let before = records.keys.len();
        records.keys.retain(|key| key.slot != *slot);
        if records.keys.len() == before {
            return Err(Error::NotFound("security key"));
        }
        if records.keys.is_empty() {
            records.touch = false;
        }
        self.atomic(|vault| {
            vault.db.keyslot_delete(slot)?;
            vault.put_key_records(&records)
        })
    }

    // --- collections -------------------------------------------------------

    fn collection_aad(&self, row: &CollectionRow) -> Result<Vec<u8>> {
        // Protection and metadata mode are stored in the clear; binding them
        // here means changing either makes the row unreadable.
        let mut id = row.id.as_bytes().to_vec();
        id.push(row.protection as u8);
        id.push(row.metadata as u8);
        Ok(crypto::row_aad(
            self.store_id()?,
            "collections",
            &id,
            row.version,
        ))
    }

    fn collection_meta(&self, row: &CollectionRow) -> Result<CollectionMeta> {
        let plain = crypto::open(&self.keys()?.meta, &self.collection_aad(row)?, &row.meta_ct)
            .map_err(|_| Error::Corrupt("collection"))?;
        decode(&plain).map_err(|_| Error::Corrupt("collection"))
    }

    fn write_collection(&self, row: &mut CollectionRow, meta: &CollectionMeta) -> Result<()> {
        row.version += 1;
        row.meta_ct = crypto::seal(
            &self.keys()?.meta,
            &self.collection_aad(row)?,
            &encode(meta)?,
        );
        self.db.collection_put(row)
    }

    fn rebuild_alias_cache(&self) -> Result<()> {
        let mut aliases = Vec::new();
        for row in self.db.collections()? {
            for alias in self.collection_meta(&row)?.aliases {
                aliases.push((alias, row.id));
            }
        }
        self.db.aliases_replace(&aliases)
    }

    pub fn create_collection(
        &mut self,
        label: &str,
        metadata: MetadataMode,
        alias: Option<&str>,
    ) -> Result<CollectionInfo> {
        let ts = now();
        self.create_collection_as(Id::random(), label, metadata, (ts, ts), alias)
    }

    /// Creates a collection under a given id and with given times, as a
    /// restore does. `times` is when it was created and last modified.
    fn create_collection_as(
        &mut self,
        id: Id,
        label: &str,
        metadata: MetadataMode,
        times: (i64, i64),
        alias: Option<&str>,
    ) -> Result<CollectionInfo> {
        let store_id = *self.store_id()?;
        if label.len() > 1024 {
            return Err(Error::invalid("the label is too long"));
        }
        if self.db.collection(&id)?.is_some() {
            return Err(Error::Exists("collection"));
        }
        if self.db.collection_count()? >= MAX_COLLECTIONS as u64 {
            return Err(Error::invalid(format!(
                "a store can hold at most {MAX_COLLECTIONS} collections"
            )));
        }
        let key = Key::random();
        let slot_id = Id::random();
        let ts = now();

        let slot = Keyslot {
            id: slot_id,
            target_kind: db::TARGET_COLLECTION,
            target_id: Some(id),
            kind: db::SLOT_MASTER,
            params: encode(&SlotParams::Master)?.to_vec(),
            wrapped: crypto::seal(
                &self.keys()?.wrap,
                &slot_aad(&store_id, &slot_id, Some(&id)),
                key.expose(),
            ),
            label: String::new(),
            created: ts,
        };
        let mut row = CollectionRow {
            id,
            version: 0,
            protection: protection_code(Protection::Login),
            metadata: metadata_code(metadata),
            meta_ct: Vec::new(),
        };
        let meta = CollectionMeta {
            label: label.to_owned(),
            aliases: Vec::new(),
            created: times.0,
            modified: times.1,
        };

        // A collection without its key could never be opened, so the two
        // rows and the alias are written together.
        self.atomic(|vault| {
            vault.write_collection(&mut row, &meta)?;
            vault.db.keyslot_insert(&slot)?;
            match alias {
                Some(alias) => vault.set_alias(alias, Some(id)),
                None => Ok(()),
            }
        })?;
        self.open
            .as_mut()
            .expect("checked by keys()")
            .collections
            .insert(id, key);
        self.collection_info(&id)
    }

    /// Points `name` at `target`, or removes it.
    pub fn set_alias(&mut self, name: &str, target: Option<Id>) -> Result<()> {
        if name.is_empty() || name.len() > 64 {
            return Err(Error::invalid("an alias must be 1 to 64 characters long"));
        }
        if let Some(target) = &target
            && self.db.collection(target)?.is_none()
        {
            return Err(Error::NotFound("collection"));
        }
        // Moving an alias rewrites the collection that had it and the one
        // that gets it. Between the two there would be an alias on both or
        // on neither.
        self.atomic(|vault| {
            for mut row in vault.db.collections()? {
                let mut meta = vault.collection_meta(&row)?;
                let had = meta.aliases.iter().any(|a| a == name);
                let wants = target == Some(row.id);
                if had == wants {
                    continue;
                }
                if wants {
                    meta.aliases.push(name.to_owned());
                } else {
                    meta.aliases.retain(|a| a != name);
                }
                meta.modified = now();
                vault.write_collection(&mut row, &meta)?;
            }
            vault.rebuild_alias_cache()
        })
    }

    /// The collection the alias `name` is on.
    ///
    /// While the store is unlocked this is read from the collections' own
    /// sealed descriptions. The table of aliases is a copy kept in the
    /// clear so that a locked store can still say where `default` is, and
    /// anyone who can write the file can write that table: believing it
    /// would let them send a program's new secrets to a collection of
    /// their choosing, or put a collection under a name that a rule
    /// allows.
    pub fn alias(&self, name: &str) -> Result<Option<Id>> {
        if self.open.is_none() {
            return self.db.alias_get(name);
        }
        for row in self.db.collections()? {
            if self
                .collection_meta(&row)?
                .aliases
                .iter()
                .any(|a| a == name)
            {
                return Ok(Some(row.id));
            }
        }
        Ok(None)
    }

    /// The aliases on `collection`, from the same place as [`Vault::alias`].
    pub fn aliases_of(&self, collection: &Id) -> Result<Vec<String>> {
        if self.open.is_none() {
            return self.db.aliases_of(collection);
        }
        match self.db.collection(collection)? {
            Some(row) => Ok(self.collection_meta(&row)?.aliases),
            None => Ok(Vec::new()),
        }
    }

    pub fn resolve(&self, collection: &CollectionRef) -> Result<Id> {
        match collection {
            CollectionRef::Id(id) => match self.db.collection(id)? {
                Some(_) => Ok(*id),
                None => Err(Error::NotFound("collection")),
            },
            CollectionRef::Alias(name) => self.alias(name)?.ok_or(Error::NotFound("collection")),
        }
    }

    pub fn collection_mode(&self, id: &Id) -> Result<MetadataMode> {
        let row = self
            .db
            .collection(id)?
            .ok_or(Error::NotFound("collection"))?;
        // Reading the metadata authenticates the mode stored beside it.
        self.collection_meta(&row)?;
        metadata_from(row.metadata)
    }

    pub fn collection_info(&self, id: &Id) -> Result<CollectionInfo> {
        let row = self
            .db
            .collection(id)?
            .ok_or(Error::NotFound("collection"))?;
        self.info_for(&row)
    }

    fn info_for(&self, row: &CollectionRow) -> Result<CollectionInfo> {
        let (label, aliases, locked, created, modified) = match &self.open {
            Some(keys) => {
                let meta = self.collection_meta(row)?;
                let locked = !keys.collections.contains_key(&row.id);
                (
                    Some(meta.label),
                    meta.aliases,
                    locked,
                    meta.created,
                    meta.modified,
                )
            }
            None => (None, self.db.aliases_of(&row.id)?, true, 0, 0),
        };
        Ok(CollectionInfo {
            id: row.id,
            label,
            metadata: metadata_from(row.metadata)?,
            protection: protection_from(row.protection)?,
            locked,
            aliases,
            items: self.db.item_count(Some(&row.id))?,
            created,
            modified,
        })
    }

    pub fn list_collections(&self) -> Result<Vec<CollectionInfo>> {
        self.store_id()?;
        self.db
            .collections()?
            .iter()
            .map(|row| self.info_for(row))
            .collect()
    }

    pub fn delete_collection(&mut self, id: &Id) -> Result<()> {
        self.keys()?;
        let removed = self.db.transaction(|db| {
            db.keyslots_delete_target(id)?;
            db.collection_delete(id)
        })?;
        if !removed {
            return Err(Error::NotFound("collection"));
        }
        if let Some(keys) = self.open.as_mut() {
            keys.collections.remove(id);
        }
        Ok(())
    }

    pub fn counts(&self) -> Result<(u64, u64)> {
        Ok((self.db.collection_count()?, self.db.item_count(None)?))
    }

    // --- items -------------------------------------------------------------

    fn item_row_id(id: &Id, collection: &Id) -> Vec<u8> {
        let mut row = id.as_bytes().to_vec();
        row.extend_from_slice(collection.as_bytes());
        row
    }

    fn collection_key(&self, collection: &Id) -> Result<&Key> {
        self.keys()?
            .collections
            .get(collection)
            .ok_or(Error::Locked)
    }

    fn seal_secret(&self, id: &Id, collection: &Id, secret: &[u8]) -> Result<Vec<u8>> {
        let key = crypto::derive(self.collection_key(collection)?, "item", id.as_bytes());
        let aad = crypto::row_aad(
            self.store_id()?,
            "items.secret",
            &Self::item_row_id(id, collection),
            0,
        );
        Ok(crypto::seal(&key, &aad, secret))
    }

    fn seal_meta(&self, row: &ItemRow, meta: &ItemMeta) -> Result<Vec<u8>> {
        let aad = crypto::row_aad(
            self.store_id()?,
            "items.meta",
            &Self::item_row_id(&row.id, &row.collection),
            row.version,
        );
        Ok(crypto::seal(&self.keys()?.meta, &aad, &encode(meta)?))
    }

    fn open_meta(&self, row: &ItemRow) -> Result<ItemMeta> {
        let aad = crypto::row_aad(
            self.store_id()?,
            "items.meta",
            &Self::item_row_id(&row.id, &row.collection),
            row.version,
        );
        let plain = crypto::open(&self.keys()?.meta, &aad, &row.meta_ct)
            .map_err(|_| Error::Corrupt("item"))?;
        decode(&plain).map_err(|_| Error::Corrupt("item"))
    }

    /// Blind index tags: one per attribute, keyed so they reveal nothing
    /// without the service key.
    fn tags(&self, attrs: &Attrs) -> Result<Vec<[u8; 16]>> {
        let key = &self.service()?.index;
        Ok(attrs
            .iter()
            .map(|(name, value)| {
                let mac = crypto::mac(
                    key,
                    &[
                        &(name.len() as u32).to_le_bytes(),
                        name.as_bytes(),
                        value.as_bytes(),
                    ],
                );
                mac[..16].try_into().expect("16 of 32 bytes")
            })
            .collect())
    }

    fn rebuild_index(&self) -> Result<()> {
        self.db.transaction(|db| {
            for (id, _) in db.all_items(None)? {
                let row = db.item(&id)?.ok_or(Error::NotFound("item"))?;
                let meta = self.open_meta(&row)?;
                db.tags_replace(&id, &self.tags(&meta.attrs)?)?;
            }
            Ok(())
        })
    }

    fn check_item_input(
        label: &str,
        attrs: &Attrs,
        content_type: &str,
        secret: Option<&Secret>,
    ) -> Result<()> {
        let secret_len = secret.map_or(0, Secret::len);
        match vaultd_proto::item_misfit(label, attrs, content_type, secret_len) {
            Some(why) => Err(Error::invalid(why)),
            None => Ok(()),
        }
    }

    pub fn create_item(
        &mut self,
        collection: &Id,
        label: &str,
        attrs: &Attrs,
        secret: &Secret,
        content_type: &str,
    ) -> Result<Id> {
        let id = Id::random();
        let ts = now();
        let meta = ItemMeta {
            label: label.to_owned(),
            attrs: attrs.clone(),
            content_type: content_type.to_owned(),
            created: ts,
            modified: ts,
            written: None,
        };
        self.create_item_as(collection, id, &meta, secret)?;
        Ok(id)
    }

    /// Notes whose the secret of an item is from here on.
    pub fn mark_written(&mut self, id: &Id, written: Written) -> Result<()> {
        let mut row = self.db.item(id)?.ok_or(Error::NotFound("item"))?;
        let mut meta = self.open_meta(&row)?;
        meta.written = Some(written);
        row.version += 1;
        row.meta_ct = self.seal_meta(&row, &meta)?;
        self.db.item_put(&row)
    }

    /// The number of the last grant the store gave, as the file has it.
    /// The file is not what vouches for it: see `Grants::load`.
    pub fn grant_clock(&self) -> Result<u64> {
        Ok(match self.db.meta_get(GRANT_CLOCK)?.as_deref() {
            Some(bytes) => bytes.try_into().map(u64::from_le_bytes).unwrap_or(0),
            None => 0,
        })
    }

    pub fn set_grant_clock(&self, clock: u64) -> Result<()> {
        self.db.meta_set(GRANT_CLOCK, &clock.to_le_bytes())
    }

    /// Stores an item under a given id and with given times, as a restore
    /// does.
    fn create_item_as(
        &mut self,
        collection: &Id,
        id: Id,
        meta: &ItemMeta,
        secret: &Secret,
    ) -> Result<()> {
        Self::check_item_input(&meta.label, &meta.attrs, &meta.content_type, Some(secret))?;
        if self.db.item(&id)?.is_some() {
            return Err(Error::Exists("item"));
        }
        let mut row = ItemRow {
            id,
            collection: *collection,
            version: 1,
            meta_ct: Vec::new(),
            secret_ct: self.seal_secret(&id, collection, secret.expose())?,
        };
        row.meta_ct = self.seal_meta(&row, meta)?;
        let tags = self.tags(&meta.attrs)?;

        self.db.transaction(|db| {
            db.item_put(&row)?;
            db.tags_replace(&id, &tags)
        })
    }

    /// Items carrying every attribute in `attrs`, as (item, collection).
    /// Works while the store is locked.
    pub fn find(&self, attrs: &Attrs, collection: Option<&Id>) -> Result<Vec<(Id, Id)>> {
        let tags = self.tags(attrs)?;
        let Some((first, rest)) = tags.split_first() else {
            return self.db.all_items(collection);
        };
        let mut found = self.db.items_with_tag(first, collection)?;
        for tag in rest {
            if found.is_empty() {
                break;
            }
            let keep: HashSet<Id> = self
                .db
                .items_with_tag(tag, collection)?
                .into_iter()
                .map(|(item, _)| item)
                .collect();
            found.retain(|(item, _)| keep.contains(item));
        }
        Ok(found)
    }

    /// The item in `collection` whose attributes are exactly `attrs`.
    pub fn find_exact(&self, collection: &Id, attrs: &Attrs) -> Result<Option<Id>> {
        for (item, _) in self.find(attrs, Some(collection))? {
            if self.db.item_tag_count(&item)? == attrs.len() as u64 {
                return Ok(Some(item));
            }
        }
        Ok(None)
    }

    pub fn item_collection(&self, id: &Id) -> Result<Id> {
        self.store_id()?;
        self.db.item_collection(id)?.ok_or(Error::NotFound("item"))
    }

    pub fn list_items(&self, collection: &Id) -> Result<Vec<Id>> {
        self.store_id()?;
        self.db.item_ids(collection)
    }

    pub fn item_meta(&self, id: &Id) -> Result<ItemMeta> {
        let row = self.db.item(id)?.ok_or(Error::NotFound("item"))?;
        self.open_meta(&row)
    }

    fn open_secret(&self, row: &ItemRow) -> Result<Secret> {
        let key = crypto::derive(
            self.collection_key(&row.collection)?,
            "item",
            row.id.as_bytes(),
        );
        let aad = crypto::row_aad(
            self.store_id()?,
            "items.secret",
            &Self::item_row_id(&row.id, &row.collection),
            0,
        );
        let mut plain =
            crypto::open(&key, &aad, &row.secret_ct).map_err(|_| Error::Corrupt("secret"))?;
        Ok(Secret::new(std::mem::take(&mut *plain)))
    }

    pub fn read_secret(&self, id: &Id) -> Result<(Secret, String)> {
        let row = self.db.item(id)?.ok_or(Error::NotFound("item"))?;
        let meta = self.open_meta(&row)?;
        Ok((self.open_secret(&row)?, meta.content_type))
    }

    pub fn update_item(
        &mut self,
        id: &Id,
        label: Option<&str>,
        attrs: Option<&Attrs>,
        secret: Option<&Secret>,
        content_type: Option<&str>,
    ) -> Result<()> {
        let mut row = self.db.item(id)?.ok_or(Error::NotFound("item"))?;
        let mut meta = self.open_meta(&row)?;

        if let Some(label) = label {
            meta.label = label.to_owned();
        }
        if let Some(attrs) = attrs {
            meta.attrs = attrs.clone();
        }
        if let Some(content_type) = content_type {
            meta.content_type = content_type.to_owned();
        }
        Self::check_item_input(&meta.label, &meta.attrs, &meta.content_type, secret)?;
        meta.modified = now();

        if let Some(secret) = secret {
            row.secret_ct = self.seal_secret(id, &row.collection, secret.expose())?;
        }
        row.version += 1;
        row.meta_ct = self.seal_meta(&row, &meta)?;
        let tags = attrs.map(|_| self.tags(&meta.attrs)).transpose()?;

        self.db.transaction(|db| {
            db.item_put(&row)?;
            if let Some(tags) = &tags {
                db.tags_replace(id, tags)?;
            }
            Ok(())
        })
    }

    pub fn delete_item(&mut self, id: &Id) -> Result<()> {
        self.keys()?;
        if self.db.item_delete(id)? {
            Ok(())
        } else {
            Err(Error::NotFound("item"))
        }
    }

    // --- backup and check --------------------------------------------------

    /// Everything the store holds, decrypted.
    pub fn export(&self) -> Result<Vec<BackupCollection>> {
        self.keys()?;
        let mut collections = Vec::new();
        for row in self.db.collections()? {
            let meta = self.collection_meta(&row)?;
            let mut items = Vec::new();
            for id in self.db.item_ids(&row.id)? {
                let item = self.db.item(&id)?.ok_or(Error::NotFound("item"))?;
                let about = self.open_meta(&item)?;
                items.push(BackupItem {
                    id,
                    secret: self.open_secret(&item)?,
                    label: about.label,
                    attrs: about.attrs,
                    content_type: about.content_type,
                    created: about.created,
                    modified: about.modified,
                    written: about.written,
                });
            }
            collections.push(BackupCollection {
                id: row.id,
                label: meta.label,
                aliases: meta.aliases,
                protection: protection_from(row.protection)?,
                metadata: metadata_from(row.metadata)?,
                created: meta.created,
                modified: meta.modified,
                items,
            });
        }
        Ok(collections)
    }

    /// Says why the store would not take what a backup holds, if it would
    /// not. Asked before a restore begins: a refusal for such a reason is
    /// an answer and changes nothing, where a restore that fails halfway
    /// has to be undone.
    pub fn restorable(collections: &[BackupCollection]) -> Result<()> {
        for collection in collections {
            if collection.protection != Protection::Login {
                return Err(Error::Unsupported(
                    "the backup contains a collection that requires a hardware key".into(),
                ));
            }
            if collection.label.len() > 1024 {
                return Err(Error::invalid("a collection label is too long"));
            }
            if collection
                .aliases
                .iter()
                .any(|alias| alias.is_empty() || alias.len() > 64)
            {
                return Err(Error::invalid("an alias must be 1 to 64 characters long"));
            }
            for item in &collection.items {
                // Which one, or the whole file is suspect.
                Self::check_item_input(
                    &item.label,
                    &item.attrs,
                    &item.content_type,
                    Some(&item.secret),
                )
                .map_err(|err| match err {
                    Error::Invalid(why) => {
                        let label: String = item.label.chars().take(80).collect();
                        Error::invalid(format!("the item {label:?} cannot be stored: {why}"))
                    }
                    other => other,
                })?;
            }
        }
        Ok(())
    }

    /// Adds the collections and items the store does not have, by id, and
    /// changes none it has. Aliases move to the collections given; one that
    /// is left empty and nameless by that is removed. All of it or none.
    pub fn restore(&mut self, collections: &[BackupCollection]) -> Result<Restored> {
        self.keys()?;
        self.atomic(|vault| {
            let mut done = Restored::default();
            for collection in collections {
                if collection.protection != Protection::Login {
                    return Err(Error::Unsupported(
                        "the backup contains a collection that requires a hardware key".into(),
                    ));
                }
                if vault.db.collection(&collection.id)?.is_none() {
                    vault.create_collection_as(
                        collection.id,
                        &collection.label,
                        collection.metadata,
                        (collection.created, collection.modified),
                        None,
                    )?;
                    done.collections_added.push(collection.id);
                } else {
                    done.collections_kept += 1;
                }
                for item in &collection.items {
                    // Wherever it is now: an item that was moved is not
                    // brought back a second time.
                    if vault.db.item(&item.id)?.is_some() {
                        done.items_kept += 1;
                        continue;
                    }
                    let about = ItemMeta {
                        label: item.label.clone(),
                        attrs: item.attrs.clone(),
                        content_type: item.content_type.clone(),
                        created: item.created,
                        modified: item.modified,
                        // With the grants of the same backup, which keep
                        // their numbers, this says what it said there.
                        written: item.written.clone(),
                    };
                    vault.create_item_as(&collection.id, item.id, &about, &item.secret)?;
                    done.items_added.push((item.id, collection.id));
                }
            }

            let mut lost = Vec::new();
            for collection in collections {
                for alias in &collection.aliases {
                    let had = vault.alias(alias)?;
                    if had != Some(collection.id) {
                        vault.set_alias(alias, Some(collection.id))?;
                        lost.extend(had);
                    }
                }
            }
            // Getting its aliases back is not a change to a collection that
            // was just restored: it keeps the times it had.
            for collection in collections {
                if !done.collections_added.contains(&collection.id) {
                    continue;
                }
                let mut row = vault
                    .db
                    .collection(&collection.id)?
                    .ok_or(Error::NotFound("collection"))?;
                let mut meta = vault.collection_meta(&row)?;
                if meta.modified != collection.modified {
                    meta.modified = collection.modified;
                    vault.write_collection(&mut row, &meta)?;
                }
            }
            for id in lost {
                if vault.db.item_count(Some(&id))? == 0 && vault.aliases_of(&id)?.is_empty() {
                    vault.delete_collection(&id)?;
                    done.collections_removed.push(id);
                }
            }
            Ok(done)
        })
    }

    /// Reads every row the way a request would and says what does not hold
    /// up. Changes nothing.
    pub fn check(&self) -> Result<Checked> {
        let keys = self.keys()?;
        let mut problems = self.db.self_check()?;

        let slots = self.db.keyslots(db::TARGET_STORE)?;
        if !slots.iter().any(|slot| slot.kind == db::SLOT_PASSWORD) {
            problems.push("the store has no password keyslot".into());
        }

        let rows = self.db.collections()?;
        let mut aliases = Vec::new();
        for row in &rows {
            match self.collection_meta(row) {
                Ok(meta) => aliases.extend(meta.aliases.into_iter().map(|alias| (alias, row.id))),
                Err(_) => problems.push(format!(
                    "collection {}: its metadata cannot be decrypted",
                    row.id
                )),
            }
            if !keys.collections.contains_key(&row.id) {
                problems.push(format!("collection {}: its key is missing", row.id));
            }
        }
        aliases.sort();
        if aliases != self.db.aliases()? {
            problems.push("the alias table does not match the collections".into());
        }

        let items = self.db.all_items(None)?;
        for (id, _) in &items {
            let Some(row) = self.db.item(id)? else {
                continue;
            };
            match self.open_meta(&row) {
                Ok(about) => {
                    let mut tags: Vec<Vec<u8>> = self
                        .tags(&about.attrs)?
                        .iter()
                        .map(|tag| tag.to_vec())
                        .collect();
                    tags.sort();
                    tags.dedup();
                    if tags != self.db.item_tags(id)? {
                        problems.push(format!(
                            "item {id}: the search index does not match its attributes"
                        ));
                    }
                }
                Err(_) => problems.push(format!("item {id}: its metadata cannot be decrypted")),
            }
            if keys.collections.contains_key(&row.collection) && self.open_secret(&row).is_err() {
                problems.push(format!("item {id}: its secret cannot be decrypted"));
            }
        }
        Ok(Checked {
            collections: rows.len() as u64,
            items: items.len() as u64,
            problems,
        })
    }

    /// How many rows the grants table has, whether or not they decrypt.
    pub fn grant_rows(&self) -> Result<u64> {
        Ok(self.db.grants()?.len() as u64)
    }

    // --- encrypted side tables ---------------------------------------------

    pub fn grant_put(&self, id: &Id, plain: &[u8]) -> Result<()> {
        let aad = crypto::row_aad(self.store_id()?, "grants", id.as_bytes(), 0);
        self.db
            .grant_put(id, &crypto::seal(&self.keys()?.grants, &aad, plain))
    }

    /// Stored grants. Rows that fail authentication are skipped: a forged
    /// row must not grant anything, and must not keep the store from
    /// unlocking either.
    pub fn grants_load(&self) -> Result<Vec<StoredGrant>> {
        let key = &self.keys()?.grants;
        let store_id = self.store_id()?;
        let mut out = Vec::new();
        for row in self.db.grants()? {
            let aad = crypto::row_aad(store_id, "grants", row.id.as_bytes(), 0);
            match crypto::open(key, &aad, &row.ct) {
                Ok(plain) => out.push(StoredGrant {
                    id: row.id,
                    plain,
                    last_used: row.last_used,
                    uses: row.uses,
                }),
                Err(_) => eprintln!(
                    "vaultd: ignoring grant {} that fails authentication",
                    row.id
                ),
            }
        }
        Ok(out)
    }

    pub fn grant_delete(&self, id: &Id) -> Result<bool> {
        self.db.grant_delete(id)
    }

    pub fn grant_touch(&self, id: &Id) -> Result<()> {
        self.db.grant_touch(id, now())
    }

    pub fn sealed_get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some((generation, ct)) = self.db.sealed_get(name)? else {
            return Ok(None);
        };
        let aad = crypto::row_aad(self.store_id()?, "sealed", name.as_bytes(), generation);
        crypto::open(&self.keys()?.sealed, &aad, &ct)
            .map(Some)
            .map_err(|_| Error::Corrupt("sealed data"))
    }

    pub fn sealed_put(&self, name: &str, plain: &[u8]) -> Result<()> {
        let generation = self.db.sealed_get(name)?.map_or(1, |(g, _)| g + 1);
        let aad = crypto::row_aad(self.store_id()?, "sealed", name.as_bytes(), generation);
        self.db.sealed_put(
            name,
            generation,
            &crypto::seal(&self.keys()?.sealed, &aad, plain),
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rusqlite::Connection;

    use super::*;

    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> TempDir {
            let dir = std::env::temp_dir().join(format!(
                "vaultd-test-{name}-{}-{}",
                std::process::id(),
                Id::random()
            ));
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn attrs(pairs: &[(&str, &str)]) -> Attrs {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// A fresh unlocked store with password "pw".
    pub(crate) fn new_vault(name: &str) -> (TempDir, Vault, String, Id) {
        let dir = TempDir::new(name);
        let mut vault = Vault::open(&dir.0).unwrap();
        assert_eq!(vault.state(), StoreState::Uninitialised);
        let (code, default) = vault.init(b"pw", KdfParams::TESTING).unwrap();
        (dir, vault, code, default)
    }

    fn unlock(vault: &mut Vault, credential: Credential) -> bool {
        match vault.unlock_material().unwrap().try_credential(&credential) {
            Some(master) => {
                vault.install_master(master).unwrap();
                true
            }
            None => false,
        }
    }

    #[test]
    fn items_survive_lock_and_reopen() {
        let (dir, mut vault, code, default) = new_vault("reopen");
        let a = attrs(&[("service", "mail"), ("user", "ada")]);
        let id = vault
            .create_item(&default, "Mail", &a, &Secret::from("hunter2"), "text/plain")
            .unwrap();

        vault.lock();
        assert_eq!(vault.state(), StoreState::Locked);
        assert!(matches!(vault.read_secret(&id), Err(Error::Locked)));
        assert!(matches!(vault.item_meta(&id), Err(Error::Locked)));
        // Lookup by attributes still works, through the blind index.
        assert_eq!(vault.find(&a, None).unwrap(), vec![(id, default)]);
        assert_eq!(
            vault
                .resolve(&CollectionRef::Alias("default".into()))
                .unwrap(),
            default
        );

        drop(vault);
        let mut vault = Vault::open(&dir.0).unwrap();
        assert_eq!(vault.state(), StoreState::Locked);
        assert!(!unlock(
            &mut vault,
            Credential::Password(Secret::from("wrong"))
        ));
        assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));

        let (secret, content_type) = vault.read_secret(&id).unwrap();
        assert_eq!(secret.expose(), b"hunter2");
        assert_eq!(content_type, "text/plain");
        assert_eq!(vault.item_meta(&id).unwrap().attrs, a);

        vault.lock();
        assert!(unlock(
            &mut vault,
            Credential::Recovery(Secret::from(code.to_lowercase().as_str()))
        ));
        assert_eq!(vault.read_secret(&id).unwrap().0.expose(), b"hunter2");
    }

    #[test]
    fn search_matches_subsets_of_attributes() {
        let (_dir, mut vault, _, default) = new_vault("search");
        let secret = Secret::from("x");
        let one = vault
            .create_item(
                &default,
                "one",
                &attrs(&[("a", "1"), ("b", "2")]),
                &secret,
                "",
            )
            .unwrap();
        let two = vault
            .create_item(&default, "two", &attrs(&[("a", "1")]), &secret, "")
            .unwrap();

        let ids =
            |found: Vec<(Id, Id)>| -> HashSet<Id> { found.into_iter().map(|f| f.0).collect() };

        assert_eq!(
            ids(vault.find(&attrs(&[("a", "1")]), None).unwrap()),
            HashSet::from([one, two])
        );
        assert_eq!(
            ids(vault.find(&attrs(&[("a", "1"), ("b", "2")]), None).unwrap()),
            HashSet::from([one])
        );
        assert!(vault.find(&attrs(&[("a", "2")]), None).unwrap().is_empty());
        // Name and value are framed, so ("ab", "c") is not ("a", "bc").
        assert!(vault.find(&attrs(&[("a1", "")]), None).unwrap().is_empty());
        assert_eq!(
            ids(vault.find(&Attrs::new(), None).unwrap()),
            HashSet::from([one, two])
        );

        assert_eq!(
            vault.find_exact(&default, &attrs(&[("a", "1")])).unwrap(),
            Some(two)
        );
        assert_eq!(
            vault.find_exact(&default, &attrs(&[("b", "2")])).unwrap(),
            None
        );

        vault
            .update_item(
                &two,
                Some("renamed"),
                Some(&attrs(&[("c", "3")])),
                None,
                None,
            )
            .unwrap();
        assert!(ids(vault.find(&attrs(&[("a", "1")]), None).unwrap()) == HashSet::from([one]));
        assert_eq!(vault.item_meta(&two).unwrap().label, "renamed");
        assert_eq!(vault.read_secret(&two).unwrap().0.expose(), b"x");

        vault.delete_item(&one).unwrap();
        assert!(matches!(vault.read_secret(&one), Err(Error::NotFound(_))));
        assert!(vault.find(&attrs(&[("b", "2")]), None).unwrap().is_empty());
    }

    #[test]
    fn ciphertexts_cannot_be_moved_between_rows() {
        let (dir, mut vault, _, default) = new_vault("swap");
        let one = vault
            .create_item(&default, "one", &Attrs::new(), &Secret::from("first"), "")
            .unwrap();
        let two = vault
            .create_item(&default, "two", &Attrs::new(), &Secret::from("second"), "")
            .unwrap();

        let raw = Connection::open(dir.0.join("store.db")).unwrap();
        let ct: Vec<u8> = raw
            .query_row(
                "SELECT secret_ct FROM items WHERE id = ?1",
                [one.as_bytes()],
                |r| r.get(0),
            )
            .unwrap();
        raw.execute(
            "UPDATE items SET secret_ct = ?1 WHERE id = ?2",
            rusqlite::params![ct, two.as_bytes()],
        )
        .unwrap();

        assert_eq!(vault.read_secret(&one).unwrap().0.expose(), b"first");
        assert!(matches!(vault.read_secret(&two), Err(Error::Corrupt(_))));
    }

    #[test]
    fn a_collection_flipped_to_open_stops_decrypting() {
        let (dir, vault, _, default) = new_vault("flip");
        assert_eq!(
            vault.collection_mode(&default).unwrap(),
            MetadataMode::Private
        );

        let raw = Connection::open(dir.0.join("store.db")).unwrap();
        raw.execute("UPDATE collections SET metadata = 1", [])
            .unwrap();

        assert!(matches!(
            vault.collection_mode(&default),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn aliases_move_and_collections_delete() {
        let (_dir, mut vault, _, default) = new_vault("alias");
        let other = vault
            .create_collection("Work", MetadataMode::Open, Some("work"))
            .unwrap();
        assert_eq!(other.aliases, ["work"]);
        assert_eq!(other.label.as_deref(), Some("Work"));

        vault.set_alias("default", Some(other.id)).unwrap();
        assert_eq!(
            vault
                .resolve(&CollectionRef::Alias("default".into()))
                .unwrap(),
            other.id
        );
        assert!(vault.collection_info(&default).unwrap().aliases.is_empty());

        let item = vault
            .create_item(&other.id, "x", &Attrs::new(), &Secret::from("s"), "")
            .unwrap();
        vault.delete_collection(&other.id).unwrap();
        assert!(matches!(vault.read_secret(&item), Err(Error::NotFound(_))));
        assert!(
            vault
                .resolve(&CollectionRef::Alias("default".into()))
                .is_err()
        );
        assert_eq!(vault.counts().unwrap(), (1, 0));

        vault.lock();
        let info = vault.list_collections().unwrap();
        assert_eq!(info.len(), 1);
        assert!(info[0].label.is_none() && info[0].locked);
    }

    #[test]
    fn changing_the_password_retires_the_old_one() {
        let (_dir, mut vault, code, _) = new_vault("passwd");
        vault.set_password(b"new", KdfParams::TESTING).unwrap();
        vault.lock();
        assert!(!unlock(
            &mut vault,
            Credential::Password(Secret::from("pw"))
        ));
        assert!(unlock(
            &mut vault,
            Credential::Password(Secret::from("new"))
        ));
        vault.lock();
        assert!(unlock(
            &mut vault,
            Credential::Recovery(Secret::from(code.as_str()))
        ));

        let material = vault.unlock_material().unwrap();
        let master = material
            .try_credential(&Credential::Password(Secret::from("new")))
            .unwrap();
        assert!(vault.is_master(&master));
        assert!(!vault.is_master(&Key::random()));
    }

    #[test]
    fn a_lost_service_key_is_replaced_and_the_index_rebuilt() {
        let (dir, mut vault, _, default) = new_vault("reindex");
        let a = attrs(&[("k", "v")]);
        let id = vault
            .create_item(&default, "x", &a, &Secret::from("s"), "")
            .unwrap();
        drop(vault);

        fs::remove_file(dir.0.join("service.key")).unwrap();
        let mut vault = Vault::open(&dir.0).unwrap();
        assert!(
            vault.find(&a, None).unwrap().is_empty(),
            "old tags are useless"
        );
        assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));
        assert_eq!(vault.find(&a, None).unwrap(), vec![(id, default)]);
    }

    #[test]
    fn side_tables_authenticate_their_rows() {
        let (dir, vault, _, _) = new_vault("sealed");
        vault.sealed_put("policy", b"one").unwrap();
        vault.sealed_put("policy", b"two").unwrap();
        assert_eq!(&vault.sealed_get("policy").unwrap().unwrap()[..], b"two");
        assert!(vault.sealed_get("absent").unwrap().is_none());

        let (a, b) = (Id::random(), Id::random());
        vault.grant_put(&a, b"grant-a").unwrap();
        vault.grant_put(&b, b"grant-b").unwrap();
        assert_eq!(vault.grants_load().unwrap().len(), 2);

        // Copying one grant's ciphertext onto another id must not load.
        let raw = Connection::open(dir.0.join("store.db")).unwrap();
        let ct: Vec<u8> = raw
            .query_row("SELECT ct FROM grants WHERE id = ?1", [a.as_bytes()], |r| {
                r.get(0)
            })
            .unwrap();
        raw.execute(
            "UPDATE grants SET ct = ?1 WHERE id = ?2",
            rusqlite::params![ct, b.as_bytes()],
        )
        .unwrap();
        let loaded = vault.grants_load().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, a);
    }
    #[test]
    fn a_store_takes_as_many_collections_as_it_has_memory_for_keys_and_no_more() {
        let (_dir, mut vault, _code, _default) = new_vault("full");
        let add = |vault: &mut Vault| vault.create_collection("More", MetadataMode::Private, None);
        // The default collection is the first.
        for _ in 1..MAX_COLLECTIONS {
            add(&mut vault).unwrap();
        }
        assert!(matches!(add(&mut vault), Err(Error::Invalid(_))));

        // All of their keys fit when the store is opened again, twice over
        // while the keys of before are still held.
        vault.lock();
        assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));
        assert!(unlock(&mut vault, Credential::Password(Secret::from("pw"))));
        let last = vault.list_collections().unwrap().pop().unwrap();
        vault.delete_collection(&last.id).unwrap();
        add(&mut vault).unwrap();
        assert!(matches!(add(&mut vault), Err(Error::Invalid(_))));
    }
}
