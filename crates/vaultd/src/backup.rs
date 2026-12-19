//! The backup file, and the files backups are written to and read from.
//!
//! ```text
//! "VAULTD-BACKUP\n"   14 bytes
//! version             1 byte
//! header length       4 bytes, little endian
//! header              CBOR: what is needed to make the key
//! body                XChaCha20-Poly1305 over the CBOR of a `Backup`
//! ```
//!
//! Everything before the body is authenticated with it, so a header that
//! was edited fails the same way a wrong passphrase does.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::FileTypeExt;

use serde::{Deserialize, Serialize};
use vaultd_proto::{
    BACKUP_FORMAT, Backup, ById, Channel, CheckReply, Event, Export, Exported, GrantInfo, Import,
    Imported, ItemEvent, Lifetime, ObjectMatch, Policy, Reply, frame,
};
use zeroize::Zeroizing;

use crate::core::{Caller, Cx, Inner, Session, State, note};
use crate::crypto::{self, KdfParams};
use crate::db;
use crate::error::{Error, Result};
use crate::policy;
use crate::vault::{Vault, now};

const MAGIC: &[u8; 14] = b"VAULTD-BACKUP\n";
/// The version of the file layout above. The contents carry their own.
const VERSION: u8 = 1;
/// A header is a salt and four numbers.
const MAX_HEADER: usize = 1024;
/// Far more than a keyring holds, and little enough to read into memory.
pub const MAX_BACKUP: u64 = vaultd_proto::MAX_BACKUP_BYTES as u64;

#[derive(Serialize, Deserialize)]
struct Header {
    salt: Vec<u8>,
    m_kib: u32,
    t: u32,
    p: u32,
    created: i64,
}

/// Encrypts the contents of a backup under a key made from `passphrase`.
pub fn seal(passphrase: &[u8], kdf: KdfParams, created: i64, contents: &[u8]) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(Error::invalid("the passphrase must not be empty"));
    }
    let mut salt = vec![0u8; 16];
    vaultd_proto::random_bytes(&mut salt);
    let key = crypto::stretch(passphrase, &salt, kdf)
        .map_err(|err| Error::Internal(format!("argon2: {err}")))?;
    let header = frame::encode(&Header {
        salt,
        m_kib: kdf.m_kib,
        t: kdf.t,
        p: kdf.p,
        created,
    })?;

    let mut file = Vec::with_capacity(contents.len() + header.len() + 64);
    file.extend_from_slice(MAGIC);
    file.push(VERSION);
    file.extend_from_slice(&(header.len() as u32).to_le_bytes());
    file.extend_from_slice(&header);
    let body = crypto::seal(&key, &file, contents);
    file.extend_from_slice(&body);
    Ok(file)
}

/// The contents of a backup file, given what it was encrypted under.
pub fn open(passphrase: &[u8], file: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let not_one = || Error::invalid("the file is not a vaultd backup");
    let rest = file.strip_prefix(MAGIC).ok_or_else(not_one)?;
    let (version, rest) = rest.split_first().ok_or_else(not_one)?;
    if *version != VERSION {
        return Err(Error::invalid(format!(
            "the backup has format {version}, but this vaultd reads format {VERSION}. \
             It was written by a newer vaultd."
        )));
    }
    let (length, rest) = rest.split_first_chunk::<4>().ok_or_else(not_one)?;
    let length = u32::from_le_bytes(*length) as usize;
    if length > MAX_HEADER || length > rest.len() {
        return Err(not_one());
    }
    let (header, body) = rest.split_at(length);
    let authenticated = &file[..file.len() - body.len()];
    let header: Header = frame::decode(header).map_err(|_| not_one())?;
    let kdf = KdfParams {
        m_kib: header.m_kib,
        t: header.t,
        p: header.p,
    };
    if !kdf.is_sane() || header.salt.len() < 8 {
        return Err(not_one());
    }
    let key = crypto::stretch(passphrase, &header.salt, kdf)
        .map_err(|err| Error::Internal(format!("argon2: {err}")))?;
    crypto::open(&key, authenticated, body)
        .map_err(|_| Error::Denied("wrong passphrase, or the backup is damaged".into()))
}

/// The file behind a descriptor a client handed over, if it is one the
/// core can use without ever waiting: a regular file. A pipe that nobody
/// reads would hold the core up, and with it everyone else.
pub fn regular(fd: Option<BorrowedFd<'_>>) -> Result<File> {
    let fd = fd.ok_or_else(|| Error::invalid("this request requires a file descriptor"))?;
    let file = File::from(fd.try_clone_to_owned()?);
    let kind = file.metadata()?.file_type();
    if !kind.is_file() || kind.is_fifo() || kind.is_socket() {
        return Err(Error::invalid("the descriptor is not a regular file"));
    }
    Ok(file)
}

/// Replaces what `file` holds with `contents`.
pub fn write(mut file: &File, contents: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.set_len(0)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn check_size(size: u64) -> Result<()> {
    if size > MAX_BACKUP {
        return Err(Error::invalid("the file is too large to be a backup"));
    }
    Ok(())
}

/// Everything `file` holds, from its start.
pub fn read(mut file: &File) -> Result<Zeroizing<Vec<u8>>> {
    let size = file.metadata()?.len();
    check_size(size)?;
    file.seek(SeekFrom::Start(0))?;
    let mut contents = Zeroizing::new(Vec::with_capacity(size as usize));
    file.take(MAX_BACKUP + 1).read_to_end(&mut contents)?;
    check_size(contents.len() as u64)?;
    Ok(contents)
}

/// An error about the client's file is the client's to hear, in words.
fn file_error(doing: &str, err: io::Error) -> Error {
    Error::invalid(format!("cannot {doing} the file: {err}"))
}

impl Inner {
    /// Writes a backup, or everything in the clear, into the caller's file.
    ///
    /// The store is read under the state lock and in one piece. Making the
    /// key and writing the file come after, without the lock: both take a
    /// while, and the file is the caller's and may be as slow as it likes.
    pub(crate) fn export(
        &self,
        session: &Session,
        caller: &Caller<'_>,
        export: Export,
    ) -> Result<Reply> {
        let created = now();
        let (file, contents, exported, mut record) = {
            let state = self.lock();
            let cx = state.cx(session, caller);
            state.may_back_up(&cx)?;
            let file = regular(caller.file)?;
            let backup = state.snapshot(created)?;
            let exported = Exported {
                collections: backup.collections.len() as u64,
                items: backup
                    .collections
                    .iter()
                    .map(|c| c.items.len() as u64)
                    .sum(),
                grants: backup.grants.len() as u64,
            };
            let contents = frame::encode_bounded(&backup, vaultd_proto::MAX_BACKUP_BYTES)
                .map_err(|_| Error::invalid("the backup exceeds 256 MiB"))?;
            let mut record = cx.record("Export", "started");
            note(
                &mut record,
                match export.passphrase {
                    Some(_) => "encrypted",
                    None => "plain",
                },
            );
            note(&mut record, format!("{} items", exported.items));
            // No record, no export.
            state.record(record.clone())?;
            (file, contents, exported, record)
        };
        let result = (|| {
            check_size(contents.len() as u64)?;
            let written = match &export.passphrase {
                Some(passphrase) => {
                    Zeroizing::new(seal(passphrase.expose(), self.kdf(), created, &contents)?)
                }
                None => contents,
            };
            check_size(written.len() as u64)?;
            write(&file, &written).map_err(|err| file_error("write", err))
        })();
        record.outcome = if result.is_ok() { "ok" } else { "failed" }.into();
        self.lock().record(record)?;
        result?;
        Ok(Reply::Exported(exported))
    }

    /// Adds what a backup holds and the store does not.
    pub(crate) fn import(
        &self,
        session: &Session,
        caller: &Caller<'_>,
        import: Import,
    ) -> Result<Reply> {
        let file = {
            let state = self.lock();
            state.may_back_up(&state.cx(session, caller))?;
            regular(caller.file)?
        };
        let sealed = read(&file)?;
        let contents = match &import.passphrase {
            Some(passphrase) => open(passphrase.expose(), &sealed)?,
            // In the clear, as an export without a passphrase writes it.
            None if sealed.starts_with(MAGIC) => {
                return Err(Error::invalid(
                    "the file is an encrypted backup, and no passphrase was given",
                ));
            }
            None => sealed,
        };
        let unreadable = || match import.passphrase {
            Some(_) => Error::invalid("the backup decrypts, but its contents cannot be parsed"),
            None => Error::invalid("the file is not a vaultd backup"),
        };
        let backup: Backup = frame::decode(&contents).map_err(|_| unreadable())?;
        drop(contents);
        if !(1..=BACKUP_FORMAT).contains(&backup.format) {
            return Err(Error::invalid(format!(
                "unsupported backup contents format {}. This vaultd reads formats 1 through {BACKUP_FORMAT}.",
                backup.format
            )));
        }
        if let Some(policy) = &backup.policy {
            policy::validate(policy)?;
        }
        Vault::restorable(&backup.collections)?;

        // The store may have been locked while the key was being made.
        let mut state = self.lock();
        let cx = state.cx(session, caller);
        state.may_back_up(&cx)?;
        state
            .restore(&cx, backup, import.grants)
            .map(Reply::Imported)
    }
}

impl State {
    /// A backup holds every secret of every program, and an import can
    /// bring back permissions: both need the password, typed a moment ago
    /// into the program that asks.
    fn may_back_up(&self, cx: &Cx<'_>) -> Result<()> {
        if cx.session.channel != Channel::Direct {
            return Err(Error::Unsupported(
                "cannot export or import over a relayed connection".into(),
            ));
        }
        self.require_unlocked()?;
        self.require_root(cx)?;
        cx.require_fresh()
    }

    /// The policy the user stored, if they stored one.
    fn stored_policy(&self) -> Result<Option<Policy>> {
        match self.vault.sealed_get("policy")? {
            Some(bytes) => frame::decode(&bytes)
                .map(Some)
                .map_err(|_| Error::Corrupt("policy")),
            None => Ok(None),
        }
    }

    fn snapshot(&self, created: i64) -> Result<Backup> {
        Ok(Backup {
            format: BACKUP_FORMAT,
            created,
            collections: self.vault.export()?,
            policy: self.stored_policy()?,
            grants: self
                .grants
                .list()
                .iter()
                .filter(|grant| grant.lifetime == Lifetime::Persistent)
                .cloned()
                .collect(),
        })
    }

    fn object_exists(&self, object: &ObjectMatch) -> Result<bool> {
        Ok(match object {
            ObjectMatch::Item(id) => self.vault.db().item(id)?.is_some(),
            ObjectMatch::Collection(id) => self.vault.db().collection(id)?.is_some(),
        })
    }

    fn restore(&mut self, cx: &Cx<'_>, backup: Backup, with_grants: bool) -> Result<Imported> {
        let policy = match &backup.policy {
            Some(policy) if self.vault.sealed_get("policy")?.is_none() => {
                if self.keys.keys.is_empty()
                    && policy
                        .rules
                        .iter()
                        .any(|r| r.level == Some(vaultd_proto::Level::Touch))
                {
                    return Err(Error::invalid(
                        "the backup policy requires a security key. Add a key before importing.",
                    ));
                }
                Some(frame::encode(policy)?)
            }
            _ => None,
        };
        let mut record = cx.record("Import", "ok");
        let (restored, imported) = self.atomically(|state| {
            let restored = state.vault.restore(&backup.collections)?;
            let mut newest = state.grants.clock();
            for (id, _) in &restored.items_added {
                if let Some(writer) = state.vault.item_meta(id)?.written {
                    newest = newest.max(writer.at);
                }
            }
            state.grants.advance(&state.vault, newest)?;
            for collection in &restored.collections_removed {
                state
                    .grants
                    .forget(&state.vault, ObjectMatch::Collection(*collection))?;
            }
            let mut grants_added = 0;
            if with_grants {
                for grant in &backup.grants {
                    if state.object_exists(&grant.object)?
                        && state.grants.insert(&state.vault, grant)?
                    {
                        grants_added += 1;
                    }
                }
            }
            // A store that has a policy of its own keeps it.
            let policy_restored = match &policy {
                Some(sealed) => {
                    state.vault.sealed_put("policy", sealed)?;
                    true
                }
                _ => false,
            };
            let imported = Imported {
                collections_added: restored.collections_added.len() as u64,
                collections_kept: restored.collections_kept,
                collections_removed: restored.collections_removed.len() as u64,
                items_added: restored.items_added.len() as u64,
                items_kept: restored.items_kept,
                grants_added,
                policy_restored,
            };
            note(
                &mut record,
                format!(
                    "{} collections, {} items, {} grants{}",
                    imported.collections_added,
                    imported.items_added,
                    imported.grants_added,
                    if policy_restored { ", policy" } else { "" }
                ),
            );
            state.record(record)?;
            Ok((restored, imported))
        })?;

        if imported.policy_restored
            && let Some(policy) = backup.policy
        {
            self.policy = policy;
            self.invalidate_inventory();
        }
        for id in restored.collections_added {
            self.emit(Event::CollectionCreated(ById { id }));
        }
        for (id, collection) in restored.items_added {
            self.emit(Event::ItemCreated(ItemEvent { id, collection }));
        }
        for id in restored.collections_removed {
            self.emit(Event::CollectionDeleted(ById { id }));
        }
        Ok(imported)
    }

    /// Reads everything the way requests would and lists what does not
    /// hold up. Changes nothing, and leaves no record: it is run to find
    /// out whether records can still be written at all.
    pub(crate) fn check(&self, cx: &Cx<'_>) -> Result<CheckReply> {
        self.require_unlocked()?;
        cx.require_fresh()?;
        let checked = self.vault.check()?;
        let mut problems = checked.problems;
        if self.vault.desktop_settings().is_err() {
            problems.push("desktop settings cannot be verified".into());
        }
        if crate::lookups::Lookups::read(&self.vault).is_err() {
            problems.push("saved lookup connections cannot be verified".into());
        }

        let rows = self.vault.grant_rows()?;
        let stored = self.vault.grants_load()?;
        if (stored.len() as u64) < rows {
            problems.push(format!(
                "{} persistent grants cannot be decrypted",
                rows - stored.len() as u64
            ));
        }
        for row in &stored {
            let id = row.id;
            match frame::decode::<GrantInfo>(&row.plain) {
                Ok(grant) if grant.id != id || grant.lifetime != Lifetime::Persistent => {
                    problems.push(format!(
                        "grant {id}: its contents do not match its database row"
                    ));
                }
                Ok(grant) => {
                    if !self.object_exists(&grant.object)? {
                        problems.push(format!(
                            "grant {id}: its item or collection no longer exists. \
                             Remove it with `vaultctl grant revoke {id}`."
                        ));
                    }
                }
                Err(_) => problems.push(format!("grant {id}: it cannot be parsed")),
            }
        }

        match self.stored_policy() {
            Ok(Some(policy)) => {
                if let Err(err) = policy::validate(&policy) {
                    problems.push(format!("the policy is not valid: {err}"));
                }
            }
            Ok(None) => {}
            Err(_) => problems.push("the policy cannot be decrypted or parsed".into()),
        }

        let audit = self.audit.verify(&self.vault)?;
        if let Some(seq) = audit.first_bad {
            problems.push(format!(
                "the audit log fails verification from record {seq} onwards"
            ));
        }

        Ok(CheckReply {
            ok: problems.is_empty(),
            format: u32::from(db::FORMAT_VERSION),
            collections: checked.collections,
            items: checked.items,
            grants: rows,
            audit_records: audit.records,
            problems,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_includes_the_encrypted_envelope() {
        let overhead = seal(b"pw", KdfParams::TESTING, 1, b"").unwrap().len() as u64;
        assert!(overhead > 0);
        let payload = MAX_BACKUP - overhead;
        assert!(check_size(payload + overhead).is_ok());
        assert!(check_size(payload + 1 + overhead).is_err());
    }

    #[test]
    fn a_backup_opens_with_its_passphrase_and_nothing_else() {
        let file = seal(b"correct horse", KdfParams::TESTING, 7, b"the contents").unwrap();
        assert_eq!(&**open(b"correct horse", &file).unwrap(), b"the contents");
        assert!(matches!(open(b"wrong", &file), Err(Error::Denied(_))));
        // Two backups of the same thing share nothing but the frame.
        let again = seal(b"correct horse", KdfParams::TESTING, 7, b"the contents").unwrap();
        assert_ne!(file[19..], again[19..]);
    }

    #[test]
    fn every_byte_of_a_backup_is_authenticated() {
        let file = seal(b"pw", KdfParams::TESTING, 7, b"the contents").unwrap();
        for index in 0..file.len() {
            let mut bent = file.clone();
            bent[index] ^= 1;
            assert!(open(b"pw", &bent).is_err(), "byte {index} can be changed");
        }
        for length in 0..file.len() {
            assert!(open(b"pw", &file[..length]).is_err(), "cut at {length}");
        }
    }

    #[test]
    fn other_files_and_newer_backups_are_told_apart() {
        let message = |file: &[u8]| match open(b"pw", file) {
            Err(Error::Invalid(message)) => message,
            other => panic!("{:?}", other.map(|_| ())),
        };
        assert!(message(b"{\"format\": \"vaultd-export\"}").contains("not a vaultd backup"));
        assert!(message(b"").contains("not a vaultd backup"));
        let mut newer = seal(b"pw", KdfParams::TESTING, 7, b"x").unwrap();
        newer[MAGIC.len()] = VERSION + 1;
        assert!(message(&newer).contains("newer vaultd"));
        // A header that asks for more memory than is sane is not obeyed.
        let mut greedy = MAGIC.to_vec();
        greedy.push(VERSION);
        let header = frame::encode(&Header {
            salt: vec![0; 16],
            m_kib: u32::MAX,
            t: 1,
            p: 1,
            created: 0,
        })
        .unwrap();
        greedy.extend_from_slice(&(header.len() as u32).to_le_bytes());
        greedy.extend_from_slice(&header);
        greedy.extend_from_slice(&[0; 64]);
        assert!(message(&greedy).contains("not a vaultd backup"));
    }

    #[test]
    fn only_regular_files_are_written_to() {
        let (reader, _writer) = io::pipe().unwrap();
        use std::os::fd::AsFd;
        assert!(matches!(
            regular(Some(reader.as_fd())),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(regular(None), Err(Error::Invalid(_))));

        let path = std::env::temp_dir().join(format!("vaultd-backup-{}", std::process::id()));
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let same = regular(Some(file.as_fd())).unwrap();
        write(&same, b"a longer first version").unwrap();
        write(&same, b"second").unwrap();
        assert_eq!(&**read(&file).unwrap(), b"second");
        std::fs::remove_file(path).unwrap();
    }
}
