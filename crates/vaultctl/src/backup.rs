//! `check`, `export` and `import`.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::Serialize;
use vaultd_proto::client::unexpected;
use vaultd_proto::{
    Backup, BackupCollection, BackupItem, Call, ClientError, ErrorCode, Export, Exported,
    GrantInfo, Import, Imported, MetadataMode, ObjectMatch, Ops, Origin, Policy, Reply, Secret,
    StoreState, SubjectMatch, frame,
};

use crate::output::{self, count};
use crate::session::{Failure, Result, Session};

/// The version of the JSON that `export --plain` writes.
const PLAIN_VERSION: u32 = 1;

pub fn check(session: &mut Session) -> Result<()> {
    // Checking needs the store open. One that was locked is locked again
    // afterwards, whatever the check found.
    let was_locked = session.hello.state == StoreState::Locked;
    let checked = check_open(session);
    if was_locked {
        let locked = session.call(Call::Lock);
        if checked.is_ok() {
            locked?;
        }
    }
    checked
}

fn check_open(session: &mut Session) -> Result<()> {
    session.elevate()?;
    let found = match session.call(Call::Check)? {
        Reply::Check(found) => found,
        other => return Err(unexpected(&other).into()),
    };
    println!(
        "format {}, {}, {}, {}, {}",
        found.format,
        count(found.collections as usize, "collection"),
        count(found.items as usize, "item"),
        count(found.grants as usize, "grant"),
        count(found.audit_records as usize, "audit record"),
    );
    if found.ok {
        return Ok(());
    }
    for problem in &found.problems {
        println!(
            "{}  {}",
            output::paint(output::Paint::Red, "problem"),
            output::plain(problem)
        );
    }
    Err(Failure::message(count(found.problems.len(), "problem")))
}

/// A file that takes the place of `path` once it is complete, so that a
/// backup that could not be finished never replaces one that was.
struct Pending {
    file: File,
    temporary: PathBuf,
    path: PathBuf,
}

impl Pending {
    fn create(path: &Path) -> Result<Pending> {
        let mut name = OsString::from(".");
        name.push(
            path.file_name().ok_or_else(|| {
                Failure::message(format!("{} is not a file name", path.display()))
            })?,
        );
        name.push(format!(".{}.part", std::process::id()));
        let temporary = path.with_file_name(name);
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|err| {
                Failure::message(format!(
                    "cannot create {}: {}",
                    temporary.display(),
                    output::os_error(&err)
                ))
            })?;
        Ok(Pending {
            file,
            temporary,
            path: path.to_owned(),
        })
    }

    fn keep(self) -> Result<()> {
        let done = self.file.sync_all().and_then(|()| {
            crate::publication::Publish::Replace.install(&self.temporary, &self.path)
        });
        done.map_err(|err| {
            let _ = fs::remove_file(&self.temporary);
            Failure::message(format!(
                "cannot write {}: {}",
                self.path.display(),
                output::os_error(&err)
            ))
        })?;
        crate::publication::sync_parent(&self.path)
    }

    fn discard(self) {
        let _ = fs::remove_file(&self.temporary);
    }
}

/// A file that exists only in memory, for the core to write into.
pub(crate) fn memory_file() -> io::Result<File> {
    // SAFETY: the name is a NUL-terminated literal; the call returns a new
    // descriptor that nothing else owns, or -1.
    let fd = unsafe { libc::memfd_create(c"vaultctl".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created, and owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn everything(mut file: &File) -> io::Result<Vec<u8>> {
    // The core wrote through the same open file, so the position is its.
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn exported(reply: Reply) -> Result<Exported> {
    match reply {
        Reply::Exported(exported) => Ok(exported),
        other => Err(unexpected(&other).into()),
    }
}

pub fn export(session: &mut Session, path: &Path, plain: bool, passphrase: bool) -> Result<()> {
    let to_stdout = path == Path::new("-");
    if to_stdout && !plain {
        return Err(Failure::new(
            "an encrypted backup must go to a file. Only --plain can go to standard output.",
        ));
    }
    if plain {
        session.elevate()?;
        let memory = memory_file()?;
        exported(
            session.call_with_file(|| Call::Export(Export { passphrase: None }), memory.as_fd())?,
        )?;
        let contents = zeroing(everything(&memory)?);
        let backup: Backup = frame::decode(&contents.0).map_err(|err| {
            Failure::message(format!(
                "vaultd returned an export that cannot be read: {err}"
            ))
        })?;
        if to_stdout {
            let mut out = io::stdout().lock();
            write_plain(&mut out, &backup)?;
            out.flush()?;
            return Ok(());
        }
        let pending = Pending::create(path)?;
        let mut out = BufWriter::new(&pending.file);
        let written = write_plain(&mut out, &backup).and_then(|()| Ok(out.flush()?));
        drop(out);
        if let Err(err) = written {
            pending.discard();
            return Err(err);
        }
        pending.keep()?;
        return Ok(());
    }

    let passphrase = if passphrase {
        session.elevate()?;
        session.new_password("Backup passphrase")?
    } else {
        session.store_password()?
    };
    let pending = Pending::create(path)?;
    let reply = session.call_with_file(
        || {
            Call::Export(Export {
                passphrase: Some(Secret::new(passphrase.expose().to_vec())),
            })
        },
        pending.file.as_fd(),
    );
    if let Err(err) = reply.map_err(Failure::from).and_then(exported) {
        pending.discard();
        return Err(err);
    }
    pending.keep()
}

pub fn import(
    session: &mut Session,
    path: &Path,
    ask_passphrase: bool,
    permissions: bool,
) -> Result<()> {
    let file = File::open(path).map_err(|err| {
        Failure::message(format!(
            "cannot read {}: {}",
            path.display(),
            output::os_error(&err)
        ))
    })?;
    let attempt = |session: &mut Session, passphrase: &Secret| {
        session.call_with_file(
            || {
                Call::Import(Import {
                    passphrase: Some(Secret::new(passphrase.expose().to_vec())),
                    grants: permissions,
                })
            },
            file.as_fd(),
        )
    };
    let reply = if ask_passphrase {
        session.elevate()?;
        let passphrase = session.password("Backup passphrase")?;
        attempt(session, &passphrase)
    } else {
        // Most backups are under the password the store has now. One that
        // is not says so, and only then is there something to ask.
        let password = session.store_password()?;
        match attempt(session, &password) {
            Err(ClientError::Server(body)) if body.code == ErrorCode::Denied => {
                let passphrase = session.password("Backup passphrase")?;
                attempt(session, &passphrase)
            }
            other => other,
        }
    };
    let reply = reply.map_err(|err| match err {
        // Which file it is that is not a backup.
        ClientError::Server(body) if body.msg.ends_with("not a vaultd backup") => {
            Failure::message(format!("{} is not a vaultd backup", path.display()))
        }
        other => other.into(),
    })?;
    let done = match reply {
        Reply::Imported(done) => done,
        other => return Err(unexpected(&other).into()),
    };
    report(&done);
    Ok(())
}

fn report(done: &Imported) {
    let mut added = Vec::new();
    if done.collections_added > 0 {
        added.push(count(done.collections_added as usize, "collection"));
    }
    if done.items_added > 0 {
        added.push(count(done.items_added as usize, "item"));
    }
    if done.grants_added > 0 {
        added.push(count(done.grants_added as usize, "grant"));
    }
    let mut pairs = vec![(
        "added",
        if added.is_empty() {
            "nothing".to_owned()
        } else {
            added.join(", ")
        },
    )];
    let mut skipped = Vec::new();
    if done.collections_kept > 0 {
        skipped.push(count(done.collections_kept as usize, "collection"));
    }
    if done.items_kept > 0 {
        skipped.push(count(done.items_kept as usize, "item"));
    }
    if !skipped.is_empty() {
        pairs.push((
            "skipped",
            format!("{} already in the store", skipped.join(", ")),
        ));
    }
    if done.collections_removed > 0 {
        pairs.push((
            "removed",
            count(done.collections_removed as usize, "empty collection"),
        ));
    }
    if done.policy_restored {
        pairs.push(("policy", "restored".to_owned()));
    }
    output::fields_at(&pairs, output::REPORT_WIDTH);
}

/// Bytes that are overwritten when they are no longer needed.
struct Zeroing(Vec<u8>);

fn zeroing(bytes: Vec<u8>) -> Zeroing {
    Zeroing(bytes)
}

impl Drop for Zeroing {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: a valid, exclusive reference to one byte; the volatile
            // write keeps the loop from being optimised away.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

#[derive(Serialize)]
struct Plain<'a> {
    format: &'static str,
    version: u32,
    created: i64,
    collections: Vec<PlainCollection<'a>>,
    policy: Option<&'a Policy>,
    permissions: Vec<PlainPermission<'a>>,
}

#[derive(Serialize)]
struct PlainCollection<'a> {
    id: String,
    label: &'a str,
    aliases: &'a [String],
    metadata: MetadataMode,
    created: i64,
    modified: i64,
    items: Vec<PlainItem<'a>>,
}

#[derive(Serialize)]
struct PlainItem<'a> {
    id: String,
    label: &'a str,
    attributes: &'a vaultd_proto::Attrs,
    content_type: &'a str,
    created: i64,
    modified: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<PlainSubject<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    creator: Option<PlainSubject<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_writer: Option<PlainSubject<'a>>,
    /// The secret, when it is text.
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<&'a str>,
    /// The secret in base64, when it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_base64: Option<String>,
}

#[derive(Serialize)]
struct PlainPermission<'a> {
    id: String,
    subject: PlainSubject<'a>,
    object: PlainObject,
    operations: Vec<&'static str>,
    origin: Origin,
    created: i64,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum PlainSubject<'a> {
    Package { name: &'a str, exe: &'a str },
    Digest { sha256: &'a str, exe: &'a str },
    Sandbox { engine: &'a str, app_id: &'a str },
    Instance { instance: u64 },
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum PlainObject {
    Item(String),
    Collection(String),
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (i, byte)| {
            word | u32::from(*byte) << (16 - 8 * i)
        });
        for position in 0..4 {
            if position <= chunk.len() {
                out.push(ALPHABET[(word >> (18 - 6 * position)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn plain_item(item: &BackupItem) -> PlainItem<'_> {
    let text = std::str::from_utf8(item.secret.expose()).ok();
    PlainItem {
        id: item.id.to_string(),
        label: &item.label,
        attributes: &item.attrs,
        content_type: &item.content_type,
        created: item.created,
        modified: item.modified,
        owner: item.owner.as_ref().map(plain_subject),
        creator: item.creator.as_ref().map(plain_subject),
        last_writer: item.written.as_ref().map(|w| plain_subject(&w.by)),
        secret: text,
        secret_base64: text.is_none().then(|| base64(item.secret.expose())),
    }
}

fn plain_collection(collection: &BackupCollection) -> PlainCollection<'_> {
    PlainCollection {
        id: collection.id.to_string(),
        label: &collection.label,
        aliases: &collection.aliases,
        metadata: collection.metadata,
        created: collection.created,
        modified: collection.modified,
        items: collection.items.iter().map(plain_item).collect(),
    }
}

fn operations(ops: Ops) -> Vec<&'static str> {
    [
        (ops.read, "read"),
        (ops.write, "write"),
        (ops.delete, "delete"),
    ]
    .into_iter()
    .filter_map(|(allowed, name)| allowed.then_some(name))
    .collect()
}

fn plain_subject(subject: &SubjectMatch) -> PlainSubject<'_> {
    match subject {
        SubjectMatch::Package { name, exe } => PlainSubject::Package { name, exe },
        SubjectMatch::Digest { sha256, exe } => PlainSubject::Digest { sha256, exe },
        SubjectMatch::Sandbox { engine, app_id } => PlainSubject::Sandbox { engine, app_id },
        SubjectMatch::Instance(instance) => PlainSubject::Instance {
            instance: *instance,
        },
    }
}

fn plain_permission(grant: &GrantInfo) -> Option<PlainPermission<'_>> {
    // Process identities are useful for history only.
    if matches!(grant.subject, SubjectMatch::Instance(_)) {
        return None;
    }
    Some(PlainPermission {
        id: grant.id.to_string(),
        subject: plain_subject(&grant.subject),
        object: match grant.object {
            ObjectMatch::Item(id) => PlainObject::Item(id.to_string()),
            ObjectMatch::Collection(id) => PlainObject::Collection(id.to_string()),
        },
        operations: operations(grant.ops),
        origin: grant.origin,
        created: grant.created,
    })
}

fn write_plain(out: &mut impl Write, backup: &Backup) -> Result<()> {
    let plain = Plain {
        format: "vaultd-export",
        version: PLAIN_VERSION,
        created: backup.created,
        collections: backup.collections.iter().map(plain_collection).collect(),
        policy: backup.policy.as_ref(),
        permissions: backup.grants.iter().filter_map(plain_permission).collect(),
    };
    serde_json::to_writer_pretty(&mut *out, &plain)
        .map_err(|err| Failure::message(format!("cannot write the export: {err}")))?;
    out.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_rfc() {
        // RFC 4648, section 10.
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xfb, 0xff, 0xfe]), "+//+");
    }
}
