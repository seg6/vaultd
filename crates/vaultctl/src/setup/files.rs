//! Stage, publish and safely reverse individual configuration files.

use super::journal::Done;
use crate::output;
use crate::session::{Failure, Result};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const BACKUP_SUFFIX: &str = ".before-vaultd";

/// Where setup keeps the original file until undo.
pub(super) fn backup_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(BACKUP_SUFFIX);
    PathBuf::from(name)
}

pub(super) fn digest(bytes: &[u8]) -> String {
    vaultd_proto::hex::encode(&Sha256::digest(bytes))
}

pub(super) fn fingerprint(path: &Path) -> Result<Option<String>> {
    match fs::read(path) {
        Ok(data) => Ok(Some(digest(&data))),
        Err(err) if err.kind() == io::ErrorKind::NotFound && metadata(path)?.is_none() => Ok(None),
        Err(err) => Err(Failure::message(format!(
            "cannot read {}: {}",
            path.display(),
            output::os_error(&err)
        ))),
    }
}

pub(super) fn writing(path: &Path, contents: &str) -> Result<Option<Done>> {
    let original = fingerprint(path)?;
    let written = digest(contents.as_bytes());
    if original.as_ref() == Some(&written) {
        return Ok(None);
    }
    let backup = original.as_ref().map(|_| backup_of(path));
    if let Some(old) = &backup
        && metadata(old)?.is_some()
    {
        return Err(Failure::message(format!(
            "{} is in the way of keeping {}. Move it, then run setup again.",
            old.display(),
            path.display()
        )));
    }
    Ok(Some(Done::Wrote {
        path: path.to_owned(),
        backup,
        original,
        written: Some(written),
    }))
}

pub(super) use crate::publication::sync_parent;

/// Only publish a complete file. A failed write never truncates an
/// existing configuration or the journal that describes its recovery.
pub(super) fn stage(
    path: &Path,
    bytes: &[u8],
    publish: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Failure::new("expected a file path"))?;
    fs::create_dir_all(dir)?;
    let temp = dir.join(format!(".vaultd-{}.tmp", vaultd_proto::Id::random()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| publish(&temp));
    if let Err(e) = result {
        let _ = fs::remove_file(&temp);
        return Err(e.into());
    }
    sync_parent(path)
}

pub(super) fn write(
    path: &Path,
    backup: Option<&Path>,
    original: Option<&str>,
    contents: &str,
) -> Result<()> {
    stage(path, contents.as_bytes(), |temp| {
        if let Some(backup) = backup {
            // Create the backup without clobbering an earlier one. The
            // original stays available until the replacement is ready.
            fs::hard_link(path, backup)?;
            let publish = || {
                let bytes = fs::read(backup)?;
                if Some(digest(&bytes).as_str()) != original {
                    return Err(io::Error::other("configuration changed before publication"));
                }
                crate::publication::Publish::Replace.install(temp, path)
            };
            if let Err(error) = publish() {
                let _ = fs::remove_file(backup);
                return Err(error);
            }
        } else {
            // A file created after planning belongs to the user.
            crate::publication::Publish::Create.install(temp, path)?;
        }
        Ok(())
    })
}

/// Exercise the same preparation and publication used by setup.
#[cfg(test)]
pub(super) fn write_file(path: &Path, contents: &str) -> Result<Option<Done>> {
    let done = writing(path, contents)?;
    if let Some(Done::Wrote {
        path,
        backup,
        original,
        ..
    }) = &done
    {
        write(path, backup.as_deref(), original.as_deref(), contents)?;
    }
    Ok(done)
}

fn metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(info) => Ok(Some(info)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub(super) fn restore(
    path: &Path,
    backup: Option<&Path>,
    original: Option<&str>,
    written: Option<&str>,
) -> Result<()> {
    let current = metadata(path)?;
    if let Some(backup) = backup {
        let Some(old) = metadata(backup)? else {
            // A recorded intent may precede the write, or manual restoration.
            let now = fingerprint(path)?;
            if now.is_some()
                && (now.as_deref() == original || (written.is_some() && now.as_deref() != written))
            {
                return Ok(());
            }
            return Err(Failure::message(format!(
                "cannot restore {}: backup {} is missing",
                path.display(),
                backup.display()
            )));
        };
        if original.is_some() && fingerprint(backup)?.as_deref() != original {
            return Err(Failure::message(format!(
                "backup {} changed after setup",
                backup.display()
            )));
        }
        // Interrupted after linking the original but before publishing.
        if current
            .as_ref()
            .is_some_and(|file| file.dev() == old.dev() && file.ino() == old.ino())
        {
            fs::remove_file(backup)?;
            return sync_parent(path);
        }
    }
    if let Some(info) = current {
        if !info.is_file()
            || written.is_none_or(|expected| {
                fs::read(path)
                    .ok()
                    .is_none_or(|data| digest(&data) != expected)
            })
        {
            return Err(Failure::message(format!(
                "cannot verify {} still contains what setup wrote. Move it aside before retrying undo.",
                path.display()
            )));
        }
    } else if backup.is_none() {
        return Ok(());
    }
    match backup {
        Some(backup) => fs::rename(backup, path)?,
        None => fs::remove_file(path)?,
    }
    sync_parent(path)
}
