//! Durable undo records. Save the intent before applying its effect.

use crate::output;
use crate::session::{Failure, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::{fs, io};

/// What setup did, in the order it did it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Done {
    Enabled {
        units: Vec<String>,
    },
    Masked {
        units: Vec<String>,
    },
    Wrote {
        path: PathBuf,
        backup: Option<PathBuf>,
        #[serde(default)]
        original: Option<String>,
        #[serde(default)]
        written: Option<String>,
    },
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Journal {
    pub(super) done: Vec<Done>,
}

impl Journal {
    /// The journal itself is replaced on each save. Lock its stable parent
    /// directory so concurrent setup and undo cannot overwrite each other.
    pub(super) fn lock(path: &Path) -> Result<fs::File> {
        let dir = path
            .parent()
            .ok_or_else(|| Failure::new("missing journal directory"))?;
        fs::create_dir_all(dir)?;
        let lock = fs::File::open(dir)?;
        lock.try_lock().map_err(|e| {
            Failure::message(format!("cannot lock {} for setup: {e}", dir.display()))
        })?;
        Ok(lock)
    }

    pub(super) fn load(path: &Path) -> Result<Journal> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|err| Failure::message(format!("cannot read {}: {err}", path.display()))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Journal::default()),
            Err(err) => Err(Failure::message(format!(
                "cannot read {}: {}",
                path.display(),
                output::os_error(&err)
            ))),
        }
    }

    pub(super) fn save(&self, path: &Path) -> Result<()> {
        if self.done.is_empty() {
            return match fs::remove_file(path) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err.into()),
                Ok(()) => super::files::sync_parent(path),
            };
        }
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| Failure::message(format!("cannot encode {}: {e}", path.display())))?;
        bytes.push(b'\n');
        super::files::stage(path, &bytes, |temp| fs::rename(temp, path))
    }
}
