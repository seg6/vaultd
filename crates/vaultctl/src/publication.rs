//! Make a completed rename durable, including destinations relative to cwd.

use crate::session::{Failure, Result};
use std::path::Path;

pub(crate) fn sync_parent(path: &Path) -> Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| {
            Failure::message(format!(
                "{} changed, but cannot confirm it was saved to disk: {e}",
                path.display()
            ))
        })
}

#[derive(Clone, Copy)]
pub(crate) enum Publish {
    Replace,
    Create,
}

impl Publish {
    /// Both names are in the same directory. The caller has synced the
    /// temporary file and syncs the directory after a successful publication.
    pub(crate) fn install(self, temp: &Path, path: &Path) -> std::io::Result<()> {
        match self {
            Self::Replace => std::fs::rename(temp, path),
            Self::Create => {
                std::fs::hard_link(temp, path)?;
                std::fs::remove_file(temp)
            }
        }
    }
}
