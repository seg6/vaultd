//! Which package owns a file, according to pacman's local database.
//!
//! The database is root-owned, so a positive answer cannot be planted by the
//! user. Lookups scan the per-package file lists and are cached until the
//! database directory changes.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

pub struct PackageDb {
    root: PathBuf,
    cache: Mutex<Cache>,
}

#[derive(Default)]
struct Cache {
    stamp: Option<SystemTime>,
    owners: HashMap<String, Option<String>>,
}

impl Default for PackageDb {
    fn default() -> Self {
        PackageDb::at("/var/lib/pacman/local")
    }
}

impl PackageDb {
    pub fn at(root: impl Into<PathBuf>) -> Self {
        PackageDb {
            root: root.into(),
            cache: Mutex::new(Cache::default()),
        }
    }

    /// Name of the package that installed `path`, if any.
    pub fn owner(&self, path: &str) -> Option<String> {
        let stamp = fs::metadata(&self.root).and_then(|m| m.modified()).ok()?;

        let mut cache = self.cache.lock().expect("package cache lock");
        if cache.stamp != Some(stamp) {
            cache.owners.clear();
            cache.stamp = Some(stamp);
        }
        if let Some(known) = cache.owners.get(path) {
            return known.clone();
        }
        let owner = self.scan(path);
        cache.owners.insert(path.to_owned(), owner.clone());
        owner
    }

    fn scan(&self, path: &str) -> Option<String> {
        let wanted = path.strip_prefix('/')?;
        for entry in fs::read_dir(&self.root).ok()?.flatten() {
            let Ok(list) = fs::read_to_string(entry.path().join("files")) else {
                continue;
            };
            let files = list
                .lines()
                .skip_while(|line| *line != "%FILES%")
                .skip(1)
                .take_while(|line| !line.is_empty());
            if files.into_iter().any(|line| line == wanted) {
                return package_name(&entry.path());
            }
        }
        None
    }
}

/// `name-version-release` → `name`. Neither version nor release contains a dash.
fn package_name(dir: &Path) -> Option<String> {
    let full = dir.file_name()?.to_str()?;
    let mut parts = full.rsplitn(3, '-');
    let (_release, _version) = (parts.next()?, parts.next()?);
    parts.next().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::TempDir;

    #[test]
    fn finds_the_owning_package() {
        let dir = TempDir::new("pkgdb");
        let pkg = dir.0.join("xdg-desktop-portal-1.20.3-1");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(
            pkg.join("files"),
            "%FILES%\nusr/\nusr/lib/\nusr/lib/xdg-desktop-portal\n\n%BACKUP%\netc/portal.conf\n",
        )
        .unwrap();

        let db = PackageDb::at(&dir.0);
        assert_eq!(
            db.owner("/usr/lib/xdg-desktop-portal").as_deref(),
            Some("xdg-desktop-portal")
        );
        // Only the file list counts, not the backup section or prefixes.
        assert_eq!(db.owner("/etc/portal.conf"), None);
        assert_eq!(db.owner("/usr/lib/xdg"), None);
        assert_eq!(db.owner("relative"), None);
    }

    #[test]
    fn a_missing_database_owns_nothing() {
        assert_eq!(
            PackageDb::at("/nonexistent/pacman").owner("/usr/bin/true"),
            None
        );
    }
}
