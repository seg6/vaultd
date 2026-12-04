//! Which package owns a file, according to the package manager's own
//! database: pacman's, dpkg's or rpm's, whichever this system has.
//!
//! The databases are root-owned, so a positive answer cannot be planted by
//! the user. They are read as files, without the package manager's tools
//! or libraries: a lookup must not run a program, and must work while the
//! package manager holds its lock. Answers are cached until a database
//! changes.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use rusqlite::{Connection, OpenFlags};

/// One package manager's database.
enum Source {
    /// `/var/lib/pacman/local`: a directory per package with a `files` list.
    Pacman(PathBuf),
    /// `/var/lib/dpkg/info`: a `NAME.list` or `NAME:ARCH.list` per package.
    Dpkg(PathBuf),
    /// `rpmdb.sqlite`, where rpm has kept its database since 4.16.
    Rpm(PathBuf),
}

/// Directories that are the same directory on a system that merged them,
/// as `(the name a package may have used, where the file really is)`.
/// Which of them hold on this system is looked up once.
const MERGES: [(&str, &str); 10] = [
    ("/bin", "/usr/bin"),
    ("/sbin", "/usr/sbin"),
    ("/sbin", "/usr/bin"),
    ("/usr/sbin", "/usr/bin"),
    ("/lib", "/usr/lib"),
    ("/lib64", "/usr/lib64"),
    ("/lib64", "/usr/lib"),
    ("/usr/lib64", "/usr/lib"),
    ("/lib32", "/usr/lib32"),
    ("/libx32", "/usr/libx32"),
];

pub struct PackageDb {
    sources: Vec<Source>,
    /// The pairs of [`MERGES`] that are true here.
    merged: Vec<(String, String)>,
    cache: Mutex<Cache>,
}

#[derive(Default)]
struct Cache {
    stamp: Vec<Option<SystemTime>>,
    owners: HashMap<String, Option<String>>,
}

impl Default for PackageDb {
    /// The databases of this system, where they exist.
    fn default() -> Self {
        let merged = MERGES
            .iter()
            .filter(|(alias, real)| {
                fs::canonicalize(alias).is_ok_and(|resolved| resolved == Path::new(real))
            })
            .map(|(alias, real)| ((*alias).to_owned(), (*real).to_owned()))
            .collect();
        PackageDb::new(
            vec![
                Source::Pacman("/var/lib/pacman/local".into()),
                Source::Dpkg("/var/lib/dpkg/info".into()),
                Source::Rpm("/usr/lib/sysimage/rpm/rpmdb.sqlite".into()),
                Source::Rpm("/var/lib/rpm/rpmdb.sqlite".into()),
            ],
            merged,
        )
    }
}

impl PackageDb {
    fn new(sources: Vec<Source>, merged: Vec<(String, String)>) -> Self {
        PackageDb {
            sources,
            merged,
            cache: Mutex::new(Cache::default()),
        }
    }

    /// A pacman database at `root`, and no other.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        PackageDb::new(vec![Source::Pacman(root.into())], Vec::new())
    }

    /// Name of the package that installed `path`, if any.
    pub fn owner(&self, path: &str) -> Option<String> {
        let stamp: Vec<Option<SystemTime>> = self.sources.iter().map(Source::stamp).collect();
        if stamp.iter().all(Option::is_none) {
            return None;
        }

        let mut cache = self.cache.lock().expect("package cache lock");
        if cache.stamp != stamp {
            cache.owners.clear();
            cache.stamp = stamp;
        }
        if let Some(known) = cache.owners.get(path) {
            return known.clone();
        }
        let names = self.names(path);
        let owner = self.sources.iter().find_map(|source| source.owner(&names));
        cache.owners.insert(path.to_owned(), owner.clone());
        owner
    }

    /// The path, and the other names a package may have installed the same
    /// file under: `/bin/sh` for `/usr/bin/sh` where `/bin` leads there.
    fn names(&self, path: &str) -> Vec<String> {
        let mut names = vec![path.to_owned()];
        for (alias, real) in &self.merged {
            if let Some(rest) = path.strip_prefix(real.as_str())
                && rest.starts_with('/')
            {
                names.push(format!("{alias}{rest}"));
            }
        }
        names
    }
}

fn modified(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|meta| meta.modified()).ok()
}

impl Source {
    /// When the database last changed. `None` when there is none.
    fn stamp(&self) -> Option<SystemTime> {
        match self {
            Source::Pacman(dir) | Source::Dpkg(dir) => modified(dir),
            Source::Rpm(file) => {
                let main = modified(file)?;
                // Changes sit in the write-ahead log until rpm folds them in.
                let log = modified(&wal(file));
                Some(log.map_or(main, |log| log.max(main)))
            }
        }
    }

    fn owner(&self, names: &[String]) -> Option<String> {
        match self {
            Source::Pacman(dir) => pacman_owner(dir, names),
            Source::Dpkg(dir) => dpkg_owner(dir, names),
            Source::Rpm(file) => rpm_owner(file, names),
        }
    }
}

fn pacman_owner(root: &Path, names: &[String]) -> Option<String> {
    let wanted: Vec<&str> = names
        .iter()
        .filter_map(|name| name.strip_prefix('/'))
        .collect();
    for entry in fs::read_dir(root).ok()?.flatten() {
        let Ok(list) = fs::read_to_string(entry.path().join("files")) else {
            continue;
        };
        let mut files = list
            .lines()
            .skip_while(|line| *line != "%FILES%")
            .skip(1)
            .take_while(|line| !line.is_empty());
        if files.any(|line| wanted.contains(&line)) {
            return pacman_name(&entry.path());
        }
    }
    None
}

/// `name-version-release` → `name`. Neither version nor release contains a dash.
fn pacman_name(dir: &Path) -> Option<String> {
    let full = dir.file_name()?.to_str()?;
    let mut parts = full.rsplitn(3, '-');
    let (_release, _version) = (parts.next()?, parts.next()?);
    parts.next().map(str::to_owned)
}

fn dpkg_owner(info: &Path, names: &[String]) -> Option<String> {
    for entry in fs::read_dir(info).ok()?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("list") {
            continue;
        }
        let Ok(list) = fs::read_to_string(&path) else {
            continue;
        };
        if list
            .lines()
            .any(|line| names.iter().any(|name| name == line))
        {
            // `name.list`, or `name:arch.list` for a package that can be
            // installed for several architectures.
            let stem = path.file_stem()?.to_str()?;
            return Some(stem.split(':').next().unwrap_or(stem).to_owned());
        }
    }
    None
}

fn wal(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push("-wal");
    PathBuf::from(name)
}

/// Opens rpm's database for reading. It is kept in write-ahead mode, which
/// needs a file next to it that only root can create: where that file is
/// missing the database is read as it stands on disk.
fn rpm_open(database: &Path) -> Option<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let works = |db: &Connection| {
        db.query_row("SELECT count(*) FROM Packages", [], |_| Ok(()))
            .is_ok()
    };
    if let Ok(db) = Connection::open_with_flags(database, flags)
        && works(&db)
    {
        return Some(db);
    }
    let escaped = database
        .to_str()?
        .replace('%', "%25")
        .replace('?', "%3f")
        .replace('#', "%23");
    let uri = format!("file:{escaped}?immutable=1");
    let db = Connection::open_with_flags(uri, flags | OpenFlags::SQLITE_OPEN_URI).ok()?;
    works(&db).then_some(db)
}

fn rpm_owner(database: &Path, names: &[String]) -> Option<String> {
    if !database.is_file() {
        return None;
    }
    let db = rpm_open(database)?;
    // The index knows files by their last component; the header of each
    // package that has one of that name says in which directory.
    let mut by_name = db
        .prepare("SELECT hnum, idx FROM Basenames WHERE key = ?1")
        .ok()?;
    let mut header = db
        .prepare("SELECT blob FROM Packages WHERE hnum = ?1")
        .ok()?;
    for name in names {
        let (dir, base) = name.rsplit_once('/')?;
        let dir = format!("{dir}/");
        let candidates: Vec<(i64, i64)> = by_name
            .query_map([base], |row| Ok((row.get(0)?, row.get(1)?)))
            .ok()?
            .flatten()
            .collect();
        for (hnum, idx) in candidates {
            let Ok(blob) = header.query_row([hnum], |row| row.get::<_, Vec<u8>>(0)) else {
                continue;
            };
            let Some(package) = RpmHeader::parse(&blob) else {
                continue;
            };
            let Ok(idx) = usize::try_from(idx) else {
                continue;
            };
            if package.file(idx) == Some((dir.as_str(), base)) {
                return package.string(RPMTAG_NAME).map(str::to_owned);
            }
        }
    }
    None
}

const RPMTAG_NAME: u32 = 1000;
const RPMTAG_DIRINDEXES: u32 = 1116;
const RPMTAG_BASENAMES: u32 = 1117;
const RPMTAG_DIRNAMES: u32 = 1118;

const RPM_INT32: u32 = 4;
const RPM_STRING: u32 = 6;
const RPM_STRING_ARRAY: u32 = 8;

/// A package's header as rpm stores it: two counts, an index of
/// `(tag, type, offset, count)` and the data the offsets point into, all
/// big-endian.
struct RpmHeader<'a> {
    index: &'a [u8],
    data: &'a [u8],
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let four: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(four))
}

impl<'a> RpmHeader<'a> {
    fn parse(blob: &'a [u8]) -> Option<RpmHeader<'a>> {
        let entries = usize::try_from(be32(blob, 0)?).ok()?;
        let data_len = usize::try_from(be32(blob, 4)?).ok()?;
        let index_end = entries.checked_mul(16)?.checked_add(8)?;
        let index = blob.get(8..index_end)?;
        let data = blob.get(index_end..index_end.checked_add(data_len)?)?;
        Some(RpmHeader { index, data })
    }

    /// The data of a tag, if the header has it with this type, and how
    /// many values it holds.
    fn entry(&self, tag: u32, kind: u32) -> Option<(&'a [u8], usize)> {
        self.index.as_chunks::<16>().0.iter().find_map(|entry| {
            if be32(entry, 0)? != tag || be32(entry, 4)? != kind {
                return None;
            }
            let offset = usize::try_from(be32(entry, 8)?).ok()?;
            let count = usize::try_from(be32(entry, 12)?).ok()?;
            Some((self.data.get(offset..)?, count))
        })
    }

    fn string(&self, tag: u32) -> Option<&'a str> {
        let (data, _) = self.entry(tag, RPM_STRING)?;
        let end = data.iter().position(|byte| *byte == 0)?;
        std::str::from_utf8(&data[..end]).ok()
    }

    /// The `nth` of a tag's strings, which lie one after another, each
    /// ended by a zero byte.
    fn nth_string(&self, tag: u32, nth: usize) -> Option<&'a str> {
        let (data, count) = self.entry(tag, RPM_STRING_ARRAY)?;
        if nth >= count {
            return None;
        }
        let bytes = data.split(|byte| *byte == 0).nth(nth)?;
        std::str::from_utf8(bytes).ok()
    }

    /// The directory and name of the package's `nth` file.
    fn file(&self, nth: usize) -> Option<(&'a str, &'a str)> {
        let (indexes, count) = self.entry(RPMTAG_DIRINDEXES, RPM_INT32)?;
        if nth >= count {
            return None;
        }
        let dir = usize::try_from(be32(indexes, nth.checked_mul(4)?)?).ok()?;
        Some((
            self.nth_string(RPMTAG_DIRNAMES, dir)?,
            self.nth_string(RPMTAG_BASENAMES, nth)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::TempDir;
    use std::os::unix::fs::PermissionsExt;

    /// A directory that exists and is removed afterwards.
    fn made(name: &str) -> TempDir {
        let dir = TempDir::new(name);
        fs::create_dir_all(&dir.0).unwrap();
        dir
    }

    #[test]
    fn pacman_names_the_owning_package() {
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
        let none = PackageDb::new(
            vec![
                Source::Dpkg("/nonexistent/dpkg".into()),
                Source::Rpm("/nonexistent/rpmdb.sqlite".into()),
            ],
            Vec::new(),
        );
        assert_eq!(none.owner("/usr/bin/true"), None);
    }

    fn merged() -> Vec<(String, String)> {
        vec![
            ("/bin".into(), "/usr/bin".into()),
            ("/usr/sbin".into(), "/usr/bin".into()),
        ]
    }

    #[test]
    fn dpkg_names_the_owning_package_under_either_name_of_a_merged_directory() {
        let dir = made("dpkg");
        fs::write(
            dir.0.join("git.list"),
            "/.\n/usr\n/usr/bin\n/usr/bin/git\n/usr/bin/git-shell\n",
        )
        .unwrap();
        // Installed under the old name of the directory.
        fs::write(dir.0.join("bash.list"), "/.\n/bin\n/bin/bash\n").unwrap();
        fs::write(
            dir.0.join("libc6:amd64.list"),
            "/.\n/usr/lib/x86_64-linux-gnu/libc.so.6\n",
        )
        .unwrap();
        // Not lists of files.
        fs::write(dir.0.join("git.md5sums"), "0123  usr/bin/evil\n").unwrap();
        fs::write(dir.0.join("evil.postinst"), "/usr/bin/git\n").unwrap();

        let db = PackageDb::new(vec![Source::Dpkg(dir.0.clone())], merged());
        assert_eq!(db.owner("/usr/bin/git").as_deref(), Some("git"));
        assert_eq!(db.owner("/usr/bin/bash").as_deref(), Some("bash"));
        assert_eq!(
            db.owner("/usr/lib/x86_64-linux-gnu/libc.so.6").as_deref(),
            Some("libc6")
        );
        assert_eq!(db.owner("/usr/bin/evil"), None);
        assert_eq!(db.owner("/usr/bin/gi"), None);
        assert_eq!(db.owner("/usr/bin"), Some("git".into()));

        // Without the merge, the other name is somebody else's file.
        let unmerged = PackageDb::new(vec![Source::Dpkg(dir.0.clone())], Vec::new());
        assert_eq!(unmerged.owner("/usr/bin/bash"), None);
        assert_eq!(unmerged.owner("/bin/bash").as_deref(), Some("bash"));
    }

    #[test]
    fn answers_are_kept_until_the_database_changes() {
        let dir = made("dpkg-cache");
        let db = PackageDb::new(vec![Source::Dpkg(dir.0.clone())], Vec::new());
        assert_eq!(db.owner("/usr/bin/late"), None);
        fs::write(dir.0.join("late.list"), "/usr/bin/late\n").unwrap();
        // A new file in the directory changes the directory's time, though
        // not always by enough for a clock that ticks coarsely.
        let later = SystemTime::now() + std::time::Duration::from_secs(5);
        fs::File::open(&dir.0).unwrap().set_modified(later).unwrap();
        assert_eq!(db.owner("/usr/bin/late").as_deref(), Some("late"));
    }

    /// A database made by rpm 6.0.1 from the two packages whose spec is
    /// next to it: `rpmbuild -bb` each, then
    /// `rpm --dbpath DIR --initdb` and
    /// `rpm --dbpath DIR -i --justdb --nodeps *.rpm`.
    const RPMDB: &[u8] = include_bytes!("../tests/fixtures/pkgdb/rpmdb.sqlite");

    #[test]
    fn rpm_names_the_owning_package_by_directory_and_name() {
        let dir = made("rpm");
        let file = dir.0.join("rpmdb.sqlite");
        fs::write(&file, RPMDB).unwrap();
        let db = PackageDb::new(vec![Source::Rpm(file.clone())], merged());

        assert_eq!(
            db.owner("/usr/bin/fixture-tool").as_deref(),
            Some("vaultd-fixture")
        );
        // Two packages have a file of this name, in different directories.
        assert_eq!(
            db.owner("/usr/lib/fixture/fixture-tool").as_deref(),
            Some("vaultd-fixture")
        );
        assert_eq!(
            db.owner("/usr/lib/other/fixture-tool").as_deref(),
            Some("other-fixture")
        );
        assert_eq!(db.owner("/usr/lib/nobody/fixture-tool"), None);
        assert_eq!(db.owner("/usr/bin/fixture"), None);
        assert_eq!(
            db.owner("/etc/other.conf").as_deref(),
            Some("other-fixture")
        );
        // Installed as /usr/sbin/…, found where a merged system runs it.
        assert_eq!(
            db.owner("/usr/bin/other-daemon").as_deref(),
            Some("other-fixture")
        );

        // As an ordinary user finds it: in a directory that cannot be
        // written to, with nothing next to the database.
        let _ = fs::remove_file(dir.0.join("rpmdb.sqlite-shm"));
        let _ = fs::remove_file(dir.0.join("rpmdb.sqlite-wal"));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o555)).unwrap();
        let read_only = PackageDb::new(vec![Source::Rpm(file.clone())], Vec::new());
        let found = read_only.owner("/usr/sbin/fixture-daemon");
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(found.as_deref(), Some("vaultd-fixture"));
    }

    /// On whatever system the tests run: the shell is somebody's.
    #[test]
    fn this_systems_own_database_knows_the_shell() {
        let db = PackageDb::default();
        if db.sources.iter().all(|source| source.stamp().is_none()) {
            eprintln!("no package database here; nothing to look up");
            return;
        }
        let shell = fs::canonicalize("/bin/sh").unwrap();
        let owner = db.owner(shell.to_str().unwrap());
        eprintln!("{} belongs to {owner:?}", shell.display());
        assert!(owner.is_some(), "{} has no owner", shell.display());
    }

    #[test]
    fn a_damaged_rpm_header_owns_nothing() {
        assert!(RpmHeader::parse(&[]).is_none());
        assert!(RpmHeader::parse(&[0, 0, 0, 1, 0, 0, 0, 0]).is_none());
        // Counts that point past the end, and an offset that does.
        assert!(RpmHeader::parse(&[0xff; 64]).is_none());
        let mut blob = vec![0, 0, 0, 1, 0, 0, 0, 4];
        blob.extend_from_slice(&RPMTAG_NAME.to_be_bytes());
        blob.extend_from_slice(&RPM_STRING.to_be_bytes());
        blob.extend_from_slice(&900u32.to_be_bytes());
        blob.extend_from_slice(&1u32.to_be_bytes());
        blob.extend_from_slice(b"abc\0");
        let header = RpmHeader::parse(&blob).unwrap();
        assert_eq!(header.string(RPMTAG_NAME), None);
        assert_eq!(header.file(0), None);
    }

    #[test]
    fn the_first_database_that_knows_the_file_names_its_package() {
        let pacman = TempDir::new("both-pacman");
        let pkg = pacman.0.join("tool-1-1");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("files"), "%FILES%\nusr/bin/tool\n").unwrap();
        let dpkg = made("both-dpkg");
        fs::write(
            dpkg.0.join("deb-tool.list"),
            "/usr/bin/tool\n/usr/bin/deb\n",
        )
        .unwrap();
        let db = PackageDb::new(
            vec![
                Source::Pacman(pacman.0.clone()),
                Source::Dpkg(dpkg.0.clone()),
            ],
            Vec::new(),
        );
        assert_eq!(db.owner("/usr/bin/tool").as_deref(), Some("tool"));
        assert_eq!(db.owner("/usr/bin/deb").as_deref(), Some("deb-tool"));
    }
}
