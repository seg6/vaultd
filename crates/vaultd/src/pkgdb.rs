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
use std::os::unix::fs::FileExt;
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
    /// `Packages.db`, with `Index.db` next to it: `ndb`, a format of rpm's
    /// own, which openSUSE uses.
    Ndb(PathBuf),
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
                Source::Ndb("/usr/lib/sysimage/rpm/Packages.db".into()),
                Source::Ndb("/var/lib/rpm/Packages.db".into()),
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
            Source::Ndb(packages) => {
                let main = modified(packages)?;
                // A change is a change to both files, and the later of
                // their times is when it was done.
                let index = modified(&ndb_index(packages));
                Some(index.map_or(main, |index| index.max(main)))
            }
        }
    }

    fn owner(&self, names: &[String]) -> Option<String> {
        match self {
            Source::Pacman(dir) => pacman_owner(dir, names),
            Source::Dpkg(dir) => dpkg_owner(dir, names),
            Source::Rpm(file) => rpm_owner(file, names),
            Source::Ndb(packages) => ndb_owner(packages, names),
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

fn ndb_index(packages: &Path) -> PathBuf {
    packages.with_file_name("Index.db")
}

/// As [`rpm_owner`], from the two files of the `ndb` format. They are
/// read while rpm may be writing them, without its locks: what does not
/// add up is taken for a package that is not there.
fn ndb_owner(packages: &Path, names: &[String]) -> Option<String> {
    let headers = NdbPackages::open(packages)?;
    let by_name = NdbIndex::open(&ndb_index(packages), RPMTAG_BASENAMES)?;
    for name in names {
        let (dir, base) = name.rsplit_once('/')?;
        let dir = format!("{dir}/");
        // A name many packages use comes with many candidates, and a
        // package that has it in many directories is among them many
        // times: its header is read once.
        let mut candidates = by_name.lookup(base.as_bytes())?;
        candidates.sort_unstable();
        let mut read: Option<(u32, Option<Vec<u8>>)> = None;
        for (package, nth) in candidates {
            if read.as_ref().is_none_or(|(of, _)| *of != package) {
                read = Some((package, headers.header(package)));
            }
            let Some((_, Some(blob))) = &read else {
                continue;
            };
            let Some(header) = RpmHeader::parse(blob) else {
                continue;
            };
            let Ok(nth) = usize::try_from(nth) else {
                continue;
            };
            if header.file(nth) == Some((dir.as_str(), base)) {
                return header.string(RPMTAG_NAME).map(str::to_owned);
            }
        }
    }
    None
}

/// The most that is read into memory at once on the word of a length in
/// a file. rpm lets no header be larger.
const NDB_LARGEST: u64 = 256 << 20;

/// A file that is read a piece at a time, and never past the size it had
/// when it was opened.
struct Pieces {
    file: fs::File,
    len: u64,
}

impl Pieces {
    fn open(path: &Path) -> Option<Pieces> {
        let file = fs::File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        meta.is_file().then(|| Pieces {
            file,
            len: meta.len(),
        })
    }

    fn within(&self, at: u64, len: u64) -> bool {
        at.checked_add(len).is_some_and(|end| end <= self.len)
    }

    fn bytes(&self, at: u64, len: u64) -> Option<Vec<u8>> {
        if len > NDB_LARGEST || !self.within(at, len) {
            return None;
        }
        let mut bytes = vec![0; usize::try_from(len).ok()?];
        self.file.read_exact_at(&mut bytes, at).ok()?;
        Some(bytes)
    }

    fn array<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        if !self.within(at, N as u64) {
            return None;
        }
        let mut bytes = [0; N];
        self.file.read_exact_at(&mut bytes, at).ok()?;
        Some(bytes)
    }
}

/// The numbers of the ndb format are little-endian, unlike a header's.
fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let four: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(four))
}

/// Four letters as the number they are where they mark a part of a file.
const fn ndb_magic(letters: &[u8; 4]) -> u32 {
    u32::from_le_bytes(*letters)
}

/// Both files start with 32 bytes of this shape: what the file is, the
/// version of the format, which is 0, a count of changes, and the number
/// of pages that hold the table that follows.
const NDB_HEAD: usize = 32;
/// An entry of either table. The head takes the place of the first two.
const NDB_SLOT: usize = 16;
/// The size of a page of `Packages.db`, and of a block of it: where a
/// header lies and how long it is are counted in blocks.
const NDB_PAGE: u64 = 4096;
const NDB_BLOCK: u64 = 16;
/// What stands before a header: `BlbS`, the package's number, a time and
/// the header's length. And after it and its padding: a checksum, the
/// length again and `BlbE`.
const NDB_BLOB_HEAD: usize = 16;
const NDB_BLOB_TAIL: usize = 12;

/// `Packages.db`: the headers of the installed packages, and a table
/// that says where each one lies.
struct NdbPackages {
    file: Pieces,
    /// The pages of the table, whole. A page holds 256 entries, so this
    /// is some tens of kilobytes where thousands of packages are
    /// installed.
    table: Vec<u8>,
}

impl NdbPackages {
    fn open(path: &Path) -> Option<NdbPackages> {
        let file = Pieces::open(path)?;
        let head: [u8; NDB_HEAD] = file.array(0)?;
        if le32(&head, 0)? != ndb_magic(b"RpmP") || le32(&head, 4)? != 0 {
            return None;
        }
        let pages = u64::from(le32(&head, 12)?);
        if pages == 0 || !file.len.is_multiple_of(NDB_BLOCK) {
            return None;
        }
        let table = file.bytes(0, pages * NDB_PAGE)?;
        let slots = table.get(NDB_HEAD..)?.as_chunks::<NDB_SLOT>().0;
        slots
            .iter()
            .all(|slot| le32(slot, 0) == Some(ndb_magic(b"Slot")))
            .then_some(NdbPackages { file, table })
    }

    /// The header of the package with this number, in the form
    /// [`RpmHeader`] reads, if all of it is there as rpm wrote it.
    fn header(&self, package: u32) -> Option<Vec<u8>> {
        // An entry is `Slot`, the package's number, the block its header
        // starts at and the number of blocks. One that is free has no
        // block.
        let slots = self.table.get(NDB_HEAD..)?.as_chunks::<NDB_SLOT>().0;
        let (start, blocks) = slots.iter().find_map(|slot| {
            let start = le32(slot, 8)?;
            (le32(slot, 4)? == package && start != 0).then_some((start, le32(slot, 12)?))
        })?;
        let (start, blocks) = (u64::from(start), u64::from(blocks));
        if start * NDB_BLOCK < self.table.len() as u64 {
            return None;
        }
        let mut blob = self.file.bytes(start * NDB_BLOCK, blocks * NDB_BLOCK)?;
        let tail = blob.len().checked_sub(NDB_BLOB_TAIL)?;
        if le32(&blob, 0)? != ndb_magic(b"BlbS") || le32(&blob, 4)? != package {
            return None;
        }
        let len = le32(&blob, 12)?;
        let end = NDB_BLOB_HEAD.checked_add(usize::try_from(len).ok()?)?;
        // The header ends in the last block, the rest of which is zeros.
        if end > tail || tail - end >= NDB_BLOCK as usize {
            return None;
        }
        // A header that rpm is writing, or wrote half of, fails this.
        if le32(&blob, tail)? != adler32(&blob[..tail])
            || le32(&blob, tail + 4)? != len
            || le32(&blob, tail + 8)? != ndb_magic(b"BlbE")
        {
            return None;
        }
        blob.truncate(end);
        blob.drain(..NDB_BLOB_HEAD);
        Some(blob)
    }
}

/// The checksum of zlib, which rpm puts after each header.
fn adler32(bytes: &[u8]) -> u32 {
    let (mut low, mut high) = (1u32, 0u32);
    // The longest run that cannot overflow before the remainder is taken.
    for run in bytes.chunks(5552) {
        for byte in run {
            low += u32::from(*byte);
            high += low;
        }
        low %= 65521;
        high %= 65521;
    }
    high << 16 | low
}

/// Where the table of an index starts in the part of `Index.db` that
/// holds the index.
const NDB_INDEX_TABLE: u64 = 64;

/// One of the indexes in `Index.db`: for each value of one tag, the
/// packages that have it, and where among the tag's values it stands.
///
/// The file starts with a table, as `Packages.db` does, of parts that
/// are each a whole number of pages, and a part is the index of one tag:
/// a hash table followed by the keys it refers to. An index runs to
/// megabytes on a system with many files, so only the entries a lookup
/// passes are read.
struct NdbIndex {
    file: Pieces,
    /// Where the index lies in the file.
    start: u64,
    /// How many entries the table has: a power of two.
    slots: u32,
    /// The bits of an entry's first word that are a part of the key's
    /// hash. The rest are where the key lies among the keys.
    extra: u32,
    /// Where the keys start in the file, and how many bytes of them are
    /// in use.
    keys: u64,
    keys_len: u32,
}

impl NdbIndex {
    fn open(path: &Path, tag: u32) -> Option<NdbIndex> {
        let file = Pieces::open(path)?;
        let head: [u8; NDB_HEAD] = file.array(0)?;
        if le32(&head, 0)? != ndb_magic(b"RpmX") || le32(&head, 4)? != 0 {
            return None;
        }
        let pages = u64::from(le32(&head, 12)?);
        let page = u64::from(le32(&head, 16)?);
        if pages == 0 || page == 0 || !file.len.is_multiple_of(page) {
            return None;
        }
        // An entry is `Slo` and a byte that is not zero while the index
        // is a new one rpm is still filling, the tag, the page the part
        // starts at and the number of pages. One that is free has no
        // page.
        let table = file.bytes(0, pages * page)?;
        let mut part = None;
        for slot in table.get(NDB_HEAD..)?.as_chunks::<NDB_SLOT>().0 {
            let word = le32(slot, 0)?;
            if word & 0x00ff_ffff != ndb_magic(b"Slo\0") {
                return None;
            }
            let at = u64::from(le32(slot, 8)?);
            if word >> 24 == 0 && le32(slot, 4)? == tag && at != 0 {
                part = Some((at, u64::from(le32(slot, 12)?)));
                break;
            }
        }
        let (at, count) = part?;
        let (start, len) = (at * page, count * page);
        if at < pages || len < 4096 || !file.within(start, len) {
            return None;
        }

        // The index has a head of its own: what it is and its version,
        // then, among counts that are not needed here, the three numbers
        // read below.
        let head: [u8; 32] = file.array(start)?;
        if le32(&head, 0)? != ndb_magic(b"RpmI") || le32(&head, 4)? != 0 {
            return None;
        }
        let slots = le32(&head, 12)?;
        let keys_len = le32(&head, 28)?;
        // An entry is eight bytes, and four more that lie after all of
        // the eights, for a package's number where it did not fit.
        let table = NDB_INDEX_TABLE + u64::from(slots) * 12;
        if !slots.is_power_of_two() || table >= len || u64::from(keys_len) > len - table {
            return None;
        }
        Some(NdbIndex {
            file,
            start,
            slots,
            extra: le32(&head, 24)?,
            keys: start + table,
            keys_len,
        })
    }

    /// The packages that have `key`, each with the place of `key` among
    /// the tag's values in that package. `None` if the index cannot be
    /// read.
    fn lookup(&self, key: &[u8]) -> Option<Vec<(u32, u32)>> {
        let hash = ndb_hash(key);
        let mask = self.slots - 1;
        let table = self.start + NDB_INDEX_TABLE;
        let mut found = Vec::new();
        // The first word of the entries of this key, once one is seen.
        let mut ours = None;
        let mut at = hash & mask;
        // The steps grow by one each time, which passes every entry once
        // before any twice: a table without a free entry, which rpm
        // never leaves, ends the search all the same.
        for step in 0..self.slots {
            let entry: [u8; 8] = self.file.array(table + u64::from(at) * 8)?;
            let (word, data) = (le32(&entry, 0)?, le32(&entry, 4)?);
            if word == 0 {
                break;
            }
            // All ones is an entry that was removed: the search goes on
            // past it.
            if word != u32::MAX {
                if ours.is_none()
                    && (word ^ hash) & self.extra == 0
                    && self.key_is(word & !self.extra, key)?
                {
                    ours = Some(word);
                }
                if ours == Some(word) {
                    found.push(self.decode(data, at)?);
                }
            }
            at = at.wrapping_add(step).wrapping_add(7) & mask;
        }
        Some(found)
    }

    /// Whether the key at `offset` among the keys is `key`. A key is
    /// stored as its length and its bytes, and the length takes one
    /// byte, or three or seven for a key of 255 bytes or more, or of
    /// none.
    fn key_is(&self, offset: u32, key: &[u8]) -> Option<bool> {
        let len = u32::try_from(key.len()).ok()?;
        let [low, high, ..] = len.to_le_bytes();
        let mut stored = match len {
            1..255 => vec![low],
            0 | 255..65535 => vec![255, low, high],
            _ => [&[255; 3][..], &len.to_le_bytes()].concat(),
        };
        stored.extend_from_slice(key);
        let end = u64::from(offset) + stored.len() as u64;
        if end > u64::from(self.keys_len) {
            return Some(false);
        }
        let there = self
            .file
            .bytes(self.keys + u64::from(offset), stored.len() as u64)?;
        Some(there == stored)
    }

    /// The package and the place an entry stands for. They are packed
    /// into one word, in one of two ways, where they are small enough
    /// for it, which they nearly always are.
    fn decode(&self, data: u32, at: u32) -> Option<(u32, u32)> {
        Some(if data & 0x8000_0000 != 0 {
            let spill = self.start + NDB_INDEX_TABLE + u64::from(self.slots) * 8;
            let package: [u8; 4] = self.file.array(spill + u64::from(at) * 4)?;
            (u32::from_le_bytes(package), data ^ 0x8000_0000)
        } else if data & 0x4000_0000 != 0 {
            (data & 0x00ff_ffff, (data ^ 0x4000_0000) >> 24)
        } else {
            (data & 0x000f_ffff, data >> 20)
        })
    }
}

/// rpm's hash of a key, a variant of the one called murmur.
fn ndb_hash(key: &[u8]) -> u32 {
    const M: u32 = 0x5bd1_e995;
    let mix = |hash: u32, word: u32| {
        let hash = hash.wrapping_add(word).wrapping_mul(M);
        hash ^ hash >> 16
    };
    let (fours, rest) = key.as_chunks::<4>();
    // rpm counts the length in 32 bits too.
    let mut hash = (key.len() as u32).wrapping_mul(M);
    for four in fours {
        hash = mix(hash, u32::from_le_bytes(*four));
    }
    if !rest.is_empty() {
        let mut last = [0; 4];
        last[..rest.len()].copy_from_slice(rest);
        hash = mix(hash, u32::from_le_bytes(last));
    }
    hash = hash.wrapping_mul(M);
    hash ^= hash >> 10;
    hash = hash.wrapping_mul(M);
    hash ^ hash >> 17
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
                Source::Ndb("/nonexistent/Packages.db".into()),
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

    /// A database made by rpm 6.0.1 from `vaultd-fixture` and
    /// `other-fixture`, whose specs are next to it: `rpmbuild -bb` each, then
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

    /// A database in the ndb format, made by rpm 6.0.1 from the five
    /// packages whose specs are next to it, the way `make-ndb.sh` there
    /// says.
    const NDB_PACKAGES: &[u8] = include_bytes!("../tests/fixtures/pkgdb/ndb/Packages.db");
    const NDB_INDEX: &[u8] = include_bytes!("../tests/fixtures/pkgdb/ndb/Index.db");

    /// The two files of the database in `dir`, and the database.
    fn ndb_in(dir: &TempDir) -> (PathBuf, PathBuf, PackageDb) {
        let packages = dir.0.join("Packages.db");
        let index = dir.0.join("Index.db");
        let db = PackageDb::new(vec![Source::Ndb(packages.clone())], merged());
        (packages, index, db)
    }

    /// A copy of the database that was checked in.
    fn ndb(name: &str) -> (TempDir, PathBuf, PathBuf, PackageDb) {
        let dir = made(name);
        let (packages, index, db) = ndb_in(&dir);
        fs::write(&packages, NDB_PACKAGES).unwrap();
        fs::write(&index, NDB_INDEX).unwrap();
        (dir, packages, index, db)
    }

    /// The name of the one file that is as long as a name can be.
    fn longest() -> String {
        format!("/usr/lib/long-fixture/{}", "n".repeat(255))
    }

    /// What is so of any database made from the five packages.
    fn ndb_knows_its_packages(dir: &TempDir) {
        let (_, _, db) = ndb_in(dir);
        assert_eq!(
            db.owner("/usr/bin/fixture-tool").as_deref(),
            Some("vaultd-fixture")
        );
        // Three packages had a file of this name, in different
        // directories, and one of them was removed.
        assert_eq!(
            db.owner("/usr/lib/fixture/fixture-tool").as_deref(),
            Some("vaultd-fixture")
        );
        assert_eq!(
            db.owner("/usr/lib/other/fixture-tool").as_deref(),
            Some("other-fixture")
        );
        assert_eq!(db.owner("/usr/lib/gone/fixture-tool"), None);
        assert_eq!(db.owner("/usr/bin/gone-tool"), None);
        assert_eq!(db.owner("/usr/lib/nobody/fixture-tool"), None);
        assert_eq!(db.owner("/usr/bin/fixture"), None);
        assert_eq!(db.owner("/usr/bin/nobody"), None);
        assert_eq!(db.owner("relative"), None);
        assert_eq!(
            db.owner("/etc/other.conf").as_deref(),
            Some("other-fixture")
        );
        // Installed as /usr/sbin/…, found where a merged system runs it.
        assert_eq!(
            db.owner("/usr/bin/other-daemon").as_deref(),
            Some("other-fixture")
        );
        // A directory is a file of the package too.
        assert_eq!(
            db.owner("/usr/share/many-fixture").as_deref(),
            Some("many-fixture")
        );

        // One package has 520 files of one name, which stand one after
        // another in the index, and as many of other names, which made
        // rpm build the index anew with more room.
        assert_eq!(
            db.owner("/usr/bin/many-tool").as_deref(),
            Some("many-fixture")
        );
        for n in (1..=520).step_by(13).chain([520]) {
            for file in [format!("{n}/same-name"), format!("file-{n}")] {
                assert_eq!(
                    db.owner(&format!("/usr/share/many-fixture/{file}"))
                        .as_deref(),
                    Some("many-fixture"),
                    "{file}"
                );
            }
        }
        assert_eq!(db.owner("/usr/share/many-fixture/521/same-name"), None);
        assert_eq!(db.owner("/usr/share/other/1/same-name"), None);
        // A file that is past the 1024th of its package is entered in
        // the index in another way than one before it, and there were
        // files of both kinds among those.
        let names = NdbIndex::open(&dir.0.join("Index.db"), RPMTAG_BASENAMES).unwrap();
        let places = |name: &str| -> Vec<u32> {
            let found = names.lookup(name.as_bytes()).unwrap();
            found.iter().map(|(_package, nth)| *nth).collect()
        };
        assert_eq!(places("same-name").len(), 520);
        assert!(places("same-name").iter().any(|nth| *nth < 1024));
        assert!(
            (1..=520).all(|n| matches!(places(&format!("file-{n}"))[..], [nth] if nth >= 1024))
        );

        // The index says how long a key is in one byte up to 254, and
        // in three from there.
        assert_eq!(db.owner(&longest()).as_deref(), Some("long-fixture"));
        let longest = longest();
        assert_eq!(db.owner(&longest[..longest.len() - 1]), None);
        assert_eq!(db.owner(&format!("{longest}n")), None);
        assert_eq!(db.owner(&format!("/usr/lib/{}", "n".repeat(70_000))), None);
        assert_eq!(
            db.owner(
                "/usr/share/long-fixture/a/directory/that/is/a/long/way/down/from/the/top/of/the/tree/long-tool"
            )
            .as_deref(),
            Some("long-fixture")
        );
    }

    #[test]
    fn ndb_names_the_owning_package_by_directory_and_name() {
        let (dir, packages, index, _) = ndb("ndb");
        ndb_knows_its_packages(&dir);

        // As an ordinary user finds it: nothing there can be written to.
        for file in [&packages, &index] {
            fs::set_permissions(file, fs::Permissions::from_mode(0o444)).unwrap();
        }
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o555)).unwrap();
        let (_, _, read_only) = ndb_in(&dir);
        let found = read_only.owner("/usr/sbin/fixture-daemon");
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(found.as_deref(), Some("vaultd-fixture"));
    }

    /// Whether the three programs that make an rpm database are here.
    fn rpm_is_installed() -> bool {
        ["rpm", "rpmdb", "rpmbuild"].iter().all(|program| {
            std::process::Command::new(program)
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
    }

    #[test]
    fn ndb_reads_a_database_that_the_rpm_installed_here_writes() {
        if !rpm_is_installed() {
            assert!(
                std::env::var_os("VAULTD_REQUIRE_INTEGRATIONS").is_none(),
                "CI requires rpm, rpmdb and rpmbuild"
            );
            eprintln!("skipped: rpm, rpmdb and rpmbuild are not installed");
            return;
        }
        let dir = made("ndb-fresh");
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/pkgdb/make-ndb.sh"
        );
        let made = std::process::Command::new("sh")
            .arg(script)
            .arg(&dir.0)
            .env("TMPDIR", &dir.0)
            .output()
            .unwrap();
        assert!(
            made.status.success(),
            "{script} failed: {}{}",
            String::from_utf8_lossy(&made.stdout),
            String::from_utf8_lossy(&made.stderr)
        );
        ndb_knows_its_packages(&dir);
    }

    /// A file of the package rpm wrote last, whose header is the end of
    /// `Packages.db`.
    const NDB_LAST: &str = "/usr/bin/many-tool";

    /// Lengths below `full` from the longest down, so that a file cut to
    /// each in turn keeps what it had: the multiples of `unit`, lengths
    /// that are in the middle of one, and `more`.
    fn shorter(full: u64, unit: usize, more: &[u64]) -> Vec<u64> {
        let mut lengths: Vec<u64> = (0..full)
            .step_by(unit)
            .chain((0..full).step_by(977))
            .chain(more.iter().copied())
            .collect();
        lengths.sort_unstable_by(|a, b| b.cmp(a));
        lengths
    }

    #[test]
    fn an_ndb_database_that_was_cut_short_owns_nothing() {
        let (dir, packages, index, _) = ndb("ndb-short");
        let owner = || ndb_in(&dir).2.owner(NDB_LAST);
        assert_eq!(owner().as_deref(), Some("many-fixture"));

        // Lengths from nothing to a byte short, at whole blocks and in
        // the middle of them: whatever is missing, the header's end is.
        let full = NDB_PACKAGES.len() as u64;
        let file = fs::File::options().write(true).open(&packages).unwrap();
        for len in shorter(full, 976, &[full - 1, full - 16, 32]) {
            file.set_len(len).unwrap();
            assert_eq!(owner(), None, "Packages.db of {len} bytes");
        }
        fs::remove_file(&packages).unwrap();
        assert_eq!(owner(), None);
        fs::write(&packages, NDB_PACKAGES).unwrap();
        assert_eq!(owner().as_deref(), Some("many-fixture"));

        // The index of names is not the last thing in its file, so a
        // file that is long enough still answers, and rightly.
        let names = NdbIndex::open(&index, RPMTAG_BASENAMES).unwrap();
        let full = NDB_INDEX.len() as u64;
        let end = names.keys + u64::from(names.keys_len);
        let file = fs::File::options().write(true).open(&index).unwrap();
        let mut answered = 0;
        for len in shorter(full, 4096, &[full - 1, names.start + 4096, 32]) {
            file.set_len(len).unwrap();
            match owner().as_deref() {
                None => {}
                Some("many-fixture") if len >= end => answered += 1,
                other => panic!("Index.db of {len} bytes gave {other:?}"),
            }
        }
        assert!(answered > 0);
        assert_eq!(owner(), None);
        fs::remove_file(&index).unwrap();
        assert_eq!(owner(), None);
    }

    #[test]
    fn a_damaged_ndb_database_owns_nothing() {
        let (dir, packages, index, _) = ndb("ndb-damaged");
        let owner = || ndb_in(&dir).2.owner(NDB_LAST);
        let names = NdbIndex::open(&index, RPMTAG_BASENAMES).unwrap();
        let table = names.start + NDB_INDEX_TABLE;
        let headers = NdbPackages::open(&packages).unwrap();
        // Where the header of the last package starts and ends. It is
        // the fifth that was installed.
        let end = NDB_PACKAGES.len() as u64;
        let header = headers.header(5).unwrap().len();
        let start = end - (NDB_BLOB_HEAD + header + NDB_BLOB_TAIL).next_multiple_of(16) as u64;
        assert_eq!(&NDB_PACKAGES[start as usize..][..4], b"BlbS");

        // Each of these is a change of one number to one that cannot be.
        // The file, where, and the bytes put there.
        let nothing: [(&PathBuf, u64, &[u8]); 20] = [
            (&packages, 0, b"RpmX"),
            (&packages, 4, &[1]),
            (&packages, 12, &[0; 4]),
            (&packages, 12, &[0xff; 4]),
            (&packages, 32, b"SLOT"),
            (&packages, 4096 - 16, b"SLOT"),
            (&packages, start, b"BlbE"),
            (&packages, start + 4, &[9]),
            (&packages, start + 12, &[0xff; 4]),
            (&packages, start + 12, &[0; 4]),
            // In the middle of the header: the checksum is of another.
            (&packages, start + 3000, &[0x55]),
            (&packages, end - 4, b"BlbS"),
            (&index, 0, b"RpmP"),
            (&index, 4, &[1]),
            (&index, 12, &[0; 4]),
            (&index, 12, &[0xff; 4]),
            (&index, 16, &[0; 4]),
            (&index, 16, &[0xff; 4]),
            (&index, names.start, b"RpmX"),
            (&index, names.start + 4, &[1]),
        ];
        let put = |path: &PathBuf, at: u64, bytes: &[u8]| {
            let file = fs::File::options().write(true).open(path).unwrap();
            file.write_all_at(bytes, at).unwrap();
        };
        let whole = |path: &PathBuf| {
            let whole = if *path == packages {
                NDB_PACKAGES
            } else {
                NDB_INDEX
            };
            fs::write(path, whole).unwrap();
        };
        for (path, at, bytes) in nothing {
            put(path, at, bytes);
            assert_eq!(owner(), None, "{bytes:?} at {at} of {}", path.display());
            whole(path);
        }
        assert_eq!(owner().as_deref(), Some("many-fixture"));

        // A table of a size that is no power of two, one that is larger
        // than the file, and more keys than there is room for.
        for (at, bytes) in [
            (12, 1000u32.to_le_bytes()),
            (12, (1u32 << 31).to_le_bytes()),
            (12, [0; 4]),
            (28, [0xff; 4]),
        ] {
            put(&index, names.start + at, &bytes);
            assert_eq!(owner(), None, "{bytes:?} at {at} of the index of names");
            whole(&index);
        }

        // No entry of the table is free, and none is of this name: the
        // search ends when it has seen them all.
        put(&index, table, &[0xfe; 8].repeat(names.slots as usize));
        let all = NdbIndex::open(&index, RPMTAG_BASENAMES).unwrap();
        assert_eq!(all.lookup(b"many-tool"), Some(Vec::new()));
        assert_eq!(owner(), None);
        whole(&index);

        // Every entry is of this name, and of a package that does not
        // exist, in each of the three ways an entry names a package.
        let hash = ndb_hash(b"many-tool");
        let word = (0..u64::from(names.slots))
            .map(|at| le32(NDB_INDEX, (table + at * 8) as usize).unwrap())
            .find(|word| {
                ![0, u32::MAX].contains(word)
                    && (word ^ hash) & names.extra == 0
                    && names.key_is(word & !names.extra, b"many-tool") == Some(true)
            })
            .unwrap();
        for data in [0x000f_fff0u32, 0x40ff_fff0, 0x8000_0001] {
            let entry = [word.to_le_bytes(), data.to_le_bytes()].concat();
            put(&index, table, &entry.repeat(names.slots as usize));
            let all = NdbIndex::open(&index, RPMTAG_BASENAMES).unwrap();
            let found = all.lookup(b"many-tool").unwrap();
            assert_eq!(found.len(), names.slots as usize, "every entry {data:#x}");
            assert_eq!(owner(), None, "every entry {data:#x}");
        }
        whole(&index);

        // Any one byte of what says where things are, turned over:
        // nothing, or the truth, and no wrong name.
        let heads = [
            (&packages, 0..48),
            (&packages, start..start + 16),
            (&packages, end - 12..end),
            (&index, 0..32 + 16 * 20),
            (&index, names.start..names.start + 40),
        ];
        for (path, range) in heads {
            let original = if *path == packages {
                NDB_PACKAGES
            } else {
                NDB_INDEX
            };
            for at in range {
                put(path, at, &[!original[at as usize]]);
                let found = owner();
                assert!(
                    found.is_none() || found.as_deref() == Some("many-fixture"),
                    "byte {at} of {} gave {found:?}",
                    path.display()
                );
                put(path, at, &[original[at as usize]]);
            }
        }
        assert_eq!(owner().as_deref(), Some("many-fixture"));

        // Files that are something else altogether.
        for junk in [&b""[..], b"RpmP", &[0xff; 9000], &[0; 9000]] {
            fs::write(&packages, junk).unwrap();
            assert_eq!(owner(), None);
            whole(&packages);
            fs::write(&index, junk).unwrap();
            assert_eq!(owner(), None);
            whole(&index);
        }
    }

    #[test]
    fn the_checksum_after_an_ndb_header_is_zlibs() {
        // The checksum of zlib, of the text its documentation uses.
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        assert_eq!(adler32(b""), 1);
        // A run long enough to need the remainder taken more than once.
        assert_eq!(adler32(&[0xff; 20_000]), 0x9f51_d664);
    }

    #[test]
    fn ndb_answers_are_kept_until_either_file_changes() {
        let (dir, packages, index, _) = ndb("ndb-cache");
        let (_, _, db) = ndb_in(&dir);
        let later = |file: &Path, seconds: u64| {
            let later = SystemTime::now() + std::time::Duration::from_secs(seconds);
            let file = fs::File::options().write(true).open(file).unwrap();
            file.set_modified(later).unwrap();
        };

        // rpm in the middle of writing a header: nobody's for now.
        fs::write(&packages, &NDB_PACKAGES[..NDB_PACKAGES.len() - 4096]).unwrap();
        assert_eq!(db.owner(NDB_LAST), None);
        // The header is whole, and the answer is not the one kept.
        fs::write(&packages, NDB_PACKAGES).unwrap();
        later(&packages, 5);
        assert_eq!(db.owner(NDB_LAST).as_deref(), Some("many-fixture"));

        // The same for the index, whose time is the later one now.
        fs::write(&index, b"").unwrap();
        later(&index, 10);
        assert_eq!(db.owner(NDB_LAST), None);
        assert_eq!(db.owner("/usr/bin/fixture-tool"), None);
        fs::write(&index, NDB_INDEX).unwrap();
        later(&index, 15);
        assert_eq!(db.owner(NDB_LAST).as_deref(), Some("many-fixture"));
        assert_eq!(
            db.owner("/usr/bin/fixture-tool").as_deref(),
            Some("vaultd-fixture")
        );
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
