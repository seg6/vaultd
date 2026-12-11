//! Working out which program is on the other end of a socket.
//!
//! Everything starts from a pidfd, never a PID, so the answer always
//! describes the process that connected. What is learned about it is
//! attribution, not authentication: a program that injects into or scripts
//! the named executable looks exactly like it.

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use vaultd_proto::{Class, Lifetime, SubjectMatch, SubjectSummary, hex};

use crate::owner::Readers;
use crate::pkgdb::PackageDb;

/// Executables larger than this are not hashed.
const HASH_LIMIT: u64 = 1 << 30;

/// The most of a process's list of mappings that is read. A browser with
/// many tabs has a few hundred kilobytes of it.
const MAPS_LIMIT: u64 = 4 << 20;

/// How many mapped files are remembered as part of the system.
const MAPPED_LIMIT: usize = 4096;

const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

/// File systems where the list of mappings can name another device for a
/// file than `stat` does: btrfs gives every subvolume a device of its own,
/// and overlayfs on older kernels lists the file of the layer below.
const RENUMBERING: [i64; 2] = [0x9123_683E, 0x794C_7630];

/// Programs that run whatever they are handed. They never earn an identity.
const GENERIC_EXACT: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "ksh",
    "mksh",
    "nu",
    "pwsh",
    "env",
    "busybox",
    "node",
    "nodejs",
    "deno",
    "bun",
    "java",
    "gjs",
    "cjs",
    "tclsh",
    "wish",
    "busctl",
    "gdbus",
    "dbus-send",
    "secret-tool",
    "vaultctl",
    "gdb",
    "lldb",
    "strace",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    // Anything can be sent through these to a socket.
    "socat",
    "nc",
    "ncat",
    "netcat",
    "curl",
];
/// The last group are the dynamic loaders: `ld-linux-x86-64.so.2 PROGRAM`
/// runs any program at all as a process whose executable is the loader.
const GENERIC_PREFIX: &[&str] = &[
    "python", "pypy", "ruby", "perl", "php", "lua", "electron", "qdbus", "ld-linux", "ld-musl",
    "ld.so",
];

fn is_generic_tool(exe: &str) -> bool {
    let name = exe.rsplit('/').next().unwrap_or(exe);
    GENERIC_EXACT.contains(&name) || GENERIC_PREFIX.iter().any(|p| name.starts_with(p))
}

/// What the core knows about a calling process.
#[derive(Debug, Clone)]
pub struct Subject {
    /// pidfs inode number: unique for one process instance.
    pub instance: u64,
    pub pid: u32,
    pub uid: u32,
    pub exe: String,
    pub sha256: Option<[u8; 32]>,
    pub package: Option<String>,
    /// Sandbox engine and application id.
    pub sandbox: Option<(String, String)>,
    pub class: Class,
    pub flags: Vec<&'static str>,
    pub unit: Option<String>,
    pub ancestry: Vec<String>,
    /// For an interpreter, the script it says it runs: the first of its
    /// arguments after its own options, where that is a file. What a
    /// process's arguments say is the process's own claim, which nothing
    /// checks, so this names the script and identifies nothing.
    pub script: Option<String>,
}

impl Subject {
    /// The matcher a grant for this subject is keyed on.
    pub fn matcher(&self) -> SubjectMatch {
        match (self.class, &self.package, &self.sandbox, &self.sha256) {
            (Class::Package, Some(name), _, _) => SubjectMatch::Package {
                name: name.clone(),
                exe: self.exe.clone(),
            },
            (Class::Sandboxed, _, Some((engine, app_id)), _) => SubjectMatch::Sandbox {
                engine: engine.clone(),
                app_id: app_id.clone(),
            },
            (Class::System | Class::UserBinary, _, _, Some(digest)) => SubjectMatch::Digest {
                sha256: hex::encode(digest),
                exe: self.exe.clone(),
            },
            _ => SubjectMatch::Instance(self.instance),
        }
    }

    /// Longest grant this subject's class can hold.
    pub fn max_lifetime(&self) -> Lifetime {
        match self.matcher() {
            SubjectMatch::Instance(_) if self.class == Class::Opaque => Lifetime::Once,
            SubjectMatch::Instance(_) => Lifetime::Process,
            _ => Lifetime::Persistent,
        }
    }

    pub fn matches(&self, matcher: &SubjectMatch) -> bool {
        match matcher {
            SubjectMatch::Instance(instance) => *instance == self.instance,
            other => self.matcher() == *other,
        }
    }

    pub fn summary(&self) -> SubjectSummary {
        SubjectSummary {
            class: self.class,
            package: self.package.clone(),
            exe: self.exe.clone(),
            sha256: self.sha256.as_ref().map(|d| hex::encode(d)),
            app_id: self.sandbox.as_ref().map(|(_, id)| id.clone()),
            instance: self.instance,
            pid: self.pid,
            uid: self.uid,
            unit: self.unit.clone(),
            ancestry: self.ancestry.clone(),
            flags: self.flags.iter().map(|f| f.to_string()).collect(),
        }
    }
}

/// The effective uid of the process that called `connect()` on `sock`.
pub fn peer_uid(sock: BorrowedFd<'_>) -> io::Result<u32> {
    Ok(peer_cred(sock)?.uid)
}

/// The process that called `connect()` on `sock`, by number. Good for
/// counting a process's connections and for nothing else: a number says
/// nothing about which program that is, or was.
pub fn peer_pid(sock: BorrowedFd<'_>) -> io::Result<u32> {
    Ok(peer_cred(sock)?.pid.cast_unsigned())
}

fn peer_cred(sock: BorrowedFd<'_>) -> io::Result<libc::ucred> {
    // SAFETY: ucred is plain data.
    let mut cred: libc::ucred = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` describe a ucred the kernel may write.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred)
}

/// A pidfd for `pid`. Only meaningful for a process the caller knows is
/// alive, such as itself or its own child.
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall returning a new descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel returned a descriptor we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

/// First published layout of `struct pidfd_info` (PIDFD_INFO_SIZE_VER0).
#[repr(C)]
#[derive(Default)]
struct PidfdInfo {
    mask: u64,
    cgroupid: u64,
    pid: u32,
    tgid: u32,
    ppid: u32,
    ruid: u32,
    rgid: u32,
    euid: u32,
    egid: u32,
    suid: u32,
    sgid: u32,
    fsuid: u32,
    fsgid: u32,
    exit_code: i32,
}

const PIDFD_INFO_PID: u64 = 1 << 0;
const PIDFD_INFO_CREDS: u64 = 1 << 1;
/// `_IOWR(0xFF, 11, struct pidfd_info)` for the 64-byte layout.
const PIDFD_GET_INFO: libc::c_ulong = (3 << 30) | (64 << 16) | (0xFF << 8) | 11;

fn pidfd_info(pidfd: BorrowedFd<'_>) -> io::Result<PidfdInfo> {
    let mut info = PidfdInfo {
        mask: PIDFD_INFO_PID | PIDFD_INFO_CREDS,
        ..Default::default()
    };
    // SAFETY: `info` has the layout and size encoded in the request number.
    let rc = unsafe { libc::ioctl(pidfd.as_raw_fd(), PIDFD_GET_INFO, &raw mut info) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if info.mask & PIDFD_INFO_PID == 0 || info.mask & PIDFD_INFO_CREDS == 0 {
        return Err(io::Error::other(
            "the kernel returned no pid or credentials",
        ));
    }
    Ok(info)
}

/// The pid behind a pidfd as this process sees it, from the kernel's
/// description of the descriptor. This is what there is on kernels before
/// `PIDFD_GET_INFO` (6.13). On its own the number proves nothing: the
/// caller pins it to the process the same way it does a pid from the
/// ioctl, by opening `/proc/PID` and then seeing that the pidfd's process
/// is still there.
fn pidfd_pid(pidfd: BorrowedFd<'_>) -> io::Result<u32> {
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    text.lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|pid| pid.trim().parse::<i64>().ok())
        // -1 once the process is gone, 0 for one in a pid namespace this
        // process cannot see into.
        .filter(|pid| *pid > 0)
        .and_then(|pid| u32::try_from(pid).ok())
        .ok_or_else(|| io::Error::other("the pidfd refers to no process visible to vaultd"))
}

/// `statfs` magic of pidfs, where every process instance has an inode
/// number of its own (Linux 6.9). Before that all pidfds share one inode.
const PID_FS_MAGIC: i64 = 0x5049_4446;

/// Whether this kernel can tell one process from the next that gets its
/// number. Everything that lasts "until the process exits" rests on it.
pub fn kernel_tells_processes_apart() -> bool {
    let Ok(own) = pidfd_open(std::process::id()) else {
        return false;
    };
    // SAFETY: an all-zero statfs is a valid value for the kernel to fill.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `own` is a live descriptor and `fs` is writable.
    let rc = unsafe { libc::fstatfs(own.as_raw_fd(), &raw mut fs) };
    #[allow(clippy::unnecessary_cast)]
    let magic = fs.f_type as i64;
    rc == 0 && magic == PID_FS_MAGIC
}

/// Whether the process behind `pidfd` has not ended. A pidfd can be read
/// from once it has.
///
/// Asked of the descriptor and not by sending signal 0: whether a signal
/// may be sent depends on whose process it is, and in system mode the
/// callers are not the core's user's.
fn pidfd_alive(pidfd: BorrowedFd<'_>) -> bool {
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: one pollfd and no waiting.
        match unsafe { libc::poll(&mut poll, 1, 0) } {
            0 => return true,
            -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return false,
        }
    }
}

fn openat(dir: BorrowedFd<'_>, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated and `dir` is a live descriptor.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel returned a descriptor we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn readlinkat(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<String> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `buf` is writable for its whole length.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Whether `file` is on a FUSE file system. There the contents of a file
/// are whatever the serving program answers each time it is asked, so it
/// can hand the kernel one program to run and the core another to
/// identify, and what the core read says nothing about what runs.
fn served_by_a_program(file: &File) -> bool {
    file_system(file) == Some(FUSE_SUPER_MAGIC)
}

/// The kind of file system `file` is on, as its magic number.
fn file_system(file: &File) -> Option<i64> {
    // SAFETY: a zeroed statfs is a valid one to have filled in.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor and a struct that outlives the call.
    (unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) } == 0).then_some(fs.f_type as i64)
}

/// Whether the file at `path` is on a file system of [`RENUMBERING`].
fn renumbered(path: &Path) -> bool {
    let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: a zeroed statfs is a valid one to have filled in.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `name` is NUL-terminated and the struct outlives the call.
    unsafe {
        libc::statfs(name.as_ptr(), &mut fs) == 0 && RENUMBERING.contains(&(fs.f_type as i64))
    }
}

/// The file a process runs, by device and inode. An `exec` changes it
/// and nothing else does.
///
/// As this thread sees it, which in system mode is not at all: the link
/// is closed to another user. [`Inspector::program`] is the one to ask.
fn program(pidfd: BorrowedFd<'_>) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let pid = pidfd_info(pidfd)
        .map(|info| info.pid)
        .or_else(|_| pidfd_pid(pidfd))
        .ok()?;
    let meta = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    // The number was this process's for as long as it is still there.
    pidfd_alive(pidfd).then(|| (meta.dev(), meta.ino()))
}

/// Whether two pidfds are for the same process.
pub fn same_process(a: BorrowedFd<'_>, b: BorrowedFd<'_>) -> bool {
    matches!((inode(a), inode(b)), (Ok(a), Ok(b)) if a == b)
}

/// The inode number of an open file, which for a pidfd is the number of
/// the process instance.
fn inode(fd: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: a zeroed stat is a valid one to have filled in.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor and a struct that outlives the call.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stat.st_ino)
}

/// Reads a short text file. The name can lead into the file system of the
/// process being looked at, which that process arranges as it likes: what
/// is there is opened without waiting and read only if it is a plain
/// file, so a pipe nobody writes to does not hold the core up.
fn read_small(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<String> {
    let file = File::from(openat(
        dir,
        name,
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
    )?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut text = String::new();
    file.take(64 * 1024).read_to_string(&mut text)?;
    Ok(text)
}

/// The first number of a line of `/proc/PID/status`. Some lines have
/// several: the real id comes first in `Uid:`.
fn status_field(status: &str, field: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|value| value.split_whitespace().next()?.parse().ok())
}

/// Whether `path` and every directory above it can only be changed by root.
fn root_owned_chain(path: &Path) -> bool {
    path.ancestors().all(|p| match p.metadata() {
        Ok(meta) => meta.uid() == 0 && meta.mode() & 0o022 == 0,
        Err(_) => false,
    })
}

type FileStamp = (u64, u64, u64, i64, i64);

/// What tells one state of a file from every other it has been in.
fn stamp(meta: &std::fs::Metadata) -> FileStamp {
    (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime_nsec() + meta.mtime() * 1_000_000_000,
        meta.ctime_nsec() + meta.ctime() * 1_000_000_000,
    )
}

/// The file a process runs, as its list of mappings names it.
struct Program<'a> {
    dev: u64,
    ino: u64,
    path: &'a [u8],
    /// Whether it is on a file system of [`RENUMBERING`].
    renumbered: bool,
}

impl Program<'_> {
    /// Whether a line of the list is about this file. Where the device
    /// cannot be compared the path has to be the same as well: an inode
    /// number alone is one a user can give a file of their own on another
    /// subvolume.
    fn is(&self, dev: u64, ino: u64, path: &[u8]) -> bool {
        ino == self.ino && (dev == self.dev || (self.renumbered && path == self.path))
    }
}

/// What a process can run code from, out of what was put in its memory
/// from files.
#[derive(Debug, Default, PartialEq, Eq)]
struct Executable<'a> {
    /// Files, each once: device, inode and path as the list gives them.
    files: Vec<(u64, u64, &'a [u8])>,
    /// Files that were deleted since, which cannot be looked at any
    /// more: the paths they had.
    deleted: Vec<&'a [u8]>,
}

/// Reads the text of `/proc/PID/maps`. `None` for a text that makes no
/// sense, which says as little as one that could not be read.
///
/// Memory that never was a file on disk is left out: anonymous memory,
/// what the kernel maps into every process, and files made in memory
/// (memfd). Executable memory of that kind is what every program that
/// compiles as it runs has (browsers, Java, .NET, Qt, the graphics
/// drivers of anything that draws with OpenGL), so it says nothing about
/// who put it there.
fn executable(maps: &[u8]) -> Option<Executable<'_>> {
    let mut found = Executable::default();
    for line in maps.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let mut fields = line.splitn(6, |b| *b == b' ');
        let (_range, perms, _offset, dev, ino) = (
            fields.next()?,
            fields.next()?,
            fields.next()?,
            fields.next()?,
            fields.next()?,
        );
        if perms.len() != 4 {
            return None;
        }
        if perms[2] != b'x' {
            continue;
        }
        let path = fields.next().unwrap_or_default().trim_ascii_start();
        if !path.starts_with(b"/") || path.starts_with(b"/memfd:") {
            continue;
        }
        if let Some(was) = path.strip_suffix(b" (deleted)") {
            found.deleted.push(was);
            continue;
        }
        let (major, minor) = std::str::from_utf8(dev).ok()?.split_once(':')?;
        let dev = libc::makedev(
            u32::from_str_radix(major, 16).ok()?,
            u32::from_str_radix(minor, 16).ok()?,
        );
        let ino = std::str::from_utf8(ino).ok()?.parse().ok()?;
        found.files.push((dev, ino, path));
    }
    found.files.sort_unstable();
    found.files.dedup();
    found.deleted.sort_unstable();
    found.deleted.dedup();
    Some(found)
}

/// The whole of `/proc/PID/maps`, or nothing where it is longer than
/// [`MAPS_LIMIT`] or may not be read.
fn read_maps(dir: BorrowedFd<'_>) -> Option<Vec<u8>> {
    let file = File::from(openat(dir, c"maps", libc::O_RDONLY).ok()?);
    let mut maps = Vec::with_capacity(1 << 16);
    file.take(MAPS_LIMIT + 1).read_to_end(&mut maps).ok()?;
    (maps.len() as u64 <= MAPS_LIMIT).then_some(maps)
}

/// The most that is read of the environment a process was started with.
const ENVIRON_LIMIT: u64 = 4 << 20;

/// `/proc/PID/environ`: the environment the process was started with,
/// unless it has written over it since.
fn read_environ(dir: BorrowedFd<'_>) -> Option<Vec<u8>> {
    let file = File::from(openat(dir, c"environ", libc::O_RDONLY).ok()?);
    let mut environ = Vec::with_capacity(1 << 12);
    file.take(ENVIRON_LIMIT).read_to_end(&mut environ).ok()?;
    Some(environ)
}

/// Whether a start-up environment tells the dynamic loader to load a
/// file that is not one of the system's: an entry of `LD_PRELOAD` or
/// `LD_AUDIT` that is a path and not a plain file under directories only
/// root can change. A bare name is looked for among the system's
/// libraries, and where `LD_LIBRARY_PATH` sends the search to the user's
/// files, what is found there shows among the mappings.
///
/// This is for what the mappings do not show: a library in memory that
/// never was a file on disk (memfd), handed over as `/proc/self/fd/N`.
fn preloads(environ: &[u8]) -> bool {
    environ
        .split(|b| *b == 0)
        .filter_map(|var| {
            var.strip_prefix(b"LD_PRELOAD=")
                .or_else(|| var.strip_prefix(b"LD_AUDIT="))
        })
        .flat_map(|list| list.split(|b| matches!(*b, b':' | b' ')))
        .filter(|entry| entry.contains(&b'/'))
        .any(|entry| {
            let path = Path::new(OsStr::from_bytes(entry));
            // `$ORIGIN` and the like are the loader's to fill in, and the
            // files of /proc and /dev are whatever the process has open.
            let fixed = !entry.contains(&b'$')
                && !path.starts_with("/proc")
                && !path.starts_with("/dev")
                && path.is_absolute();
            !(fixed && path.is_file() && root_owned_chain(path))
        })
}

/// Finds out what callers are, for the user whose store this is.
pub struct Inspector {
    view: Arc<View>,
    owner: u32,
    /// Where the looking is done when the core is not the owner: on
    /// threads that read files as the owner does (system mode).
    readers: Option<Readers>,
}

impl Default for Inspector {
    fn default() -> Self {
        Inspector::new(PackageDb::default())
    }
}

impl Inspector {
    /// For a core that runs as the store's owner.
    pub fn new(packages: PackageDb) -> Self {
        Inspector {
            view: Arc::new(View::new(packages)),
            // SAFETY: getuid has no preconditions.
            owner: unsafe { libc::getuid() },
            readers: None,
        }
    }

    /// For a core that runs as another user than `owner`.
    pub fn for_owner(owner: u32, readers: Readers) -> Self {
        Inspector {
            view: Arc::new(View::new(PackageDb::default())),
            owner,
            readers: Some(readers),
        }
    }

    /// The user whose store this is, and whose processes may call.
    pub fn owner(&self) -> u32 {
        self.owner
    }

    /// Whether the core runs as another user than the owner.
    pub fn apart(&self) -> bool {
        self.readers.is_some()
    }

    /// Describes the process behind `pidfd`. Never fails: whatever cannot
    /// be established makes the subject opaque.
    pub fn inspect(&self, pidfd: BorrowedFd<'_>) -> Subject {
        match (&self.readers, pidfd.try_clone_to_owned()) {
            (Some(readers), Ok(pidfd)) => {
                let view = Arc::clone(&self.view);
                readers.run(move || view.inspect_as(pidfd.as_fd(), true))
            }
            // Without a descriptor to hand over, what this thread can see
            // has to do. In system mode that is not the caller's program,
            // and a caller nothing is known of is given nothing.
            _ => self.view.inspect_as(pidfd, true),
        }
    }

    /// The file the process behind `pidfd` runs, by device and inode, or
    /// `None` where the owner could not read it either. An `exec` changes
    /// it and nothing else does, which is what a connection is pinned by.
    ///
    /// Looked at where [`Inspector::inspect`] looks. A core that is not
    /// the owner sees no process's executable from its own threads, and a
    /// pin taken there would be `None` before an `exec` and `None` after.
    pub fn program(&self, pidfd: BorrowedFd<'_>) -> Option<(u64, u64)> {
        match (&self.readers, pidfd.try_clone_to_owned()) {
            (Some(readers), Ok(pidfd)) => readers.run(move || program(pidfd.as_fd())),
            _ => program(pidfd),
        }
    }

    /// What a grant for the program in the file at `path` is keyed on: what
    /// [`Subject::matcher`] gives for a process running it outside a
    /// sandbox. `Ok(None)` for a program that never earns an identity,
    /// because it runs whatever it is handed.
    ///
    /// The file is looked for and read as the store's owner would.
    pub fn matcher_for(&self, path: &Path) -> io::Result<Option<SubjectMatch>> {
        match &self.readers {
            Some(readers) => {
                let view = Arc::clone(&self.view);
                let path = path.to_owned();
                readers.run(move || view.matcher_for(&path))
            }
            None => self.view.matcher_for(path),
        }
    }

    #[cfg(test)]
    fn inspect_as(&self, pidfd: BorrowedFd<'_>, ask_kernel: bool) -> Subject {
        self.view.inspect_as(pidfd, ask_kernel)
    }
}

/// What is known without looking at any process, and the looking itself.
struct View {
    packages: PackageDb,
    hashes: Mutex<HashMap<FileStamp, [u8; 32]>>,
    /// Mapped files found to be part of the system, with the path each
    /// was found under.
    mapped: Mutex<HashMap<FileStamp, Box<Path>>>,
    own_user_ns: Option<String>,
}

impl View {
    fn new(packages: PackageDb) -> Self {
        View {
            packages,
            hashes: Mutex::new(HashMap::new()),
            mapped: Mutex::new(HashMap::new()),
            own_user_ns: std::fs::read_link("/proc/self/ns/user")
                .ok()
                .map(|p| p.to_string_lossy().into_owned()),
        }
    }

    /// `ask_kernel` is whether to try `PIDFD_GET_INFO`. The tests turn it
    /// off to go the way an older kernel makes this go.
    fn inspect_as(&self, pidfd: BorrowedFd<'_>, ask_kernel: bool) -> Subject {
        let instance = inode(pidfd).unwrap_or(0);

        let mut subject = Subject {
            instance,
            pid: 0,
            uid: u32::MAX,
            exe: String::new(),
            sha256: None,
            package: None,
            sandbox: None,
            class: Class::Opaque,
            flags: Vec::new(),
            unit: None,
            ancestry: Vec::new(),
            script: None,
        };

        // The kernel says both at once where it can (6.13). Before that
        // the pid comes from the descriptor and the user from the process
        // directory, once that is known to be the right one.
        let mut uid = None;
        let info = if ask_kernel {
            pidfd_info(pidfd)
        } else {
            Err(io::Error::from_raw_os_error(libc::ENOTTY))
        };
        match info {
            Ok(info) => {
                subject.pid = info.pid;
                uid = Some(info.ruid);
            }
            Err(_) => match pidfd_pid(pidfd) {
                Ok(pid) => subject.pid = pid,
                Err(_) => {
                    subject.flags.push("no-pidfd-info");
                    return subject;
                }
            },
        }

        // The pid cannot be reused while its process exists, so if the
        // process is still alive after the directory is open, the directory
        // belongs to it.
        let dir = match File::open(format!("/proc/{}", subject.pid)) {
            Ok(dir) if pidfd_alive(pidfd) => OwnedFd::from(dir),
            _ => {
                subject.flags.push("exited");
                return subject;
            }
        };
        match uid.or_else(|| {
            let status = read_small(dir.as_fd(), c"status").ok()?;
            status_field(&status, "Uid")
        }) {
            Some(uid) => subject.uid = uid,
            None => {
                subject.flags.push("no-pidfd-info");
                return subject;
            }
        }
        self.fill(&mut subject, dir.as_fd());
        subject
    }

    fn fill(&self, subject: &mut Subject, dir: BorrowedFd<'_>) {
        if let Ok(status) = read_small(dir, c"status") {
            if status_field(&status, "TracerPid").unwrap_or(0) != 0 {
                subject.flags.push("traced");
            }
            subject.ancestry = ancestry(status_field(&status, "PPid").unwrap_or(0));
        }
        if let Ok(cgroup) = read_small(dir, c"cgroup") {
            subject.unit = cgroup
                .lines()
                .find_map(|line| line.strip_prefix("0::"))
                .and_then(|path| path.rsplit('/').next())
                .filter(|unit| !unit.is_empty())
                .map(str::to_owned);
        }

        // Asked before the executable is, and not made to wait on it: what
        // a Flatpak app is comes from the file Flatpak puts at the root of
        // its sandbox, whatever the process runs.
        let flatpak = flatpak_app_id(dir);
        match readlinkat(dir, c"exe") {
            Ok(path) => subject.exe = path,
            Err(_) => {
                // Non-dumpable processes hide their executable from peers.
                subject.flags.push("unreadable");
                if let Some(app_id) = flatpak
                    && !subject.flags.contains(&"traced")
                {
                    subject.sandbox = Some(("flatpak".to_owned(), app_id));
                    subject.class = Class::Sandboxed;
                }
                return;
            }
        }
        if let Some(path) = subject.exe.strip_suffix(" (deleted)") {
            subject.exe = path.to_owned();
            subject.flags.push("exe-deleted");
        }

        subject.sandbox = flatpak.map(|id| ("flatpak".to_owned(), id)).or_else(|| {
            let snap = snap_of_unit(subject.unit.as_deref()?)?;
            snap_installed(snap, &SNAP_DIRS).then(|| ("snap".to_owned(), snap.to_owned()))
        });

        // A process in its own user namespace holds the capabilities needed
        // to repoint its exe link, so the link proves nothing there.
        let user_ns = readlinkat(dir, c"ns/user").ok();
        if user_ns.is_none() || user_ns != self.own_user_ns {
            subject.flags.push("foreign-userns");
        }

        // The program, where its path is one only root can change.
        let mut trusted = None;
        if let Ok(exe) = openat(dir, c"exe", libc::O_RDONLY).map(File::from)
            && let Ok(meta) = exe.metadata()
        {
            let fs = file_system(&exe);
            if fs == Some(FUSE_SUPER_MAGIC) {
                subject.flags.push("fuse");
            }
            subject.sha256 = self.digest(exe, &meta);
            // The link is a path in the peer's mount namespace. It only
            // means something if it names the same file in ours.
            let path = Path::new(OsStr::from_bytes(subject.exe.as_bytes()));
            match path.metadata() {
                Ok(ours) if ours.dev() == meta.dev() && ours.ino() == meta.ino() => {
                    trusted = root_owned_chain(path).then_some(Program {
                        dev: meta.dev(),
                        ino: meta.ino(),
                        path: subject.exe.as_bytes(),
                        renumbered: fs.is_some_and(|fs| RENUMBERING.contains(&fs)),
                    });
                }
                _ => subject.flags.push("path-mismatch"),
            }
        } else {
            subject.flags.push("unreadable");
        }

        if subject.flags.contains(&"traced") {
            subject.class = Class::Opaque;
        } else if subject.sandbox.is_some() {
            subject.class = Class::Sandboxed;
            subject
                .flags
                .retain(|f| !matches!(*f, "foreign-userns" | "path-mismatch"));
        } else if !subject.flags.is_empty() {
            subject.class = Class::Opaque;
        } else if is_generic_tool(&subject.exe) {
            subject.class = Class::Interpreter;
            subject.script = script(dir);
        } else if let Some(program) = trusted {
            // A path only root can change says what the process runs only
            // while nothing else was loaded into it. A program from the
            // user's own files is known by its contents and runs the
            // user's code as it is, so it is not looked at this way.
            subject.flags.extend(self.injected(dir, &program));
            if subject.flags.is_empty() {
                subject.package = self.packages.owner(&subject.exe);
                subject.class = match subject.package {
                    Some(_) => Class::Package,
                    None => Class::System,
                };
            } else {
                subject.class = Class::Opaque;
            }
        } else {
            subject.class = Class::UserBinary;
        }
    }

    /// Why the process behind `dir` is not only the program in its file
    /// and the libraries of the system, as flags. Empty where it is.
    ///
    /// It looks at the files the process can run code from. One that is
    /// neither the program nor under a path only root can change is
    /// "injected-file". One that was deleted since cannot be looked at,
    /// and where it was has to do: in a directory only root can change it
    /// was a library an upgrade has replaced, which every long-running
    /// program has after one, and anywhere else it is "library-deleted".
    /// A list of
    /// mappings that cannot be read, is too long, or does not show the
    /// program is "maps-unreadable".
    ///
    /// This catches `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` that
    /// point at the user's files, and a user's library patched into the
    /// program.
    ///
    /// The process's start-up environment is looked at as well: one that
    /// names a file outside the system's for the loader to preload is
    /// "preload". That is for a library in memory that is no file on
    /// disk, which the mappings do not tell from what a program compiles
    /// for itself. It holds against whoever starts the program, not
    /// against the code so loaded, which can write over the environment
    /// it was started with.
    ///
    /// None of this catches code put in with ptrace between two requests
    /// and taken out again, code written to memory that is no file on
    /// disk (anonymous or memfd) by other means than the loader's
    /// variables, code the program loads from the user's files by its
    /// own design (plugins, configuration that is code), or a library
    /// the dynamic loader was pointed at through a path that belongs to
    /// root.
    fn injected(&self, dir: BorrowedFd<'_>, program: &Program<'_>) -> Vec<&'static str> {
        let maps = read_maps(dir);
        let Some(found) = maps.as_deref().and_then(executable) else {
            return vec!["maps-unreadable"];
        };
        // A process that has gone, or is on its way out, shows no
        // mappings at all, which is not the same as showing clean ones.
        if !found
            .files
            .iter()
            .any(|(dev, ino, path)| program.is(*dev, *ino, path))
        {
            return vec!["maps-unreadable"];
        }
        let mut flags = Vec::new();
        if found.files.iter().any(|(dev, ino, path)| {
            !program.is(*dev, *ino, path) && !self.system_file(*dev, *ino, path)
        }) {
            flags.push("injected-file");
        }
        if found.deleted.iter().any(|was| {
            !Path::new(OsStr::from_bytes(was))
                .parent()
                .is_some_and(root_owned_chain)
        }) {
            flags.push("library-deleted");
        }
        if read_environ(dir).is_some_and(|environ| preloads(&environ)) {
            flags.push("preload");
        }
        flags
    }

    /// Whether a file the process has mapped is part of the system: a
    /// plain file under a path only root can change, and the same file
    /// there for the core as for the process, whose paths are those of its
    /// own mount namespace.
    fn system_file(&self, dev: u64, ino: u64, path: &[u8]) -> bool {
        let path = Path::new(OsStr::from_bytes(path));
        let Ok(meta) = path.metadata() else {
            return false;
        };
        if !meta.is_file() || meta.ino() != ino || (meta.dev() != dev && !renumbered(path)) {
            return false;
        }
        // Only root can undo an answer of yes, by changing the file or a
        // directory above it, so the answer is kept for as long as the
        // file stays as it is.
        let stamp = stamp(&meta);
        if let Some(known) = self.mapped.lock().expect("mapped cache lock").get(&stamp)
            && **known == *path
        {
            return true;
        }
        if !root_owned_chain(path) {
            return false;
        }
        let mut mapped = self.mapped.lock().expect("mapped cache lock");
        if mapped.len() >= MAPPED_LIMIT {
            mapped.clear();
        }
        mapped.insert(stamp, path.into());
        true
    }

    fn matcher_for(&self, path: &Path) -> io::Result<Option<SubjectMatch>> {
        let refuse = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, why.to_owned());
        // A process shows the file it runs, not the link that led to it.
        let path = path.canonicalize()?;
        let exe = path
            .to_str()
            .ok_or_else(|| refuse("the path is not valid UTF-8"))?
            .to_owned();
        let mut file = File::open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            return Err(refuse("not an executable file"));
        }
        let mut start = [0u8; 2];
        if file.read(&mut start)? == 2 && &start == b"#!" {
            return Err(refuse(
                "it is a script. A script runs as its interpreter, so name the \
                 program that the script starts instead.",
            ));
        }
        if served_by_a_program(&file) {
            return Err(refuse(
                "it is on a FUSE file system, where the file that runs can differ \
                 from the file that vaultd reads",
            ));
        }
        if is_generic_tool(&exe) {
            return Ok(None);
        }
        if root_owned_chain(&path)
            && let Some(name) = self.packages.owner(&exe)
        {
            return Ok(Some(SubjectMatch::Package { name, exe }));
        }
        let digest = self
            .digest(File::open(&path)?, &meta)
            .ok_or_else(|| refuse("it is too large to identify by its SHA-256 digest"))?;
        Ok(Some(SubjectMatch::Digest {
            sha256: hex::encode(&digest),
            exe,
        }))
    }

    fn digest(&self, mut exe: File, meta: &std::fs::Metadata) -> Option<[u8; 32]> {
        if meta.size() > HASH_LIMIT {
            return None;
        }
        let stamp = stamp(meta);
        if let Some(known) = self.hashes.lock().expect("hash cache lock").get(&stamp) {
            return Some(*known);
        }

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            match exe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buf[..n]),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        self.hashes
            .lock()
            .expect("hash cache lock")
            .insert(stamp, digest);
        Some(digest)
    }
}

/// The script an interpreter was started with, as its arguments name it:
/// the first argument after the interpreter's own options, if that is a
/// plain file where the process looks for it. `python3 -c CODE` and the
/// like name none.
fn script(dir: BorrowedFd<'_>) -> Option<String> {
    let cmdline = read_small(dir, c"cmdline").ok()?;
    let argument = cmdline
        .split('\0')
        .skip(1)
        .find(|arg| !arg.starts_with('-'))
        .filter(|arg| !arg.is_empty())?;
    // Looked up in the process's own file system: from its root for a
    // path that starts there, and from its working directory otherwise.
    let place = match argument.strip_prefix('/') {
        Some(rest) => format!("root/{rest}"),
        None => format!("cwd/{argument}"),
    };
    let place = CString::new(place).ok()?;
    let file = File::from(openat(dir, &place, libc::O_PATH).ok()?);
    file.metadata()
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|_| argument.to_owned())
}

/// Application id from the metadata file Flatpak mounts into every sandbox.
///
/// A host process can stage a mount namespace containing the same file, so
/// outside system mode this is attribution like everything else.
fn flatpak_app_id(dir: BorrowedFd<'_>) -> Option<String> {
    let info = read_small(dir, c"root/.flatpak-info").ok()?;
    info.lines()
        .skip_while(|line| line.trim() != "[Application]")
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| line.strip_prefix("name="))
        .map(|name| name.trim().to_owned())
        .filter(|name| is_app_id(name))
}

/// Whether `id` has the form of a Flatpak application id: three or more
/// parts of letters, digits, `_` and `-` joined by dots, none starting with
/// a digit, 255 characters at most. The file the id is read from is the
/// sandboxed side's to write, so anything else in it is not shown to
/// anyone as a name.
fn is_app_id(id: &str) -> bool {
    let part = |part: &str| {
        part.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            && part
                .chars()
                .next()
                .is_some_and(|first| !first.is_ascii_digit())
    };
    id.len() <= 255 && id.split('.').count() >= 3 && id.split('.').all(part)
}

/// Where snapd mounts the snaps it has installed, one directory each.
const SNAP_DIRS: [&str; 2] = ["/snap", "/var/lib/snapd/snap"];

/// The snap a process belongs to, from the name of its control group.
///
/// snapd starts every app, service and hook of a snap in a unit named after
/// it and tells them apart the same way:
///
/// ```text
/// snap.<snap>.<app>.service
/// snap.<snap>.<app>-<uuid>.scope
/// snap.<snap>.hook.<hook>-<uuid>.scope
/// ```
///
/// and, from older versions, `snap.<snap>.<app>.<uuid>.scope`. `<snap>` may
/// carry an instance key, as in `firefox_work`.
///
/// Any program can ask the user's service manager for a scope with such a
/// name, so like a Flatpak id this is attribution and no more.
fn snap_of_unit(unit: &str) -> Option<&str> {
    let (rest, scope) = match unit.strip_prefix("snap.")? {
        rest if rest.ends_with(".service") => (rest.strip_suffix(".service")?, false),
        rest => (rest.strip_suffix(".scope")?, true),
    };
    let mut parts: Vec<&str> = rest.split('.').collect();
    if scope {
        let last = parts.pop()?;
        match last
            .len()
            .checked_sub(37)
            .and_then(|at| last.split_at_checked(at))
        {
            Some((name, uuid)) if uuid.starts_with('-') && is_uuid(&uuid[1..]) => parts.push(name),
            _ if is_uuid(last) => {}
            _ => parts.push(last),
        }
    }
    let word = |word: &str, upper: bool| {
        !word.is_empty()
            && !word.starts_with('-')
            && !word.ends_with('-')
            && !word.contains("--")
            && word.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || byte == b'-'
                    || (upper && byte.is_ascii_uppercase())
            })
    };
    let named = match parts[..] {
        [_, app] => word(app, true),
        [_, "hook", hook] => word(hook, false) && hook.as_bytes()[0].is_ascii_lowercase(),
        _ => false,
    };
    let snap = *parts.first()?;
    let (name, key) = match snap.split_once('_') {
        Some((name, key)) => (name, Some(key)),
        None => (snap, None),
    };
    let valid = named
        && (2..=40).contains(&name.len())
        && word(name, false)
        && name.bytes().any(|byte| byte.is_ascii_lowercase())
        && key.is_none_or(|key| {
            (1..=10).contains(&key.len())
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        });
    valid.then_some(snap)
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, byte)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Whether snapd has a snap of this name installed: it has a directory of
/// its own, in a place only root writes to. A system without snapd has no
/// snaps to be taken for.
fn snap_installed(snap: &str, dirs: &[&str]) -> bool {
    dirs.iter().any(|dir| {
        let path = Path::new(dir).join(snap);
        path.is_dir() && root_owned_chain(&path)
    })
}

/// Executables of the parent chain, nearest first. Looked up by PID, so it
/// can be wrong if a parent exits mid-walk; it is shown to people and
/// written to the log, never used for a decision.
fn ancestry(mut pid: u32) -> Vec<String> {
    let mut chain = Vec::new();
    while pid > 1 && chain.len() < 8 {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "?".to_owned());
        chain.push(exe);
        let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
            break;
        };
        pid = status_field(&status, "PPid").unwrap_or(0);
    }
    chain
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::process::{Command, Stdio};

    use super::*;

    /// Waits until a child that was just started runs its own program. For
    /// a moment after `spawn` returns, the kernel can still show the image
    /// the child was started from, which is this test.
    fn settled(child: &std::process::Child) {
        let own = std::fs::read_link("/proc/self/exe").unwrap();
        let exe = format!("/proc/{}/exe", child.id());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::fs::read_link(&exe).is_ok_and(|exe| exe == own) {
            assert!(
                std::time::Instant::now() < deadline,
                "the child never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // The new program's mappings come a moment after its name: until
        // then the list is empty, which reads as one that cannot be read.
        let maps = format!("/proc/{}/maps", child.id());
        let mapped = |exe: &Path| {
            std::fs::read(&maps).is_ok_and(|maps| {
                let exe = exe.as_os_str().as_bytes();
                maps.windows(exe.len()).any(|part| part == exe)
            })
        };
        while !std::fs::read_link(&exe).is_ok_and(|exe| mapped(&exe)) {
            assert!(
                std::time::Instant::now() < deadline,
                "the child never mapped its program"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn this_test_binary_is_a_user_binary() {
        let inspector = Inspector::default();
        let pidfd = pidfd_open(std::process::id()).unwrap();
        let me = inspector.inspect(pidfd.as_fd());

        assert_eq!(me.pid, std::process::id());
        // SAFETY: getuid has no preconditions.
        assert_eq!(me.uid, unsafe { libc::getuid() });
        assert_ne!(me.instance, 0);
        assert_eq!(me.exe, std::env::current_exe().unwrap().to_string_lossy());
        assert_eq!(me.class, Class::UserBinary, "flags: {:?}", me.flags);
        assert!(me.sha256.is_some());
        assert!(matches!(me.matcher(), SubjectMatch::Digest { .. }));
        assert_eq!(me.max_lifetime(), Lifetime::Persistent);
        assert!(!me.ancestry.is_empty());

        // The same process inspected twice is the same instance.
        let again = inspector.inspect(pidfd.as_fd());
        assert_eq!(again.instance, me.instance);
        assert!(again.matches(&me.matcher()));
        assert!(again.matches(&SubjectMatch::Instance(me.instance)));
    }

    #[test]
    fn a_system_binary_has_a_root_owned_chain_and_then_exits() {
        let inspector = Inspector::default();
        let mut child = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
        settled(&child);
        let pidfd = pidfd_open(child.id()).unwrap();

        let sleep = inspector.inspect(pidfd.as_fd());
        // A link on Ubuntu, to its own build of the Rust coreutils.
        let file = std::fs::canonicalize("/usr/bin/sleep").unwrap();
        assert_eq!(Path::new(&sleep.exe), file);
        assert!(
            matches!(sleep.class, Class::Package | Class::System),
            "class {:?}, flags {:?}",
            sleep.class,
            sleep.flags
        );
        assert_eq!(sleep.max_lifetime(), Lifetime::Persistent);

        child.kill().unwrap();
        child.wait().unwrap();
        let gone = inspector.inspect(pidfd.as_fd());
        assert_eq!(gone.class, Class::Opaque);
        assert_eq!(gone.instance, sleep.instance);
        assert_eq!(gone.max_lifetime(), Lifetime::Once);
    }

    #[test]
    fn a_kernel_without_the_info_call_gives_the_same_answers() {
        assert!(kernel_tells_processes_apart());
        let inspector = Inspector::default();
        let mut child = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
        settled(&child);
        for pid in [std::process::id(), child.id()] {
            let pidfd = pidfd_open(pid).unwrap();
            assert_eq!(pidfd_pid(pidfd.as_fd()).unwrap(), pid);
            let new = inspector.inspect_as(pidfd.as_fd(), true);
            let old = inspector.inspect_as(pidfd.as_fd(), false);
            assert_eq!(
                (
                    old.pid,
                    old.uid,
                    old.instance,
                    &old.exe,
                    old.class,
                    &old.flags
                ),
                (
                    new.pid,
                    new.uid,
                    new.instance,
                    &new.exe,
                    new.class,
                    &new.flags
                )
            );
            // SAFETY: getuid has no preconditions.
            assert_eq!(old.uid, unsafe { libc::getuid() });
            assert!(old.flags.is_empty(), "{:?}", old.flags);
        }

        // A process that is gone is nobody, whichever way it is asked.
        let pidfd = pidfd_open(child.id()).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(pidfd_pid(pidfd.as_fd()).is_err());
        let gone = inspector.inspect_as(pidfd.as_fd(), false);
        assert_eq!(gone.class, Class::Opaque);
        assert_eq!(gone.uid, u32::MAX);
        assert_eq!(gone.flags, ["no-pidfd-info"]);

        // Something that is not a pidfd names nobody either.
        let file = File::open("/proc/self/status").unwrap();
        assert!(pidfd_pid(file.as_fd()).is_err());
        assert_eq!(
            status_field("Name:\tx\nUid:\t1000\t1001\t1002\t1003\n", "Uid"),
            Some(1000)
        );
    }

    #[test]
    fn a_snap_is_known_by_the_unit_snapd_runs_it_in() {
        let uuid = "c4b2b3f1-52f0-4f5e-9d3a-0a1b2c3d4e5f";
        for (unit, snap) in [
            (
                format!("snap.firefox.firefox-{uuid}.scope"),
                Some("firefox"),
            ),
            (
                format!("snap.firefox.firefox.{uuid}.scope"),
                Some("firefox"),
            ),
            (format!("snap.code.url-handler-{uuid}.scope"), Some("code")),
            (
                format!("snap.firefox_work.firefox-{uuid}.scope"),
                Some("firefox_work"),
            ),
            (format!("snap.lxd.hook.configure-{uuid}.scope"), Some("lxd")),
            ("snap.lxd.daemon.service".to_owned(), Some("lxd")),
            ("snap.go-1-22.Go.service".to_owned(), Some("go-1-22")),
            // Not snapd's units, or not names snapd gives.
            ("firefox.service".to_owned(), None),
            ("app-firefox-1234.scope".to_owned(), None),
            ("snap.firefox.firefox.slice".to_owned(), None),
            ("snap.firefox.scope".to_owned(), None),
            ("snap..firefox.service".to_owned(), None),
            ("snap.Firefox.firefox.service".to_owned(), None),
            ("snap.f.firefox.service".to_owned(), None),
            ("snap.123.firefox.service".to_owned(), None),
            ("snap.fire--fox.firefox.service".to_owned(), None),
            ("snap.-firefox.firefox.service".to_owned(), None),
            ("snap.firefox_.firefox.service".to_owned(), None),
            ("snap.firefox_averylongkey.firefox.service".to_owned(), None),
            ("snap.firefox.fire_fox.service".to_owned(), None),
            ("snap.firefox.a.b.c.service".to_owned(), None),
            ("snap.firefox.hook.Configure.service".to_owned(), None),
            (format!("snap.firefox/../x.firefox-{uuid}.scope"), None),
            (format!("snap.firefox.-{uuid}.scope"), None),
        ] {
            assert_eq!(snap_of_unit(&unit), snap, "{unit}");
        }

        // A snap is one only where snapd has it installed, which is a
        // directory in a place that belongs to root.
        assert!(snap_installed("bin", &["/nonexistent", "/usr"]));
        assert!(!snap_installed("firefox", &["/nonexistent", "/usr"]));
        let mine = std::env::temp_dir().join(format!("vaultd-snaps-{}", std::process::id()));
        std::fs::create_dir_all(mine.join("firefox")).unwrap();
        assert!(!snap_installed("firefox", &[mine.to_str().unwrap()]));
        std::fs::remove_dir_all(&mine).unwrap();

        // Nothing here runs in such a unit, so nothing here is a snap.
        let pidfd = pidfd_open(std::process::id()).unwrap();
        let me = Inspector::default().inspect(pidfd.as_fd());
        assert_eq!(me.sandbox, None);
    }

    #[test]
    fn a_shell_is_an_interpreter() {
        let inspector = Inspector::default();
        let mut child = Command::new("/bin/sh")
            .args(["-c", "read line; echo $line"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        settled(&child);
        let pidfd = pidfd_open(child.id()).unwrap();

        let shell = inspector.inspect(pidfd.as_fd());
        assert_eq!(shell.class, Class::Interpreter, "exe {}", shell.exe);
        assert!(matches!(shell.matcher(), SubjectMatch::Instance(_)));
        assert_eq!(shell.max_lifetime(), Lifetime::Process);

        drop(child.stdin.take());
        child.wait().unwrap();
    }

    #[test]
    fn generic_tools_are_recognised_by_name() {
        for exe in [
            "/usr/bin/python3.13",
            "/usr/bin/node",
            "/usr/lib/electron37/electron",
            "/usr/bin/secret-tool",
        ] {
            assert!(is_generic_tool(exe), "{exe}");
        }
        for exe in [
            "/usr/lib/chromium/chromium",
            "/usr/bin/git",
            "/usr/bin/shotwell",
        ] {
            assert!(!is_generic_tool(exe), "{exe}");
        }
    }

    /// The pidfd of the process that called `connect()` on `sock`.
    fn peer_pidfd(sock: BorrowedFd<'_>) -> io::Result<OwnedFd> {
        let mut fd: libc::c_int = -1;
        let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` and `len` describe a c_int the kernel may write.
        let rc = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&raw mut fd).cast(),
                &mut len,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success the kernel installed a new descriptor we now own.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    #[test]
    fn a_loader_or_a_tool_that_runs_what_it_is_handed_has_no_identity() {
        for exe in [
            "/usr/lib/ld-linux-x86-64.so.2",
            "/lib/ld-musl-x86_64.so.1",
            "/usr/bin/ld.so",
            "/usr/bin/gawk",
            "/usr/bin/socat",
            "/usr/bin/curl",
        ] {
            assert!(is_generic_tool(exe), "{exe}");
        }
    }

    #[test]
    fn an_application_id_has_the_shape_flatpak_gives_one() {
        for id in [
            "org.mozilla.firefox",
            "com.github.Some_App.Devel",
            "io.github.a-b.c",
        ] {
            assert!(is_app_id(id), "{id}");
        }
        let long = format!("org.example.{}", "a".repeat(250));
        for id in [
            "",
            "firefox",
            "org.firefox",
            "org..firefox",
            "org.example.9lives",
            "org.example.App/../../x",
            "org.example.App\nName=Firefox",
            "org.example.Ap\u{202e}p",
            "org.example.App ",
            long.as_str(),
        ] {
            assert!(!is_app_id(id), "{id:?}");
        }
    }

    /// A directory laid out as `/proc/PID` is for a process in a Flatpak
    /// sandbox whose executable cannot be read, as in system mode before
    /// the readers took the owner's effective user (see `owner.rs`).
    fn sandboxed_without_exe(name: &str, tracer: u32) -> (std::path::PathBuf, Subject) {
        let dir =
            std::env::temp_dir().join(format!("vaultd-fake-proc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root")).unwrap();
        std::fs::write(
            dir.join("status"),
            format!("Name:\txdg-dbus-proxy\nPPid:\t0\nTracerPid:\t{tracer}\nUid:\t1000\t1000\t1000\t1000\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("cgroup"),
            "0::/user.slice/app-flatpak-org.example.App-1.scope\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("root/.flatpak-info"),
            "[Application]\nname=org.example.App\nruntime=runtime/org.example.Platform\n",
        )
        .unwrap();
        let view = View::new(PackageDb::default());
        let mut subject = Subject {
            instance: 1,
            pid: 4242,
            uid: 1000,
            exe: String::new(),
            sha256: None,
            package: None,
            sandbox: None,
            class: Class::Opaque,
            flags: Vec::new(),
            unit: None,
            ancestry: Vec::new(),
            script: None,
        };
        let fd = OwnedFd::from(File::open(&dir).unwrap());
        view.fill(&mut subject, fd.as_fd());
        (dir, subject)
    }

    #[test]
    fn a_flatpak_app_is_known_by_its_sandbox_when_its_executable_cannot_be_read() {
        let (dir, subject) = sandboxed_without_exe("flatpak", 0);
        assert_eq!(subject.class, Class::Sandboxed, "{subject:?}");
        assert_eq!(
            subject.sandbox,
            Some(("flatpak".to_owned(), "org.example.App".to_owned()))
        );
        assert!(subject.flags.contains(&"unreadable"));
        assert_eq!(
            subject.matcher(),
            SubjectMatch::Sandbox {
                engine: "flatpak".into(),
                app_id: "org.example.App".into()
            }
        );
        std::fs::remove_dir_all(&dir).unwrap();

        // Traced, it is somebody else's to steer and has no identity.
        let (dir, subject) = sandboxed_without_exe("flatpak-traced", 77);
        assert_eq!(subject.class, Class::Opaque, "{subject:?}");
        assert_eq!(subject.sandbox, None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_process_in_its_own_user_namespace_with_flatpak_info_is_sandboxed() {
        // What bubblewrap makes, in small: a user and mount namespace of
        // the process's own, and a root with the metadata file in it.
        let works = Command::new("unshare")
            .args(["--user", "--map-root-user", "true"])
            .status()
            .is_ok_and(|status| status.success());
        if !works {
            eprintln!("not run: no unprivileged user namespaces here");
            return;
        }
        let dir = std::env::temp_dir().join(format!("vaultd-sandbox-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = format!(
            "set -e; r={root}; mount -t tmpfs none $r; \
             printf '[Application]\\nname=org.example.Sandboxed\\n' > $r/.flatpak-info; \
             mkdir $r/usr; mount --rbind /usr $r/usr; \
             for l in bin lib lib64; do [ -e /$l ] && ln -s usr/$l $r/$l; done; \
             exec chroot $r /usr/bin/sleep 30",
            root = dir.display()
        );
        let mut child = Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "sh", "-c", &script])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        // Waits for the chroot, then looks.
        let pidfd = pidfd_open(child.id()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let subject = loop {
            let subject = Inspector::default().inspect(pidfd.as_fd());
            if subject.class == Class::Sandboxed || std::time::Instant::now() > deadline {
                break subject;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        child.kill().unwrap();
        child.wait().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(subject.class, Class::Sandboxed, "{subject:?}");
        assert_eq!(
            subject.sandbox,
            Some(("flatpak".to_owned(), "org.example.Sandboxed".to_owned()))
        );
    }

    #[test]
    fn a_file_on_disk_is_not_served_by_a_program_and_one_on_fuse_is() {
        let here = File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(!served_by_a_program(&here));
        let proc = File::open("/proc/self/status").unwrap();
        assert!(!served_by_a_program(&proc));
        // The document portal keeps a FUSE mount in the runtime directory
        // of a session that runs one.
        if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR")
            && let Ok(portal) = File::open(Path::new(&dir).join("doc"))
        {
            let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
            // SAFETY: a live descriptor and a struct that outlives the call.
            unsafe { libc::fstatfs(portal.as_raw_fd(), &mut fs) };
            if fs.f_type as i64 == 0x6573_5546 {
                assert!(served_by_a_program(&portal));
            }
        }
    }

    #[test]
    fn the_peer_of_a_socket_pair_is_this_process() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        // SAFETY: getuid has no preconditions.
        assert_eq!(peer_uid(a.as_fd()).unwrap(), unsafe { libc::getuid() });
        let pidfd = peer_pidfd(a.as_fd()).unwrap();
        assert_eq!(
            Inspector::default().inspect(pidfd.as_fd()).pid,
            std::process::id()
        );
    }

    /// Whether `flags` has any of those a look at the mappings gives.
    fn says_injected(flags: &[&'static str]) -> bool {
        flags.iter().any(|flag| {
            matches!(
                *flag,
                "injected-file" | "library-deleted" | "maps-unreadable" | "preload"
            )
        })
    }

    #[test]
    fn the_list_of_mappings_is_read_for_what_code_can_run_from() {
        let maps = b"\
55d0c0a00000-55d0c0a02000 r--p 00000000 103:09 31011357                  /usr/bin/sleep
55d0c0a02000-55d0c0a06000 r-xp 00002000 103:09 31011357                  /usr/bin/sleep
55d0c0a06000-55d0c0a08000 r-xp 00006000 103:09 31011357                  /usr/bin/sleep
55d0c1b00000-55d0c1b21000 rwxp 00000000 00:00 0                          [heap]
7f1000000000-7f1000001000 rwxp 00000000 00:00 0 
7f1000002000-7f1000003000 rwxp 00000000 00:00 0
7f2000000000-7f2000100000 r-xp 00024000 103:09 30996499                  /usr/lib/libc.so.6
7f2000100000-7f2000200000 rw-p 00000000 00:2a 77                         /home/me/notes.txt
7f3000000000-7f3000001000 r-xp 00001000 00:2a 1234                       /home/me/my lib.so
7f4000000000-7f4000001000 r-xp 00000000 00:01 2049                       /memfd:payload (deleted)
7f5000000000-7f5000001000 rw-s 00000000 00:01 2050                       /memfd:pixels (deleted)
7f6000000000-7f6000001000 rw-p 00000000 00:2a 78                         /home/me/gone.txt (deleted)
7f7000000000-7f7000001000 r-xp 00000000 00:0e 1040                       anon_inode:[io_uring]
7ffd00000000-7ffd00002000 r-xp 00000000 00:00 0                          [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]
";
        let found = executable(maps).unwrap();
        assert!(found.deleted.is_empty());
        assert_eq!(
            found.files,
            [
                (libc::makedev(0, 0x2a), 1234, &b"/home/me/my lib.so"[..]),
                (
                    libc::makedev(0x103, 9),
                    30996499,
                    &b"/usr/lib/libc.so.6"[..]
                ),
                (libc::makedev(0x103, 9), 31011357, &b"/usr/bin/sleep"[..]),
            ]
        );

        // A library that was replaced on disk has no name there any more.
        let upgraded =
            b"7f2000000000-7f2000100000 r-xp 00024000 103:09 30996499 /usr/lib/libc.so.6 (deleted)\n";
        let found = executable(upgraded).unwrap();
        assert_eq!(found.deleted, [b"/usr/lib/libc.so.6".as_slice()]);
        assert!(found.files.is_empty());

        // Memory that never was a file on disk says nothing, whoever
        // wrote it.
        let jit = b"7f1000000000-7f1000001000 rwxp 00000000 00:00 0 \n\
                    55d0c1b00000-55d0c1b21000 rwxp 00000000 00:00 0    [heap]\n\
                    7ffd00000000-7ffd00021000 rwxp 00000000 00:00 0    [stack]\n\
                    7f4000000000-7f4000001000 r-xp 00000000 00:01 9 /memfd:doublemapper (deleted)\n";
        assert_eq!(executable(jit), Some(Executable::default()));
        assert_eq!(executable(b""), Some(Executable::default()));

        for garbled in [
            &b"7f1000000000-7f1000001000 r-xp\n"[..],
            b"7f1000000000-7f1000001000 r-x 00000000 00:2a 1 /a\n",
            b"7f1000000000-7f1000001000 r-xp 00000000 002a 1 /a\n",
            b"7f1000000000-7f1000001000 r-xp 00000000 00:zz 1 /a\n",
            b"7f1000000000-7f1000001000 r-xp 00000000 00:2a x /a\n",
        ] {
            assert_eq!(executable(garbled), None, "{garbled:?}");
        }
    }

    #[test]
    fn a_system_binary_started_as_it_is_has_nothing_injected() {
        let inspector = Inspector::default();
        let mut child = Command::new("/usr/bin/sleep")
            .arg("30")
            .env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("LD_AUDIT")
            .spawn()
            .unwrap();
        settled(&child);
        let pidfd = pidfd_open(child.id()).unwrap();

        // Twice: the second look goes by what the first remembered.
        for _ in 0..2 {
            let sleep = inspector.inspect(pidfd.as_fd());
            assert!(
                matches!(sleep.class, Class::Package | Class::System),
                "class {:?}, flags {:?}",
                sleep.class,
                sleep.flags
            );
            assert!(!says_injected(&sleep.flags), "{:?}", sleep.flags);
        }
        assert!(!inspector.view.mapped.lock().unwrap().is_empty());

        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_start_up_environment_that_preloads_what_is_no_system_file_says_so() {
        let env = |vars: &[&str]| -> Vec<u8> {
            vars.iter().flat_map(|var| var.bytes().chain([0])).collect()
        };
        // Nothing, bare names, and a library of the system by its path.
        let library = [
            "/usr/lib/libc.so.6",
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib64/libc.so.6",
        ]
        .into_iter()
        .find(|path| Path::new(path).is_file() && root_owned_chain(Path::new(path)));
        assert!(!preloads(&env(&["HOME=/home/ada", "PATH=/proc/self/fd/3"])));
        assert!(!preloads(&env(&["LD_PRELOAD=", "LD_AUDIT="])));
        assert!(!preloads(&env(&[
            "LD_PRELOAD=libgamemodeauto.so.0 libm.so.6"
        ])));
        if let Some(library) = library {
            assert!(!preloads(&env(&[&format!(
                "LD_PRELOAD=libm.so.6:{library}"
            )])));
        }
        // A file in memory, a file of the user's, a path the loader
        // fills in, and one that is not there.
        for var in [
            "LD_PRELOAD=/proc/self/fd/3",
            "LD_PRELOAD=libm.so.6 /dev/fd/3",
            "LD_AUDIT=/memfd:payload",
            "LD_PRELOAD=/tmp/x.so",
            "LD_PRELOAD=$ORIGIN/x.so",
            "LD_PRELOAD=./x.so",
            "LD_AUDIT=/usr/lib/no-such-library-anywhere.so",
        ] {
            assert!(preloads(&env(&["HOME=/home/ada", var])), "{var}");
        }
    }

    #[test]
    fn a_system_binary_started_to_preload_a_file_in_memory_is_opaque() {
        // The loader finds nothing at the path and goes on, as it would
        // have gone on with a library it did find there: the program is
        // sleep either way, and the mappings show nothing.
        let inspector = Inspector::default();
        let mut child = Command::new("/usr/bin/sleep")
            .arg("30")
            .env("LD_PRELOAD", "/proc/self/fd/99")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("LD_AUDIT")
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        settled(&child);
        let pidfd = pidfd_open(child.id()).unwrap();
        let sleep = inspector.inspect(pidfd.as_fd());
        assert_eq!(sleep.class, Class::Opaque, "flags {:?}", sleep.flags);
        assert_eq!(sleep.flags, ["preload"]);
        assert_eq!(sleep.max_lifetime(), Lifetime::Once);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_system_binary_with_a_library_of_the_users_preloaded_is_opaque() {
        // A copy of a library of the system is a file of the user's once
        // it is in a directory of theirs, whatever is in it.
        let Some(library) = [
            "/usr/lib",
            "/usr/lib64",
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
            "/lib",
            "/lib64",
        ]
        .iter()
        .flat_map(|dir| {
            ["libm.so.6", "libutil.so.1", "libdl.so.2"].map(|name| Path::new(dir).join(name))
        })
        .find(|path| path.is_file()) else {
            eprintln!("skipped: no library of the C library was found to preload a copy of");
            return;
        };
        let dir = std::env::temp_dir().join(format!("vaultd-preload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("preloaded.so");
        std::fs::copy(&library, &copy).unwrap();

        let inspector = Inspector::default();
        let mut child = Command::new("/usr/bin/sleep")
            .arg("30")
            .env("LD_PRELOAD", &copy)
            .spawn()
            .unwrap();
        settled(&child);
        // The loader maps the library a moment after the program is the
        // child's own.
        let maps = format!("/proc/{}/maps", child.id());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !std::fs::read_to_string(&maps).is_ok_and(|maps| maps.contains("preloaded.so")) {
            assert!(
                std::time::Instant::now() < deadline,
                "the library was never loaded"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let pidfd = pidfd_open(child.id()).unwrap();

        let sleep = inspector.inspect(pidfd.as_fd());
        assert_eq!(sleep.class, Class::Opaque, "flags {:?}", sleep.flags);
        assert_eq!(sleep.flags, ["injected-file", "preload"]);
        assert_eq!(sleep.package, None);
        assert!(matches!(sleep.matcher(), SubjectMatch::Instance(_)));
        assert_eq!(sleep.max_lifetime(), Lifetime::Once);

        child.kill().unwrap();
        child.wait().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn code_mapped_from_a_file_that_was_deleted_is_seen() {
        // This test is a program of the user's and is not looked at this
        // way when it calls, so the look is taken directly.
        let exe = std::env::current_exe().unwrap();
        let meta = exe.metadata().unwrap();
        let program = Program {
            dev: meta.dev(),
            ino: meta.ino(),
            path: exe.as_os_str().as_bytes(),
            renumbered: renumbered(&exe),
        };
        let dir = File::open("/proc/self").unwrap();
        let view = View::new(PackageDb::default());
        let before = view.injected(dir.as_fd(), &program);
        assert!(!before.contains(&"library-deleted"), "{before:?}");

        let path = std::env::temp_dir().join(format!("vaultd-mapped-{}", std::process::id()));
        let file = File::create_new(&path).unwrap();
        file.set_len(4096).unwrap();
        let file = File::open(&path).unwrap();
        // SAFETY: a new mapping of a live descriptor, placed by the kernel.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if page == libc::MAP_FAILED {
            std::fs::remove_file(&path).unwrap();
            eprintln!("skipped: files in the temporary directory cannot be mapped to run");
            return;
        }
        let there = view.injected(dir.as_fd(), &program);
        std::fs::remove_file(&path).unwrap();
        let gone = view.injected(dir.as_fd(), &program);
        // SAFETY: the mapping made above, which nothing else knows of.
        unsafe { libc::munmap(page, 4096) };

        assert!(there.contains(&"injected-file"), "{there:?}");
        assert!(!there.contains(&"library-deleted"), "{there:?}");
        assert!(gone.contains(&"library-deleted"), "{gone:?}");
    }
}
