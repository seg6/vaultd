//! Working out which program is on the other end of a socket.
//!
//! Everything starts from a pidfd, never a PID, so the answer always
//! describes the process that connected. What is learned about it is
//! attribution, not authentication: a program that injects into or scripts
//! the named executable looks exactly like it.

use std::collections::HashMap;
use std::ffi::{CStr, OsStr};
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
        .ok_or_else(|| io::Error::other("the descriptor names no process this one can see"))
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
    const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
    // SAFETY: a zeroed statfs is a valid one to have filled in.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor and a struct that outlives the call.
    unsafe { libc::fstatfs(file.as_raw_fd(), &mut fs) == 0 && fs.f_type as i64 == FUSE_SUPER_MAGIC }
}

/// The file a process runs, by device and inode. An `exec` changes it
/// and nothing else does.
pub fn program(pidfd: BorrowedFd<'_>) -> Option<(u64, u64)> {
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
            "not a plain file",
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
    own_user_ns: Option<String>,
}

impl View {
    fn new(packages: PackageDb) -> Self {
        View {
            packages,
            hashes: Mutex::new(HashMap::new()),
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

        match readlinkat(dir, c"exe") {
            Ok(path) => subject.exe = path,
            Err(_) => {
                // Non-dumpable processes hide their executable from peers.
                subject.flags.push("unreadable");
                return;
            }
        }
        if let Some(path) = subject.exe.strip_suffix(" (deleted)") {
            subject.exe = path.to_owned();
            subject.flags.push("exe-deleted");
        }

        subject.sandbox = flatpak_app_id(dir)
            .map(|id| ("flatpak".to_owned(), id))
            .or_else(|| {
                let snap = snap_of_unit(subject.unit.as_deref()?)?;
                snap_installed(snap, &SNAP_DIRS).then(|| ("snap".to_owned(), snap.to_owned()))
            });

        // A process in its own user namespace holds the capabilities needed
        // to repoint its exe link, so the link proves nothing there.
        let user_ns = readlinkat(dir, c"ns/user").ok();
        if user_ns.is_none() || user_ns != self.own_user_ns {
            subject.flags.push("foreign-userns");
        }

        let mut trusted_path = false;
        if let Ok(exe) = openat(dir, c"exe", libc::O_RDONLY).map(File::from)
            && let Ok(meta) = exe.metadata()
        {
            if served_by_a_program(&exe) {
                subject.flags.push("fuse");
            }
            subject.sha256 = self.digest(exe, &meta);
            // The link is a path in the peer's mount namespace. It only
            // means something if it names the same file in ours.
            let path = Path::new(OsStr::from_bytes(subject.exe.as_bytes()));
            match path.metadata() {
                Ok(ours) if ours.dev() == meta.dev() && ours.ino() == meta.ino() => {
                    trusted_path = root_owned_chain(path);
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
        } else if trusted_path {
            subject.package = self.packages.owner(&subject.exe);
            subject.class = match subject.package {
                Some(_) => Class::Package,
                None => Class::System,
            };
        } else {
            subject.class = Class::UserBinary;
        }
    }

    fn matcher_for(&self, path: &Path) -> io::Result<Option<SubjectMatch>> {
        let refuse = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, why.to_owned());
        // A process shows the file it runs, not the link that led to it.
        let path = path.canonicalize()?;
        let exe = path
            .to_str()
            .ok_or_else(|| refuse("its path is not valid UTF-8"))?
            .to_owned();
        let mut file = File::open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            return Err(refuse("it is not an executable file"));
        }
        let mut start = [0u8; 2];
        if file.read(&mut start)? == 2 && &start == b"#!" {
            return Err(refuse(
                "it is a script, and the process that runs it is its interpreter; \
                 name the program the script starts",
            ));
        }
        if served_by_a_program(&file) {
            return Err(refuse(
                "it is on a file system that a program serves (FUSE), where a file can \
                 be one thing when it is run and another when it is looked at",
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
            .ok_or_else(|| refuse("it is too large to be told apart by its contents"))?;
        Ok(Some(SubjectMatch::Digest {
            sha256: hex::encode(&digest),
            exe,
        }))
    }

    fn digest(&self, mut exe: File, meta: &std::fs::Metadata) -> Option<[u8; 32]> {
        if meta.size() > HASH_LIMIT {
            return None;
        }
        let stamp = (
            meta.dev(),
            meta.ino(),
            meta.size(),
            meta.mtime_nsec() + meta.mtime() * 1_000_000_000,
            meta.ctime_nsec() + meta.ctime() * 1_000_000_000,
        );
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
}
