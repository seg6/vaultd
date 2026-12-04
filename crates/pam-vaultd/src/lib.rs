//! `pam_vaultd.so`: opens the vaultd store with the password a user logs in
//! with, and keeps the store's password in step when that one is changed.
//!
//! The module runs inside whatever is logging the user in, often as root, so
//! it does as little there as it can. It never talks to the core itself. It
//! starts `vaultctl` as the user, with nothing but the password on its
//! standard input, waits a bounded time and tells PAM to carry on whatever
//! came of it. A login is never failed and never held up for long by this
//! module.
//!
//! In a PAM service file:
//!
//! ```text
//! -auth      optional  pam_vaultd.so
//! -session   optional  pam_vaultd.so
//! -password  optional  pam_vaultd.so
//! ```
//!
//! `auth` remembers the password. If the user's core can already be reached
//! (unlocking a screen), the store is opened right there; at a first login
//! it cannot be yet, and `session` opens it once the user's runtime
//! directory exists. `password` runs after the module that changes the
//! login password.
//!
//! Arguments: `helper=PATH` (default `/usr/bin/vaultctl`), `socket=PATH`,
//! `timeout=SECONDS` (default 5), `debug`. Without `socket=` the core is
//! looked for at `/run/vaultd/<uid>.sock` when the system keeps the user's
//! store, and at `<runtime dir>/vaultd/core.sock` when it does not.
//!
//! The release profile aborts on a panic, and an abort here would take the
//! login manager with it. So this file is written not to panic: no
//! unwrapping, no indexing, no arithmetic that can overflow.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};

/// Opaque to modules.
#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

const PAM_SUCCESS: c_int = 0;
const PAM_IGNORE: c_int = 25;
const PAM_AUTHTOK: c_int = 6;
const PAM_OLDAUTHTOK: c_int = 7;
const PAM_UPDATE_AUTHTOK: c_int = 0x2000;

type Cleanup = unsafe extern "C" fn(*mut PamHandle, *mut c_void, c_int);

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_item(pamh: *const PamHandle, item: c_int, value: *mut *const c_void) -> c_int;
    fn pam_get_user(pamh: *mut PamHandle, user: *mut *const c_char, prompt: *const c_char)
    -> c_int;
    fn pam_set_data(
        pamh: *mut PamHandle,
        name: *const c_char,
        data: *mut c_void,
        cleanup: Option<Cleanup>,
    ) -> c_int;
    fn pam_get_data(pamh: *const PamHandle, name: *const c_char, data: *mut *const c_void)
    -> c_int;
    fn pam_getenv(pamh: *mut PamHandle, name: *const c_char) -> *const c_char;
    fn pam_syslog(pamh: *const PamHandle, priority: c_int, format: *const c_char, ...);
}

/// Where the password waits between `auth` and `session`.
const STASH: &CStr = c"pam_vaultd_authtok";
const DEFAULT_HELPER: &str = "/usr/bin/vaultctl";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `session` waits for the user's service manager to open the
/// core's socket, out of the same budget.
const SOCKET_WAIT: Duration = Duration::from_secs(2);
/// PAM's own limit on a response.
const MAX_PASSWORD: usize = 512;

struct Options {
    helper: PathBuf,
    socket: Option<PathBuf>,
    timeout: Duration,
    debug: bool,
}

impl Options {
    /// # Safety
    /// `argv` holds `argc` C strings, as PAM passes them.
    unsafe fn parse(argc: c_int, argv: *const *const c_char) -> Options {
        let mut options = Options {
            helper: PathBuf::from(DEFAULT_HELPER),
            socket: None,
            timeout: DEFAULT_TIMEOUT,
            debug: false,
        };
        if argv.is_null() {
            return options;
        }
        for i in 0..usize::try_from(argc).unwrap_or(0) {
            // SAFETY: within the argument vector, per the contract above.
            let arg = unsafe { *argv.add(i) };
            if arg.is_null() {
                continue;
            }
            // SAFETY: a C string from PAM's configuration.
            let Ok(arg) = unsafe { CStr::from_ptr(arg) }.to_str() else {
                continue;
            };
            if arg == "debug" {
                options.debug = true;
            } else if let Some(path) = arg.strip_prefix("helper=") {
                options.helper = PathBuf::from(path);
            } else if let Some(path) = arg.strip_prefix("socket=") {
                options.socket = Some(PathBuf::from(path));
            } else if let Some(seconds) = arg.strip_prefix("timeout=")
                && let Ok(seconds) = seconds.parse::<u64>()
            {
                options.timeout = Duration::from_secs(seconds.clamp(1, 30));
            }
        }
        options
    }
}

fn log(pamh: *const PamHandle, options: &Options, message: &str) {
    if !options.debug {
        return;
    }
    if let Ok(message) = CString::new(message) {
        // SAFETY: a constant format with one string argument.
        unsafe { pam_syslog(pamh, libc::LOG_DEBUG, c"%s".as_ptr(), message.as_ptr()) };
    }
}

struct User {
    uid: libc::uid_t,
    gid: libc::gid_t,
}

/// The account PAM is working on.
fn user(pamh: *mut PamHandle) -> Option<User> {
    let mut name: *const c_char = ptr::null();
    // SAFETY: PAM fills in a pointer it owns.
    if unsafe { pam_get_user(pamh, &mut name, ptr::null()) } != PAM_SUCCESS || name.is_null() {
        return None;
    }
    let mut buffer = vec![0 as c_char; 16 * 1024];
    // SAFETY: zeroed is a valid passwd; getpwnam_r fills it in.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = ptr::null_mut();
    // SAFETY: the buffer outlives the call and its length is passed.
    let rc = unsafe {
        libc::getpwnam_r(
            name,
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() {
        return None;
    }
    Some(User {
        uid: entry.pw_uid,
        gid: entry.pw_gid,
    })
}

/// What a fuzzer can reach of the module without a login going on: how it
/// reads the arguments on its line of the PAM configuration, and how it
/// lays out the passwords for the helper. Built only for the targets in
/// `fuzz/`.
#[cfg(fuzzing)]
pub mod fuzzing {
    use std::ffi::CString;

    use super::*;

    /// `data` cut at every NUL: two passwords, then the arguments.
    pub fn input(data: &[u8]) {
        let mut parts = data.split(|byte| *byte == 0);
        let first = Password(parts.next().unwrap_or_default().to_vec());
        let second = Password(parts.next().unwrap_or_default().to_vec());
        let args: Vec<CString> = parts.filter_map(|part| CString::new(part).ok()).collect();
        let argv: Vec<*const c_char> = args.iter().map(|arg| arg.as_ptr()).collect();
        // SAFETY: as many C strings as the count says, alive for the call.
        let options = unsafe { Options::parse(argv.len() as c_int, argv.as_ptr()) };
        assert!((1..=30).contains(&options.timeout.as_secs()));

        let len = first.0.len() + second.0.len() + 2;
        let input = lines(&[&first, &second]);
        assert_eq!(input.0.len(), len);
        // Never grown, so never moved with a copy left behind.
        assert_eq!(input.0.capacity(), len);
        assert!(input.0.iter().filter(|byte| **byte == b'\n').count() >= 2);
    }
}

/// A copy of one of PAM's password items, wiped when dropped.
struct Password(Vec<u8>);

impl Drop for Password {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The passwords one to a line, as the helper reads them. Sized before
/// anything is copied: a buffer that grew would leave what it held behind
/// in memory this module can no longer wipe.
fn lines(passwords: &[&Password]) -> Password {
    let len = passwords.iter().fold(0usize, |len, password| {
        len.saturating_add(password.0.len()).saturating_add(1)
    });
    let mut input = Password(Vec::with_capacity(len));
    for password in passwords {
        input.0.extend_from_slice(&password.0);
        input.0.push(b'\n');
    }
    input
}

fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: a valid, exclusive reference. Volatile so the write is
        // not optimised away before the buffer is freed.
        unsafe { ptr::write_volatile(byte, 0) };
    }
}

fn password_item(pamh: *const PamHandle, item: c_int) -> Option<Password> {
    let mut value: *const c_void = ptr::null();
    // SAFETY: PAM fills in a pointer it owns.
    if unsafe { pam_get_item(pamh, item, &mut value) } != PAM_SUCCESS || value.is_null() {
        return None;
    }
    // SAFETY: password items are C strings.
    let bytes = unsafe { CStr::from_ptr(value.cast::<c_char>()) }.to_bytes();
    // A line break would end the password early on the helper's input.
    if bytes.is_empty() || bytes.len() > MAX_PASSWORD || bytes.contains(&b'\n') {
        return None;
    }
    Some(Password(bytes.to_vec()))
}

/// Frees what `stash` put away.
///
/// # Safety
///
/// PAM calls this with the pointer `stash` handed to `pam_set_data`, or
/// with null.
unsafe extern "C" fn forget(_pamh: *mut PamHandle, data: *mut c_void, _status: c_int) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` is the C string `stash` allocated with malloc.
    unsafe {
        let len = libc::strlen(data.cast::<c_char>());
        wipe(std::slice::from_raw_parts_mut(data.cast::<u8>(), len));
        libc::free(data);
    }
}

fn stash(pamh: *mut PamHandle, password: &Password) {
    let Some(size) = password.0.len().checked_add(1) else {
        return;
    };
    // SAFETY: malloc'd, filled within its size and handed to PAM, which
    // calls `forget` when the data is replaced or the transaction ends.
    unsafe {
        let copy = libc::malloc(size).cast::<u8>();
        if copy.is_null() {
            return;
        }
        ptr::copy_nonoverlapping(password.0.as_ptr(), copy, password.0.len());
        *copy.add(password.0.len()) = 0;
        if pam_set_data(pamh, STASH.as_ptr(), copy.cast(), Some(forget)) != PAM_SUCCESS {
            forget(pamh, copy.cast(), 0);
        }
    }
}

fn stashed(pamh: *mut PamHandle) -> Option<Password> {
    let mut data: *const c_void = ptr::null();
    // SAFETY: PAM fills in the pointer `stash` gave it.
    if unsafe { pam_get_data(pamh, STASH.as_ptr(), &mut data) } != PAM_SUCCESS || data.is_null() {
        return None;
    }
    // SAFETY: the C string `stash` made.
    let bytes = unsafe { CStr::from_ptr(data.cast::<c_char>()) }.to_bytes();
    let password = Password(bytes.to_vec());
    // Replacing the data runs `forget` on the old copy.
    // SAFETY: a null replacement with no cleanup.
    unsafe { pam_set_data(pamh, STASH.as_ptr(), ptr::null_mut(), None) };
    Some(password)
}

/// Where the system keeps a user's store and where its core for them
/// listens, when root has set that up. Both are in directories only root
/// writes to.
fn system_places(uid: libc::uid_t) -> (PathBuf, PathBuf) {
    (
        PathBuf::from(format!("/var/lib/vaultd/{uid}")),
        PathBuf::from(format!("/run/vaultd/{uid}.sock")),
    )
}

/// The socket to go by: the system's if the system keeps the store, and
/// the one in the user's runtime directory if it does not.
///
/// The password goes to whatever answers there. A runtime directory is
/// the user's own, and any program of theirs can listen in it. So once
/// there is a store with the system, or a socket of the system's, the
/// other place is not looked at: not when the system's core is stopped
/// either, which is why the store's directory counts by itself.
fn choose(store: &Path, system: PathBuf, runtime: &Path) -> PathBuf {
    use std::os::unix::fs::FileTypeExt;
    let kept = std::fs::symlink_metadata(store).is_ok_and(|meta| meta.is_dir())
        || std::fs::symlink_metadata(&system).is_ok_and(|meta| meta.file_type().is_socket());
    if kept {
        system
    } else {
        runtime.join("vaultd").join("core.sock")
    }
}

/// The core's socket for this user.
fn socket(pamh: *mut PamHandle, options: &Options, user: &User) -> PathBuf {
    if let Some(path) = &options.socket {
        return path.clone();
    }
    // pam_systemd puts the runtime directory in PAM's environment.
    // SAFETY: PAM returns a pointer into its own environment, or null.
    let runtime = unsafe { pam_getenv(pamh, c"XDG_RUNTIME_DIR".as_ptr()) };
    let runtime = if runtime.is_null() {
        PathBuf::from(format!("/run/user/{}", user.uid))
    } else {
        // SAFETY: a C string owned by PAM.
        let bytes = unsafe { CStr::from_ptr(runtime) }.to_bytes();
        PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
    };
    let (store, system) = system_places(user.uid);
    choose(&store, system, &runtime)
}

/// Runs the helper as the user with `input` on its standard input and
/// waits until `deadline` at the latest. True when it exited with success.
fn run_helper(
    options: &Options,
    user: &User,
    socket: &Path,
    arguments: &[&CStr],
    input: &[u8],
    deadline: Instant,
) -> bool {
    let (Ok(helper), Ok(socket)) = (
        CString::new(options.helper.as_os_str().as_bytes()),
        CString::new(socket.as_os_str().as_bytes()),
    ) else {
        return false;
    };
    // Everything the child needs is made before the fork: between fork and
    // exec it may only make system calls.
    let mut argv: Vec<*const c_char> = vec![
        helper.as_ptr(),
        c"--socket".as_ptr(),
        socket.as_ptr(),
        c"--password-fd".as_ptr(),
        c"0".as_ptr(),
    ];
    argv.extend(arguments.iter().map(|argument| argument.as_ptr()));
    argv.push(ptr::null());
    let envp: [*const c_char; 2] = [c"LANG=C".as_ptr(), ptr::null()];

    let mut pipe = [-1 as c_int; 2];
    // SAFETY: pipe2 fills in two descriptors.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return false;
    }
    // SAFETY: opening a constant path.
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    // A program that closed its standard descriptors gets them back from
    // the calls above, and the child would then be moving a descriptor
    // onto itself, which leaves it marked to close on exec.
    let [read_end, write_end, null] = [pipe[0], pipe[1], null].map(clear_of_standard);
    if read_end < 0 || write_end < 0 || null < 0 {
        // SAFETY: descriptors this function opened, where they are any.
        unsafe {
            for fd in [read_end, write_end, null] {
                if fd >= 0 {
                    libc::close(fd);
                }
            }
        }
        return false;
    }
    // The write below must return whatever the child does. The flag is on
    // the writing end alone, which is an open file of its own.
    // SAFETY: a descriptor this function opened.
    unsafe { libc::fcntl(write_end, libc::F_SETFL, libc::O_NONBLOCK) };

    // The program that loaded this module may collect or ignore children
    // itself. For the life of this one it must do neither, or how the
    // helper ended is lost. This is for the whole process, as it is in
    // pam_unix: a child of the program's own that ends meanwhile is not
    // reported to its handler, and two threads in here at once could each
    // put back what the other set. PAM is not called that way.
    // SAFETY: a zeroed sigaction is a valid one.
    let mut default: libc::sigaction = unsafe { std::mem::zeroed() };
    default.sa_sigaction = libc::SIG_DFL;
    // SAFETY: as above.
    let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are to the structs above, which outlive the
    // call.
    let restored = unsafe { libc::sigaction(libc::SIGCHLD, &default, &mut previous) } == 0;

    // SAFETY: the child gets a copy of this thread alone. Everything it
    // needs was allocated above, and all it does before exec or _exit is
    // make system calls.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: system calls on descriptors and pointers made before the
        // fork; every path ends in exec or _exit.
        unsafe {
            if libc::dup2(read_end, 0) < 0 || libc::dup2(null, 1) < 0 || libc::dup2(null, 2) < 0 {
                libc::_exit(126);
            }
            // Become the user for good, groups first while that is still
            // allowed. Skipped when the module already runs as the user.
            if libc::geteuid() == 0
                && (libc::setgroups(0, ptr::null()) != 0
                    || libc::setgid(user.gid) != 0
                    || libc::setuid(user.uid) != 0)
            {
                libc::_exit(126);
            }
            if libc::getuid() != user.uid || libc::geteuid() != user.uid {
                libc::_exit(126);
            }
            // Nothing of the login program's is passed on, or nothing is
            // started.
            if libc::syscall(libc::SYS_close_range, 3 as c_uint, c_uint::MAX, 0 as c_uint) != 0 {
                libc::_exit(126);
            }
            libc::execve(helper.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }

    let mut succeeded = false;
    if child > 0 {
        // The reading end is still open here, so a child that is already
        // gone means an unread pipe and not a signal that ends the login
        // program. The passwords are far shorter than a pipe holds, and
        // the writing end does not wait.
        // SAFETY: `input` is valid for its length.
        unsafe { libc::write(write_end, input.as_ptr().cast(), input.len()) };
    }
    // SAFETY: descriptors this function opened.
    unsafe {
        libc::close(write_end);
        libc::close(read_end);
        libc::close(null);
    }
    if child > 0 {
        // A handle on the child that cannot come to mean another process,
        // should something else in this program collect it first.
        // SAFETY: a system call with integer arguments.
        let handle = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0 as c_uint) } as c_int;
        let mut status: c_int = 0;
        loop {
            // SAFETY: waiting on the child started above.
            let done = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            if done == child {
                succeeded = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
                break;
            }
            if done < 0 {
                // Collected by someone else: how it ended is not known.
                break;
            }
            if Instant::now() >= deadline {
                // SAFETY: the handle is this function's, and with it the
                // signal reaches the child or nobody. Without one the
                // child was not collected a moment ago and is still ours.
                unsafe {
                    if handle >= 0 {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            handle,
                            libc::SIGKILL,
                            ptr::null::<c_void>(),
                            0 as c_uint,
                        );
                    } else {
                        libc::kill(child, libc::SIGKILL);
                    }
                    // Until it is collected, or is no longer there to be.
                    while libc::waitpid(child, &mut status, 0) < 0
                        && *libc::__errno_location() == libc::EINTR
                    {}
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if handle >= 0 {
            // SAFETY: the handle opened above.
            unsafe { libc::close(handle) };
        }
    }
    if restored {
        // SAFETY: putting back what was there.
        unsafe { libc::sigaction(libc::SIGCHLD, &previous, ptr::null_mut()) };
    }
    succeeded
}

/// A descriptor that is not 0, 1 or 2: the one given, or a copy of it
/// higher up with the one given closed. Negative when there is none.
fn clear_of_standard(fd: c_int) -> c_int {
    if !(0..3).contains(&fd) {
        return fd;
    }
    // SAFETY: a descriptor the caller just opened, copied and closed.
    unsafe {
        let copy = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3 as c_int);
        libc::close(fd);
        copy
    }
}

/// Opens the store with `password` if it is locked.
fn unlock(
    pamh: *mut PamHandle,
    options: &Options,
    user: &User,
    socket: &Path,
    password: &Password,
    deadline: Instant,
) {
    let input = lines(&[password]);
    let done = run_helper(
        options,
        user,
        socket,
        &[c"unlock", c"--if-locked"],
        &input.0,
        deadline,
    );
    log(
        pamh,
        options,
        if done {
            "store unlocked"
        } else {
            "could not unlock the store, vaultd will prompt on first use"
        },
    );
}

/// Runs `body`, and tells PAM to carry on whatever happens in it.
fn carry_on(body: impl FnOnce()) -> c_int {
    body();
    PAM_IGNORE
}

/// # Safety
/// Called by PAM with a valid handle and argument vector.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    carry_on(|| {
        // SAFETY: PAM's argument vector.
        let options = unsafe { Options::parse(argc, argv) };
        let (Some(user), Some(password)) = (user(pamh), password_item(pamh, PAM_AUTHTOK)) else {
            // No password was typed: autologin, a fingerprint, a key.
            log(
                pamh,
                &options,
                "no password available, not unlocking the store",
            );
            return;
        };
        let socket = socket(pamh, &options, &user);
        if socket.exists() {
            // The user is logged in already and this is a screen being
            // unlocked, or something like it.
            let deadline = Instant::now().checked_add(options.timeout);
            if let Some(deadline) = deadline {
                unlock(pamh, &options, &user, &socket, &password, deadline);
            }
        } else {
            stash(pamh, &password);
        }
    })
}

/// # Safety
/// Called by PAM with a valid handle and argument vector.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

/// # Safety
/// Called by PAM with a valid handle and argument vector.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_open_session(
    pamh: *mut PamHandle,
    _flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    carry_on(|| {
        // SAFETY: PAM's argument vector.
        let options = unsafe { Options::parse(argc, argv) };
        let (Some(password), Some(user)) = (stashed(pamh), user(pamh)) else {
            return;
        };
        let socket = socket(pamh, &options, &user);
        let now = Instant::now();
        let (Some(deadline), Some(appear_by)) = (
            now.checked_add(options.timeout),
            now.checked_add(SOCKET_WAIT.min(options.timeout)),
        ) else {
            return;
        };
        // The user's service manager has only just been started and opens
        // the socket a moment later.
        while !socket.exists() && Instant::now() < appear_by {
            std::thread::sleep(Duration::from_millis(20));
        }
        if !socket.exists() {
            log(
                pamh,
                &options,
                &format!("vaultd socket {} does not exist", socket.display()),
            );
            return;
        }
        unlock(pamh, &options, &user, &socket, &password, deadline);
    })
}

/// # Safety
/// Called by PAM with a valid handle and argument vector.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_close_session(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

/// # Safety
/// Called by PAM with a valid handle and argument vector.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_chauthtok(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    carry_on(|| {
        if flags & PAM_UPDATE_AUTHTOK == 0 {
            // The preliminary pass: nothing has changed yet.
            return;
        }
        // SAFETY: PAM's argument vector.
        let options = unsafe { Options::parse(argc, argv) };
        let (Some(user), Some(old), Some(new)) = (
            user(pamh),
            password_item(pamh, PAM_OLDAUTHTOK),
            password_item(pamh, PAM_AUTHTOK),
        ) else {
            // Root setting somebody's password does not know the old one,
            // and without it the store cannot be re-keyed.
            log(
                pamh,
                &options,
                "old or new password not available, the store password is unchanged",
            );
            return;
        };
        let socket = socket(pamh, &options, &user);
        let Some(deadline) = Instant::now().checked_add(options.timeout) else {
            return;
        };
        if !socket.exists() {
            log(
                pamh,
                &options,
                &format!("vaultd socket {} does not exist", socket.display()),
            );
            return;
        }
        let input = lines(&[&old, &new]);
        let done = run_helper(&options, &user, &socket, &[c"passwd"], &input.0, deadline);
        log(
            pamh,
            &options,
            if done {
                "store password changed to the new login password"
            } else {
                "could not change the store password. Run `vaultctl passwd` to change it."
            },
        );
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn the_systems_socket_is_the_only_one_once_the_system_keeps_the_store() {
        let dir = std::env::temp_dir().join(format!("pam-vaultd-choose-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let runtime = dir.join("runtime");
        let own = runtime.join("vaultd").join("core.sock");
        let store = dir.join("store");
        let system = dir.join("system.sock");

        // Nothing of the system's: the user's own core.
        assert_eq!(choose(&store, system.clone(), &runtime), own);
        // A file that is not a socket is not the system's core.
        std::fs::write(&system, "").unwrap();
        assert_eq!(choose(&store, system.clone(), &runtime), own);
        std::fs::remove_file(&system).unwrap();

        // The system's socket.
        let listener = UnixListener::bind(&system).unwrap();
        assert_eq!(choose(&store, system.clone(), &runtime), system);
        drop(listener);
        std::fs::remove_file(&system).unwrap();

        // The store with nobody listening: still not the other place,
        // where a program of the user's could be waiting.
        std::fs::create_dir(&store).unwrap();
        assert_eq!(choose(&store, system.clone(), &runtime), system);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
