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
//! Arguments: `helper=PATH` (default `/usr/bin/vaultctl`), `socket=PATH`
//! (default `<runtime dir>/vaultd/core.sock`), `timeout=SECONDS` (default
//! 5), `debug`.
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

use std::ffi::{CStr, CString, c_char, c_int, c_void};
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

/// A copy of one of PAM's password items, wiped when dropped.
struct Password(Vec<u8>);

impl Drop for Password {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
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
    runtime.join("vaultd").join("core.sock")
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
    let [read_end, write_end] = pipe;
    // SAFETY: opening a constant path.
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };

    // The program that loaded this module may collect or ignore children
    // itself. For the life of this one it must do neither.
    // SAFETY: zeroed sigaction structs are valid, and both calls get
    // pointers that outlive them.
    let mut default: libc::sigaction = unsafe { std::mem::zeroed() };
    default.sa_sigaction = libc::SIG_DFL;
    let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
    let restored = unsafe { libc::sigaction(libc::SIGCHLD, &default, &mut previous) } == 0;

    // SAFETY: the child only makes async-signal-safe calls before exec.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: as above; every path ends in exec or _exit.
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
            // Nothing of the login program's is passed on.
            libc::syscall(libc::SYS_close_range, 3 as c_int, c_int::MAX, 0 as c_int);
            libc::execve(helper.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }

    // SAFETY: descriptors this function opened.
    unsafe {
        libc::close(read_end);
        if null >= 0 {
            libc::close(null);
        }
    }
    let mut succeeded = false;
    if child > 0 {
        // A password fits in the pipe, so this does not wait on the child.
        // SAFETY: `input` is valid for its length.
        unsafe { libc::write(write_end, input.as_ptr().cast(), input.len()) };
    }
    // SAFETY: the write end this function opened.
    unsafe { libc::close(write_end) };
    if child > 0 {
        let mut status: c_int = 0;
        loop {
            // SAFETY: waiting on the child started above.
            let done = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            if done == child {
                succeeded = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
                break;
            }
            if done < 0 {
                break;
            }
            if Instant::now() >= deadline {
                // SAFETY: the child started above, which is still ours to
                // wait for.
                unsafe {
                    libc::kill(child, libc::SIGKILL);
                    libc::waitpid(child, &mut status, 0);
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    if restored {
        // SAFETY: putting back what was there.
        unsafe { libc::sigaction(libc::SIGCHLD, &previous, ptr::null_mut()) };
    }
    succeeded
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
    let mut input = Password(password.0.clone());
    input.0.push(b'\n');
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
            "the store is open"
        } else {
            "the store was not opened; it will ask on first use"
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
            log(pamh, &options, "no password to open the store with");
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
            log(pamh, &options, "the core's socket is not there");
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
                "not both passwords; the store keeps its own",
            );
            return;
        };
        let socket = socket(pamh, &options, &user);
        let Some(deadline) = Instant::now().checked_add(options.timeout) else {
            return;
        };
        if !socket.exists() {
            log(pamh, &options, "the core's socket is not there");
            return;
        }
        let mut input = Password(Vec::new());
        input.0.extend_from_slice(&old.0);
        input.0.push(b'\n');
        input.0.extend_from_slice(&new.0);
        input.0.push(b'\n');
        let done = run_helper(&options, &user, &socket, &[c"passwd"], &input.0, deadline);
        log(
            pamh,
            &options,
            if done {
                "the store's password follows the new one"
            } else {
                "the store keeps its old password; `vaultctl passwd` changes it"
            },
        );
    })
}
