//! A PAM module for tests. It stands where `pam_unix` stands in a real
//! stack: it asks for the passwords and leaves them for the modules after
//! it. It checks them against nothing and changes nothing.
//!
//! `auth` asks for one password. `password` asks for the current one and
//! the new one, or with the argument `no_old` for the new one only, the way
//! root sets somebody's password.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr;

#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

const PAM_SUCCESS: c_int = 0;
const PAM_AUTH_ERR: c_int = 7;
const PAM_AUTHTOK: c_int = 6;
const PAM_OLDAUTHTOK: c_int = 7;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_UPDATE_AUTHTOK: c_int = 0x2000;

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_prompt(
        pamh: *mut PamHandle,
        style: c_int,
        response: *mut *mut c_char,
        format: *const c_char,
        ...
    ) -> c_int;
    fn pam_set_item(pamh: *mut PamHandle, item: c_int, value: *const c_void) -> c_int;
}

/// Asks one question and stores the answer as `item`.
fn ask(pamh: *mut PamHandle, item: c_int, question: &CStr) -> c_int {
    let mut answer: *mut c_char = ptr::null_mut();
    // SAFETY: a constant format with one string argument; PAM allocates
    // the answer, copies it in `pam_set_item`, and this frees the original.
    unsafe {
        let rc = pam_prompt(
            pamh,
            PAM_PROMPT_ECHO_OFF,
            &mut answer,
            c"%s".as_ptr(),
            question.as_ptr(),
        );
        if rc != PAM_SUCCESS || answer.is_null() {
            return PAM_AUTH_ERR;
        }
        let rc = pam_set_item(pamh, item, answer.cast());
        libc::free(answer.cast());
        rc
    }
}

/// # Safety
/// `argv` holds `argc` C strings, as PAM passes them.
unsafe fn has(argc: c_int, argv: *const *const c_char, wanted: &CStr) -> bool {
    (0..usize::try_from(argc).unwrap_or(0)).any(|i| {
        // SAFETY: within the argument vector.
        unsafe { CStr::from_ptr(*argv.add(i)) == wanted }
    })
}

/// # Safety
/// Called by PAM with a valid handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    ask(pamh, PAM_AUTHTOK, c"Password: ")
}

/// # Safety
/// Called by PAM with a valid handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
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
    if flags & PAM_UPDATE_AUTHTOK == 0 {
        return PAM_SUCCESS;
    }
    // SAFETY: PAM's argument vector.
    if !unsafe { has(argc, argv, c"no_old") } {
        let rc = ask(pamh, PAM_OLDAUTHTOK, c"Current password: ");
        if rc != PAM_SUCCESS {
            return rc;
        }
    }
    ask(pamh, PAM_AUTHTOK, c"New password: ")
}
