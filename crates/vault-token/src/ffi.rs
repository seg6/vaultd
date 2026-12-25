//! The part of libfido2 the helper uses, declared by hand from `fido.h`
//! (1.13 and later).

#![allow(non_camel_case_types)]

use libc::{c_char, c_int, c_uchar, size_t};

#[repr(C)]
pub struct fido_cbor_info_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct fido_dev_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct fido_dev_info_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct fido_cred_t {
    _private: [u8; 0],
}
#[repr(C)]
pub struct fido_assert_t {
    _private: [u8; 0],
}

pub type fido_opt_t = c_int;
pub const FIDO_OPT_FALSE: fido_opt_t = 1;
pub const FIDO_OPT_TRUE: fido_opt_t = 2;

pub const COSE_ES256: c_int = -7;
pub const FIDO_EXT_HMAC_SECRET: c_int = 0x01;
pub const FIDO_CRED_PROT_UV_REQUIRED: c_int = 0x03;

pub const FIDO_UV_MODE_FP: u64 = 0x0002;
pub const FIDO_OK: c_int = 0x00;
pub const FIDO_ERR_UNSUPPORTED_EXTENSION: c_int = 0x16;
pub const FIDO_ERR_OPERATION_DENIED: c_int = 0x27;
pub const FIDO_ERR_UNSUPPORTED_OPTION: c_int = 0x2b;
pub const FIDO_ERR_KEEPALIVE_CANCEL: c_int = 0x2d;
pub const FIDO_ERR_NO_CREDENTIALS: c_int = 0x2e;
pub const FIDO_ERR_USER_ACTION_TIMEOUT: c_int = 0x2f;
pub const FIDO_ERR_PIN_INVALID: c_int = 0x31;
pub const FIDO_ERR_PIN_BLOCKED: c_int = 0x32;
pub const FIDO_ERR_PIN_AUTH_BLOCKED: c_int = 0x34;
pub const FIDO_ERR_PIN_NOT_SET: c_int = 0x35;
pub const FIDO_ERR_PIN_REQUIRED: c_int = 0x36;
pub const FIDO_ERR_ACTION_TIMEOUT: c_int = 0x3a;
pub const FIDO_ERR_UV_BLOCKED: c_int = 0x3c;
pub const FIDO_ERR_UV_INVALID: c_int = 0x3f;

#[link(name = "fido2")]
unsafe extern "C" {
    pub fn fido_init(flags: c_int);
    pub fn fido_strerr(err: c_int) -> *const c_char;

    pub fn fido_dev_info_new(n: size_t) -> *mut fido_dev_info_t;
    pub fn fido_dev_info_free(list: *mut *mut fido_dev_info_t, n: size_t);
    pub fn fido_dev_info_manifest(
        list: *mut fido_dev_info_t,
        max: size_t,
        found: *mut size_t,
    ) -> c_int;
    pub fn fido_dev_info_ptr(list: *const fido_dev_info_t, i: size_t) -> *const fido_dev_info_t;
    pub fn fido_dev_info_path(info: *const fido_dev_info_t) -> *const c_char;
    pub fn fido_dev_info_product_string(info: *const fido_dev_info_t) -> *const c_char;

    pub fn fido_cbor_info_new() -> *mut fido_cbor_info_t;
    pub fn fido_cbor_info_free(info: *mut *mut fido_cbor_info_t);
    pub fn fido_dev_get_cbor_info(dev: *mut fido_dev_t, info: *mut fido_cbor_info_t) -> c_int;
    pub fn fido_cbor_info_uv_modality(info: *const fido_cbor_info_t) -> u64;

    pub fn fido_dev_new() -> *mut fido_dev_t;
    pub fn fido_dev_free(dev: *mut *mut fido_dev_t);
    pub fn fido_dev_open(dev: *mut fido_dev_t, path: *const c_char) -> c_int;
    pub fn fido_dev_cancel(dev: *mut fido_dev_t) -> c_int;
    pub fn fido_dev_set_sigmask(dev: *mut fido_dev_t, mask: *const libc::sigset_t) -> c_int;
    pub fn fido_dev_close(dev: *mut fido_dev_t) -> c_int;
    pub fn fido_dev_is_fido2(dev: *const fido_dev_t) -> bool;
    pub fn fido_dev_has_pin(dev: *const fido_dev_t) -> bool;
    pub fn fido_dev_has_uv(dev: *const fido_dev_t) -> bool;
    pub fn fido_dev_supports_cred_prot(dev: *const fido_dev_t) -> bool;
    pub fn fido_dev_get_retry_count(dev: *mut fido_dev_t, retries: *mut c_int) -> c_int;
    pub fn fido_dev_make_cred(
        dev: *mut fido_dev_t,
        cred: *mut fido_cred_t,
        pin: *const c_char,
    ) -> c_int;
    pub fn fido_dev_get_assert(
        dev: *mut fido_dev_t,
        assert: *mut fido_assert_t,
        pin: *const c_char,
    ) -> c_int;

    pub fn fido_cred_new() -> *mut fido_cred_t;
    pub fn fido_cred_free(cred: *mut *mut fido_cred_t);
    pub fn fido_cred_set_type(cred: *mut fido_cred_t, cose_alg: c_int) -> c_int;
    pub fn fido_cred_set_clientdata_hash(
        cred: *mut fido_cred_t,
        ptr: *const c_uchar,
        len: size_t,
    ) -> c_int;
    pub fn fido_cred_set_rp(
        cred: *mut fido_cred_t,
        id: *const c_char,
        name: *const c_char,
    ) -> c_int;
    pub fn fido_cred_set_user(
        cred: *mut fido_cred_t,
        id: *const c_uchar,
        id_len: size_t,
        name: *const c_char,
        display_name: *const c_char,
        icon: *const c_char,
    ) -> c_int;
    pub fn fido_cred_set_rk(cred: *mut fido_cred_t, rk: fido_opt_t) -> c_int;
    pub fn fido_cred_set_uv(cred: *mut fido_cred_t, uv: fido_opt_t) -> c_int;
    pub fn fido_cred_set_extensions(cred: *mut fido_cred_t, flags: c_int) -> c_int;
    pub fn fido_cred_set_prot(cred: *mut fido_cred_t, prot: c_int) -> c_int;
    pub fn fido_cred_prot(cred: *const fido_cred_t) -> c_int;
    pub fn fido_cred_id_ptr(cred: *const fido_cred_t) -> *const c_uchar;
    pub fn fido_cred_id_len(cred: *const fido_cred_t) -> size_t;
    pub fn fido_cred_pubkey_ptr(cred: *const fido_cred_t) -> *const c_uchar;
    pub fn fido_cred_pubkey_len(cred: *const fido_cred_t) -> size_t;
    pub fn fido_cred_aaguid_ptr(cred: *const fido_cred_t) -> *const c_uchar;
    pub fn fido_cred_aaguid_len(cred: *const fido_cred_t) -> size_t;

    pub fn fido_assert_new() -> *mut fido_assert_t;
    pub fn fido_assert_free(assert: *mut *mut fido_assert_t);
    pub fn fido_assert_set_rp(assert: *mut fido_assert_t, id: *const c_char) -> c_int;
    pub fn fido_assert_set_clientdata_hash(
        assert: *mut fido_assert_t,
        ptr: *const c_uchar,
        len: size_t,
    ) -> c_int;
    pub fn fido_assert_allow_cred(
        assert: *mut fido_assert_t,
        ptr: *const c_uchar,
        len: size_t,
    ) -> c_int;
    pub fn fido_assert_set_up(assert: *mut fido_assert_t, up: fido_opt_t) -> c_int;
    pub fn fido_assert_set_uv(assert: *mut fido_assert_t, uv: fido_opt_t) -> c_int;
    pub fn fido_assert_set_extensions(assert: *mut fido_assert_t, flags: c_int) -> c_int;
    pub fn fido_assert_set_hmac_salt(
        assert: *mut fido_assert_t,
        ptr: *const c_uchar,
        len: size_t,
    ) -> c_int;
    pub fn fido_assert_count(assert: *const fido_assert_t) -> size_t;
    pub fn fido_assert_id_ptr(assert: *const fido_assert_t, i: size_t) -> *const c_uchar;
    pub fn fido_assert_id_len(assert: *const fido_assert_t, i: size_t) -> size_t;
    pub fn fido_assert_authdata_raw_ptr(assert: *const fido_assert_t, i: size_t) -> *const c_uchar;
    pub fn fido_assert_authdata_raw_len(assert: *const fido_assert_t, i: size_t) -> size_t;
    pub fn fido_assert_sig_ptr(assert: *const fido_assert_t, i: size_t) -> *const c_uchar;
    pub fn fido_assert_sig_len(assert: *const fido_assert_t, i: size_t) -> size_t;
    pub fn fido_assert_hmac_secret_ptr(assert: *const fido_assert_t, i: size_t) -> *const c_uchar;
    pub fn fido_assert_hmac_secret_len(assert: *const fido_assert_t, i: size_t) -> size_t;
}
