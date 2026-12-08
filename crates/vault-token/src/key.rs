//! Safe wrappers around the libfido2 calls the helper makes.

use std::ffi::{CStr, CString};
use std::ptr;
use std::slice;
use std::thread;
use std::time::{Duration, Instant};

use libc::c_int;
use vaultd_proto::Secret;
use vaultd_proto::token::{Asserted, Enrolled, TokenError};

use crate::ffi::*;

/// Keys looked at, at most.
const MAX_KEYS: usize = 16;

/// A key that is plugged in.
pub struct Found {
    path: CString,
    product: String,
}

/// The FIDO keys plugged in now.
pub fn plugged_in() -> Result<Vec<Found>, TokenError> {
    // SAFETY: the list is allocated for MAX_KEYS entries, filled in by the
    // manifest call, read only up to the count it reports, and freed once.
    unsafe {
        let mut list = fido_dev_info_new(MAX_KEYS);
        if list.is_null() {
            return Err(TokenError::Other("out of memory".into()));
        }
        let mut count = 0;
        let rc = fido_dev_info_manifest(list, MAX_KEYS, &mut count);
        let mut found = Vec::new();
        if rc == FIDO_OK {
            for i in 0..count {
                let info = fido_dev_info_ptr(list, i);
                let path = fido_dev_info_path(info);
                if path.is_null() {
                    continue;
                }
                found.push(Found {
                    path: CStr::from_ptr(path).to_owned(),
                    product: text(fido_dev_info_product_string(info)),
                });
            }
        }
        fido_dev_info_free(&mut list, MAX_KEYS);
        if rc != FIDO_OK {
            return Err(other(rc));
        }
        Ok(found)
    }
}

/// An open key.
pub struct Device {
    dev: *mut fido_dev_t,
    pub product: String,
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: the device was opened by `open` and is closed and freed
        // only here.
        unsafe {
            fido_dev_close(self.dev);
            fido_dev_free(&mut self.dev);
        }
    }
}

impl Device {
    pub fn open(found: &Found) -> Result<Device, TokenError> {
        // SAFETY: a fresh handle, opened on a NUL-terminated path; on
        // failure the Drop of the half-made Device frees it.
        unsafe {
            let dev = fido_dev_new();
            if dev.is_null() {
                return Err(TokenError::Other("out of memory".into()));
            }
            let device = Device {
                dev,
                product: found.product.clone(),
            };
            let rc = fido_dev_open(dev, found.path.as_ptr());
            if rc != FIDO_OK {
                // Nothing to close, but freeing a closed handle is fine.
                return Err(other(rc));
            }
            Ok(device)
        }
    }

    /// Whether the key is a FIDO2 one, and not only U2F.
    pub fn is_fido2(&self) -> bool {
        // SAFETY: an open device.
        unsafe { fido_dev_is_fido2(self.dev) }
    }

    /// How the key will verify its user. With a PIN given the PIN is used;
    /// otherwise the key needs a fingerprint reader or the like.
    fn verification(&self, pin: Option<&CStr>) -> Result<Option<fido_opt_t>, TokenError> {
        // SAFETY: an open device.
        let (uv, has_pin) = unsafe { (fido_dev_has_uv(self.dev), fido_dev_has_pin(self.dev)) };
        match pin {
            Some(_) if !has_pin => Err(TokenError::NoVerification),
            Some(_) => Ok(None),
            None if uv => Ok(Some(FIDO_OPT_TRUE)),
            None if has_pin => Err(TokenError::PinRequired),
            None => Err(TokenError::NoVerification),
        }
    }

    pub fn enroll(
        &self,
        rp: &str,
        user: &[u8],
        challenge: &[u8],
        pin: Option<&CStr>,
        touch: &mut dyn FnMut(),
    ) -> Result<Enrolled, TokenError> {
        let uv = self.verification(pin)?;
        // SAFETY: an open device.
        if !unsafe { fido_dev_supports_cred_prot(self.dev) } {
            return Err(TokenError::Unsupported);
        }
        let rp = cstring(rp)?;
        let name = c"vaultd";
        let mut cred = Cred::new()?;
        // SAFETY: every pointer is live for the call, with the length given.
        unsafe {
            let c = cred.0;
            setup(fido_cred_set_type(c, COSE_ES256))?;
            setup(fido_cred_set_clientdata_hash(
                c,
                challenge.as_ptr(),
                challenge.len(),
            ))?;
            setup(fido_cred_set_rp(c, rp.as_ptr(), name.as_ptr()))?;
            setup(fido_cred_set_user(
                c,
                user.as_ptr(),
                user.len(),
                name.as_ptr(),
                name.as_ptr(),
                ptr::null(),
            ))?;
            setup(fido_cred_set_rk(c, FIDO_OPT_FALSE))?;
            if let Some(uv) = uv {
                setup(fido_cred_set_uv(c, uv))?;
            }
            setup(fido_cred_set_extensions(c, FIDO_EXT_HMAC_SECRET))?;
            setup(fido_cred_set_prot(c, FIDO_CRED_PROT_UV_REQUIRED))?;
        }
        touch();
        let pin = pin.map_or(ptr::null(), CStr::as_ptr);
        // SAFETY: an open device and a credential set up above.
        let rc = unsafe { fido_dev_make_cred(self.dev, cred.0, pin) };
        self.check(rc)?;
        // SAFETY: the credential was made; each pointer is read for the
        // length libfido2 reports.
        unsafe {
            let c = cred.0;
            if fido_cred_prot(c) != FIDO_CRED_PROT_UV_REQUIRED {
                return Err(TokenError::Unsupported);
            }
            let public_key = bytes(fido_cred_pubkey_ptr(c), fido_cred_pubkey_len(c));
            if public_key.len() != 64 {
                return Err(TokenError::Other("the key made no P-256 credential".into()));
            }
            let enrolled = Enrolled {
                credential: bytes(fido_cred_id_ptr(c), fido_cred_id_len(c)),
                public_key,
                aaguid: bytes(fido_cred_aaguid_ptr(c), fido_cred_aaguid_len(c)),
                product: self.product.clone(),
            };
            cred.free();
            Ok(enrolled)
        }
    }

    pub fn assert(
        &self,
        rp: &str,
        credentials: &[Vec<u8>],
        challenge: &[u8],
        salt: Option<&[u8]>,
        pin: Option<&CStr>,
        touch: &mut dyn FnMut(),
    ) -> Result<Asserted, TokenError> {
        let uv = self.verification(pin)?;
        let rp = cstring(rp)?;
        let assert = Assert::new()?;
        // SAFETY: every pointer is live for the call, with the length given.
        unsafe {
            let a = assert.0;
            setup(fido_assert_set_rp(a, rp.as_ptr()))?;
            setup(fido_assert_set_clientdata_hash(
                a,
                challenge.as_ptr(),
                challenge.len(),
            ))?;
            for credential in credentials {
                setup(fido_assert_allow_cred(
                    a,
                    credential.as_ptr(),
                    credential.len(),
                ))?;
            }
            setup(fido_assert_set_up(a, FIDO_OPT_TRUE))?;
            if let Some(uv) = uv {
                setup(fido_assert_set_uv(a, uv))?;
            }
            if let Some(salt) = salt {
                setup(fido_assert_set_extensions(a, FIDO_EXT_HMAC_SECRET))?;
                setup(fido_assert_set_hmac_salt(a, salt.as_ptr(), salt.len()))?;
            }
        }
        touch();
        let pin = pin.map_or(ptr::null(), CStr::as_ptr);
        // SAFETY: an open device and an assertion set up above.
        let rc = unsafe { fido_dev_get_assert(self.dev, assert.0, pin) };
        self.check(rc)?;
        // SAFETY: the assertion was made; each pointer is read for the
        // length libfido2 reports, at an index below the count.
        unsafe {
            let a = assert.0;
            if fido_assert_count(a) != 1 {
                return Err(TokenError::Other("the key answered more than once".into()));
            }
            let hmac = bytes(
                fido_assert_hmac_secret_ptr(a, 0),
                fido_assert_hmac_secret_len(a, 0),
            );
            if salt.is_some() && hmac.len() != 32 {
                return Err(TokenError::Unsupported);
            }
            Ok(Asserted {
                credential: bytes(fido_assert_id_ptr(a, 0), fido_assert_id_len(a, 0)),
                auth_data: bytes(
                    fido_assert_authdata_raw_ptr(a, 0),
                    fido_assert_authdata_raw_len(a, 0),
                ),
                signature: bytes(fido_assert_sig_ptr(a, 0), fido_assert_sig_len(a, 0)),
                hmac: salt.map(|_| Secret::new(hmac)),
                product: self.product.clone(),
            })
        }
    }

    /// Maps what libfido2 returned to why the key gave nothing.
    fn check(&self, rc: c_int) -> Result<(), TokenError> {
        Err(match rc {
            FIDO_OK => return Ok(()),
            FIDO_ERR_PIN_REQUIRED => TokenError::PinRequired,
            FIDO_ERR_PIN_NOT_SET => TokenError::NoVerification,
            FIDO_ERR_PIN_INVALID | FIDO_ERR_PIN_AUTH_BLOCKED => {
                let mut retries: c_int = 0;
                // SAFETY: an open device and an int to fill in.
                let rc = unsafe { fido_dev_get_retry_count(self.dev, &mut retries) };
                if rc == FIDO_OK && retries == 0 {
                    TokenError::PinBlocked
                } else {
                    TokenError::PinWrong {
                        retries: u32::try_from(retries).unwrap_or(0),
                    }
                }
            }
            FIDO_ERR_PIN_BLOCKED => TokenError::PinBlocked,
            FIDO_ERR_UV_BLOCKED => TokenError::UvBlocked,
            FIDO_ERR_UV_INVALID => TokenError::NoMatch,
            FIDO_ERR_NO_CREDENTIALS => TokenError::NotEnrolled,
            FIDO_ERR_UNSUPPORTED_EXTENSION | FIDO_ERR_UNSUPPORTED_OPTION => TokenError::Unsupported,
            FIDO_ERR_ACTION_TIMEOUT
            | FIDO_ERR_USER_ACTION_TIMEOUT
            | FIDO_ERR_OPERATION_DENIED
            | FIDO_ERR_KEEPALIVE_CANCEL => TokenError::NoTouch,
            rc => other(rc),
        })
    }
}

/// Lets the user pick one of several keys by touching it. The others are
/// closed.
pub fn choose(mut devices: Vec<Device>, timeout: Duration) -> Result<Device, TokenError> {
    if devices.len() == 1 {
        return Ok(devices.remove(0));
    }
    let mut waiting = Vec::new();
    for device in devices {
        // SAFETY: an open device.
        if unsafe { fido_dev_get_touch_begin(device.dev) } == FIDO_OK {
            waiting.push(device);
        }
    }
    let deadline = Instant::now() + timeout;
    while !waiting.is_empty() && Instant::now() < deadline {
        let mut i = 0;
        while i < waiting.len() {
            let mut touched: c_int = 0;
            // SAFETY: an open device that was asked for a touch.
            let rc = unsafe { fido_dev_get_touch_status(waiting[i].dev, &mut touched, 50) };
            if rc != FIDO_OK {
                waiting.remove(i);
                continue;
            }
            if touched != 0 {
                let chosen = waiting.remove(i);
                for device in &waiting {
                    // SAFETY: an open device.
                    unsafe { fido_dev_cancel(device.dev) };
                }
                return Ok(chosen);
            }
            i += 1;
        }
        thread::sleep(Duration::from_millis(10));
    }
    for device in &waiting {
        // SAFETY: an open device.
        unsafe { fido_dev_cancel(device.dev) };
    }
    Err(TokenError::NoTouch)
}

struct Cred(*mut fido_cred_t);

impl Cred {
    fn new() -> Result<Cred, TokenError> {
        // SAFETY: allocates a credential; checked for null.
        let cred = unsafe { fido_cred_new() };
        if cred.is_null() {
            return Err(TokenError::Other("out of memory".into()));
        }
        Ok(Cred(cred))
    }

    fn free(&mut self) {
        if !self.0.is_null() {
            // SAFETY: freed once; the pointer is nulled by the call.
            unsafe { fido_cred_free(&mut self.0) };
        }
    }
}

impl Drop for Cred {
    fn drop(&mut self) {
        self.free();
    }
}

struct Assert(*mut fido_assert_t);

impl Assert {
    fn new() -> Result<Assert, TokenError> {
        // SAFETY: allocates an assertion; checked for null.
        let assert = unsafe { fido_assert_new() };
        if assert.is_null() {
            return Err(TokenError::Other("out of memory".into()));
        }
        Ok(Assert(assert))
    }
}

impl Drop for Assert {
    fn drop(&mut self) {
        // SAFETY: freed once, here. libfido2 wipes the hmac-secret output.
        unsafe { fido_assert_free(&mut self.0) };
    }
}

fn setup(rc: c_int) -> Result<(), TokenError> {
    if rc == FIDO_OK {
        Ok(())
    } else {
        Err(other(rc))
    }
}

fn other(rc: c_int) -> TokenError {
    // SAFETY: fido_strerr returns a static string for any code.
    TokenError::Other(unsafe { text(fido_strerr(rc)) })
}

fn cstring(s: &str) -> Result<CString, TokenError> {
    CString::new(s).map_err(|_| TokenError::Other("a NUL in a string".into()))
}

/// # Safety
/// `ptr` is null or a NUL-terminated string.
unsafe fn text(ptr: *const libc::c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: as the caller promised.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

/// # Safety
/// `ptr` is null or points at `len` readable bytes.
unsafe fn bytes(ptr: *const u8, len: usize) -> Vec<u8> {
    if ptr.is_null() || len == 0 {
        return Vec::new();
    }
    // SAFETY: as the caller promised.
    unsafe { slice::from_raw_parts(ptr, len) }.to_vec()
}
