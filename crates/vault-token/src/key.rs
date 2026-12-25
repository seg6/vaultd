//! Safe wrappers around the libfido2 calls the helper makes.

use std::ffi::{CStr, CString};
use std::ptr;
use std::slice;

use libc::c_int;
use vaultd_proto::Secret;
use vaultd_proto::token::{Asserted, DeviceInfo, Enrolled, KeyKind, TokenError};

use crate::ffi::*;

/// Keys looked at, at most.
const MAX_KEYS: usize = 16;

/// A key that is plugged in.
pub struct Found {
    path: CString,
    product: String,
}

impl Found {
    pub fn info(&self) -> DeviceInfo {
        DeviceInfo {
            path: self.path.to_string_lossy().into_owned(),
            kind: KeyKind::from_product(&self.product),
            product: self.product.clone(),
        }
    }

    fn matches(&self, selector: &str) -> bool {
        if selector.starts_with('/') {
            return self.path.as_bytes() == selector.as_bytes();
        }
        self.info().matches(selector)
    }
}

/// A selector can only narrow libfido2's manifest. Never open a caller's path.
pub fn select<'a>(found: &'a [Found], selector: Option<&str>) -> Result<&'a Found, TokenError> {
    let mut candidates = found
        .iter()
        .filter(|item| selector.is_none_or(|s| item.matches(s)));
    let chosen = candidates.next().ok_or_else(|| {
        TokenError::Other("requested key is unavailable. Run `vaultctl key devices`".into())
    })?;
    if candidates.next().is_some() {
        return Err(TokenError::Other(
            "multiple keys match. Run `vaultctl key devices` and specify --device /dev/hidrawN"
                .into(),
        ));
    }
    Ok(chosen)
}

/// A display hint only. The actual operation always selects from a fresh
/// libfido2 manifest. In particular no path from udev is opened here.
pub fn attached() -> std::io::Result<Vec<DeviceInfo>> {
    let mut list = udev::Enumerator::new()?;
    list.match_subsystem("hidraw")?;
    list.match_property("ID_FIDO_TOKEN", "1")?;
    let mut devices = Vec::new();
    for node in list.scan_devices()?.take(MAX_KEYS) {
        let Some(path) = node.devnode().and_then(|path| path.to_str()) else {
            continue;
        };
        // libfido2 uses the USB product without the vendor prefix. Virtual
        // HID devices have no USB parent and advertise their HID name.
        let usb = node.parent_with_subsystem_devtype("usb", "usb_device")?;
        let hid = node.parent();
        let product = usb
            .as_ref()
            .and_then(|d| d.attribute_value("product"))
            .or_else(|| hid.as_ref().and_then(|d| d.property_value("HID_NAME")))
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        devices.push(DeviceInfo {
            path: path.into(),
            product: product.into(),
            kind: KeyKind::from_product(product),
        });
    }
    Ok(devices)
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

// The single-threaded helper blocks SIGUSR1 except during libfido2's
// interruptible HID read. Only the owning thread touches the device.
static CANCELLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn interrupt(_: libc::c_int) {
    CANCELLED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// An open key.
pub struct Device {
    dev: *mut fido_dev_t,
    pub product: String,
    kind: std::cell::OnceCell<KeyKind>,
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
                kind: std::cell::OnceCell::new(),
            };
            let rc = fido_dev_open(dev, found.path.as_ptr());
            if rc != FIDO_OK {
                // Nothing to close, but freeing a closed handle is fine.
                return Err(other(rc));
            }
            // SAFETY: Linux copies the signal sets. The handler sets just
            // an atomic flag. The helper exits after this one operation.
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = interrupt as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut action.sa_mask);
            let mut block: libc::sigset_t = std::mem::zeroed();
            let mut wait: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut block);
            libc::sigaddset(&mut block, libc::SIGUSR1);
            if libc::sigaction(libc::SIGUSR1, &action, ptr::null_mut()) == 0
                && libc::sigprocmask(libc::SIG_BLOCK, &block, &mut wait) == 0
            {
                libc::sigdelset(&mut wait, libc::SIGUSR1);
                fido_dev_set_sigmask(dev, &wait);
            }
            Ok(device)
        }
    }

    /// Whether the key is a FIDO2 one, and not only U2F.
    pub fn is_fido2(&self) -> bool {
        // SAFETY: an open device.
        unsafe { fido_dev_is_fido2(self.dev) }
    }

    /// A model name alone cannot identify a fingerprint reader. Older keys
    /// may omit uvModality, in which case we keep the generic key prompt.
    pub fn kind(&self) -> KeyKind {
        *self.kind.get_or_init(|| self.read_kind())
    }

    fn read_kind(&self) -> KeyKind {
        let kind = KeyKind::from_product(&self.product);
        if kind != KeyKind::Hardware || !self.is_fido2() {
            return kind;
        }
        // SAFETY: the device is open. The non-null info object belongs to
        // this call and is freed after the last read on every path.
        unsafe {
            let mut info = fido_cbor_info_new();
            if info.is_null() {
                return kind;
            }
            let fingerprint = fido_dev_get_cbor_info(self.dev, info) == FIDO_OK
                && fido_cbor_info_uv_modality(info) & FIDO_UV_MODE_FP != 0;
            fido_cbor_info_free(&mut info);
            if fingerprint {
                KeyKind::Fingerprint
            } else {
                kind
            }
        }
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
                kind: self.kind(),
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
        if CANCELLED.load(std::sync::atomic::Ordering::Relaxed) {
            // SAFETY: the interrupted call has returned. This is the same
            // open FIDO channel that initiated the operation.
            unsafe {
                fido_dev_cancel(self.dev);
            }
            return Err(TokenError::Cancelled);
        }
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
            FIDO_ERR_ACTION_TIMEOUT | FIDO_ERR_USER_ACTION_TIMEOUT => TokenError::NoTouch,
            FIDO_ERR_OPERATION_DENIED | FIDO_ERR_KEEPALIVE_CANCEL => TokenError::Cancelled,
            rc => other(rc),
        })
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn found(path: &str, product: &str) -> Found {
        Found {
            path: CString::new(path).unwrap(),
            product: product.into(),
        }
    }

    #[test]
    fn registration_requires_one_explicit_match_among_several_devices() {
        let keys = [
            found("/dev/hidraw12", "YubiKey FIDO+CCID"),
            found("/dev/hidraw2", "nod (Face ID)"),
        ];
        assert!(select(&keys, None).is_err());
        assert_eq!(
            select(&keys, Some("nod")).unwrap().info().kind,
            KeyKind::FaceId
        );
        assert_eq!(
            select(&keys, Some("yubikey")).unwrap().info().path,
            "/dev/hidraw12"
        );
        assert!(select(&keys[..1], Some("nod")).is_err());
        assert!(select(&keys, Some("/tmp/device")).is_err());
        assert!(select(&keys, Some("")).is_err());
    }

    #[test]
    fn identical_models_need_their_current_path() {
        let keys = [found("/dev/hidraw1", "nod"), found("/dev/hidraw2", "nod")];
        assert!(select(&keys, Some("nod")).is_err());
        assert_eq!(
            select(&keys, Some("/dev/hidraw2")).unwrap().info().path,
            "/dev/hidraw2"
        );
        assert!(
            select(
                &[found("/dev/hidraw1", "/dev/hidraw2")],
                Some("/dev/hidraw2")
            )
            .is_err()
        );
    }
}
