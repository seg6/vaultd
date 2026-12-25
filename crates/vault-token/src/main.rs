//! The security key helper for vaultd.
//!
//! The core starts this program with one end of a socket pair and sends it
//! one request: make a credential, or get an assertion. The helper finds the
//! key, says when it waits for a touch, and sends back what the key gave.
//! The core trusts none of it: it checks the signature against the public
//! key it saved, and a wrong hmac-secret output unwraps nothing.
//!
//! libfido2 parses what comes off USB. Keeping it in its own process keeps
//! that parsing away from the core's keys.

mod ffi;
mod key;

use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use vaultd_proto::frame;
use vaultd_proto::token::{KeyChoices, KeyHint, TokenError, TokenEvent, TokenRequest};
use zeroize::Zeroizing;

use key::Device;

const USAGE: &str = "\
Usage: vault-token --fd N

Talk to a FIDO2 security key for vaultd. vaultd starts this program; it is
not meant to be run by hand.

Options:
      --fd N     Read the request from file descriptor N, a socket inherited
                 from vaultd
  -h, --help     Print help
  -V, --version  Print version
";

/// How long the helper waits for a key to be plugged in.
const WAIT_FOR_KEY: Duration = Duration::from_secs(30);

fn main() -> ExitCode {
    harden();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("vault-token: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let sock = match args.next().as_deref() {
        Some("-h" | "--help") => {
            print!("{USAGE}");
            return Ok(());
        }
        Some("-V" | "--version") => {
            println!("vault-token {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--fd") => {
            let fd: RawFd = args
                .next()
                .and_then(|n| n.parse().ok())
                .filter(|fd| *fd > 2)
                .ok_or("--fd requires a file descriptor number above 2")?;
            // SAFETY: F_GETFD only reports whether the descriptor is open.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                return Err(format!("file descriptor {fd} is not open"));
            }
            // SAFETY: the core passed this descriptor for the helper to own.
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                OwnedFd::from_raw_fd(fd)
            }
        }
        _ => return Err(format!("expected --fd\n{USAGE}")),
    };
    let request: TokenRequest = match frame::recv(sock.as_fd()) {
        Ok(Some(frame)) => frame::decode(&frame.payload).map_err(|e| e.to_string())?,
        Ok(None) => return Ok(()),
        Err(err) => return Err(format!("cannot read the request: {err}")),
    };
    // SAFETY: called once, before any other libfido2 call.
    unsafe { ffi::fido_init(0) };
    let sock = sock.as_fd();
    let event = match serve(request, sock) {
        Ok(event) => event,
        Err(why) => TokenEvent::Failed(why),
    };
    send(sock, &event)
}

fn serve(request: TokenRequest, sock: BorrowedFd<'_>) -> Result<TokenEvent, TokenError> {
    let mut touch = || {
        let _ = send(sock, &TokenEvent::Touch);
    };
    match request {
        TokenRequest::Candidates => key::attached()
            .map(TokenEvent::Devices)
            .map_err(|error| TokenError::Other(error.to_string())),
        TokenRequest::Probe => {
            let present = key::plugged_in()?
                .iter()
                .filter_map(|found| Device::open(found).ok())
                .any(|device| device.is_fido2());
            if present {
                Ok(TokenEvent::Ready)
            } else {
                Err(TokenError::NoKey)
            }
        }
        TokenRequest::Devices => {
            let devices = key::plugged_in()?
                .iter()
                .filter_map(|item| {
                    let device = Device::open(item).ok()?;
                    if !device.is_fido2() {
                        return None;
                    }
                    let mut info = item.info();
                    info.kind = device.kind();
                    Some(info)
                })
                .collect();
            Ok(TokenEvent::Devices(devices))
        }
        TokenRequest::Register {
            device,
            rp,
            user,
            challenge,
            proof,
            salt,
            pin,
        } => {
            let pin = pin_of(pin.as_ref().map(|p| p.expose()))?;
            // Verification must use the very same open handle. Never re-enumerate
            // or fall back to another authenticator after creating a credential.
            let key = find(sock, false, device.as_deref(), None)?;
            let enrolled = key.enroll(&rp, &user, &challenge, pin.as_deref(), &mut touch)?;
            let proof = key.assert(
                &rp,
                std::slice::from_ref(&enrolled.credential),
                &proof,
                Some(&salt),
                pin.as_deref(),
                &mut touch,
            )?;
            Ok(TokenEvent::Registered { enrolled, proof })
        }
        TokenRequest::Assert {
            hints,
            device,
            rp,
            credentials,
            challenge,
            salt,
            pin,
            no_wait,
        } => {
            let pin = pin_of(pin.as_ref().map(|p| p.expose()))?;
            let device = find(sock, no_wait, device.as_deref(), Some(&hints))?;
            device
                .assert(
                    &rp,
                    &credentials,
                    &challenge,
                    salt.as_deref(),
                    pin.as_deref(),
                    &mut touch,
                )
                .map(TokenEvent::Asserted)
        }
    }
}

fn preview(
    devices: Vec<vaultd_proto::token::DeviceInfo>,
    hints: &[KeyHint],
    selector: Option<&str>,
) -> Option<KeyChoices> {
    let mut choices = KeyChoices::rank(devices, hints);
    if choices.devices.is_empty() {
        return None;
    }
    if let Some(selector) = selector {
        let mut matches = choices.devices.iter().filter(|d| d.matches(selector));
        let path = matches.next()?.path.clone();
        if matches.next().is_some() {
            return None;
        }
        choices.selected = Some(path);
    }
    Some(choices)
}

/// Select before opening a device. In particular, never start competing
/// user-presence requests on other authenticators just to disambiguate them.
fn find(
    sock: BorrowedFd<'_>,
    no_wait: bool,
    selector: Option<&str>,
    hints: Option<&[KeyHint]>,
) -> Result<Device, TokenError> {
    // Give the window a usable selector before libfido2 touches USB.
    // Unknown enrollments and ambiguous explicit selectors wait for the manifest.
    if let Some(hints) = hints
        && !hints.is_empty()
        && hints.iter().all(|h| !h.product.is_empty())
        && let Ok(attached) = key::attached()
        && let Some(view) = preview(attached, hints, selector)
    {
        send(sock, &TokenEvent::Choices(view)).map_err(TokenError::Other)?;
    }
    let deadline = Instant::now() + WAIT_FOR_KEY;
    let mut said = false;
    loop {
        let found = key::plugged_in()?;
        let mut choices = hints
            .map(|hints| KeyChoices::rank(found.iter().map(key::Found::info).collect(), hints));
        let chosen = match (selector, &choices) {
            (Some(id), _) => Some(key::select(&found, Some(id))?),
            (None, None) if !found.is_empty() => Some(key::select(&found, None)?),
            (None, Some(options)) if !options.devices.is_empty() => {
                let Some(path) = options.selected.as_deref() else {
                    send(sock, &TokenEvent::Choices(options.clone())).map_err(TokenError::Other)?;
                    return Err(TokenError::Choose);
                };
                Some(key::select(&found, Some(path))?)
            }
            _ => None,
        };
        if let Some(item) = chosen {
            let device = Device::open(item)?;
            if !device.is_fido2() {
                return Err(TokenError::Unsupported);
            }
            let kind = device.kind();
            if let Some(mut options) = choices.take() {
                options.selected = Some(item.info().path);
                if let Some(current) = options
                    .devices
                    .iter_mut()
                    .find(|d| Some(&d.path) == options.selected.as_ref())
                {
                    current.kind = kind;
                }
                send(sock, &TokenEvent::Choices(options)).map_err(TokenError::Other)?;
            }
            send(sock, &TokenEvent::Using(kind)).map_err(TokenError::Other)?;
            return Ok(device);
        }
        if no_wait || Instant::now() >= deadline {
            return Err(TokenError::NoKey);
        }
        if !said {
            send(sock, &TokenEvent::Insert).map_err(TokenError::Other)?;
            said = true;
        }
        thread::sleep(Duration::from_millis(250));
    }
}

type Pin = Zeroizing<Vec<u8>>;

/// The PIN as a C string, wiped once it is dropped.
fn pin_of(pin: Option<&[u8]>) -> Result<Option<PinString>, TokenError> {
    let Some(pin) = pin else { return Ok(None) };
    let mut bytes: Pin = Zeroizing::new(Vec::with_capacity(pin.len() + 1));
    bytes.extend_from_slice(pin);
    if bytes.contains(&0) {
        return Err(TokenError::Other("a NUL in the PIN".into()));
    }
    bytes.push(0);
    Ok(Some(PinString(bytes)))
}

/// A NUL-terminated PIN that is wiped when dropped.
struct PinString(Pin);

impl std::ops::Deref for PinString {
    type Target = std::ffi::CStr;
    fn deref(&self) -> &std::ffi::CStr {
        std::ffi::CStr::from_bytes_with_nul(&self.0).expect("checked above")
    }
}

fn send(sock: BorrowedFd<'_>, event: &TokenEvent) -> Result<(), String> {
    let payload = frame::encode(event).map_err(|e| e.to_string())?;
    frame::send(sock, &payload, None).map_err(|e| e.to_string())
}

/// No core dumps and no ptrace by the user's other programs: the helper
/// holds the PIN and, for a moment, the hmac-secret output.
fn harden() {
    // SAFETY: two settings of this process; the limit struct lives on this
    // stack.
    unsafe {
        let no: libc::c_ulong = 0;
        libc::prctl(libc::PR_SET_DUMPABLE, no, no, no, no);
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaultd_proto::token::{DeviceInfo, KeyKind};

    #[test]
    fn cached_choices_respect_enrollment_and_explicit_routes() {
        let reader = DeviceInfo {
            path: "/dev/hidraw1".into(),
            product: "YubiKey FIDO+CCID".into(),
            kind: KeyKind::Hardware,
        };
        let phone = DeviceInfo {
            path: "/dev/hidraw2".into(),
            product: "nod (Face ID)".into(),
            kind: KeyKind::FaceId,
        };
        let hints = [
            KeyHint {
                product: reader.product.clone(),
                kind: KeyKind::Fingerprint,
                added: Some(1),
                last_used: Some(2),
            },
            KeyHint {
                product: phone.product.clone(),
                kind: KeyKind::FaceId,
                added: Some(3),
                last_used: None,
            },
        ];
        let devices = vec![reader.clone(), phone.clone()];
        let one = preview(devices.clone(), &hints[..1], None).unwrap();
        assert_eq!(one.devices.len(), 1);
        assert_eq!(one.prompt_kind(), KeyKind::Fingerprint);
        let both = preview(devices.clone(), &hints, None).unwrap();
        assert_eq!(both.prompt_kind(), KeyKind::FaceId);
        let pinned = preview(devices.clone(), &hints, Some(&reader.path)).unwrap();
        assert_eq!(pinned.prompt_kind(), KeyKind::Fingerprint);
        assert!(preview(devices.clone(), &hints, Some("/dev/missing")).is_none());
        assert!(preview(devices, &hints[..1], Some("nod")).is_none());
    }
}
