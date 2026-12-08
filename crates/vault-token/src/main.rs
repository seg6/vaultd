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
use vaultd_proto::token::{TokenError, TokenEvent, TokenRequest};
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
/// How long it waits for one of several keys to be touched.
const WAIT_FOR_CHOICE: Duration = Duration::from_secs(30);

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
        TokenRequest::Enroll {
            rp,
            user,
            challenge,
            pin,
        } => {
            let pin = pin_of(pin.as_ref().map(|p| p.expose()))?;
            let device = find(sock, &mut touch)?;
            device
                .enroll(&rp, &user, &challenge, pin.as_deref(), &mut touch)
                .map(TokenEvent::Enrolled)
        }
        TokenRequest::Assert {
            rp,
            credentials,
            challenge,
            salt,
            pin,
        } => {
            let pin = pin_of(pin.as_ref().map(|p| p.expose()))?;
            let device = find(sock, &mut touch)?;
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

/// The key to use: the one plugged in, or the one touched of several.
fn find(sock: BorrowedFd<'_>, touch: &mut dyn FnMut()) -> Result<Device, TokenError> {
    let deadline = Instant::now() + WAIT_FOR_KEY;
    let mut said = false;
    let devices = loop {
        let devices: Vec<Device> = key::plugged_in()?
            .iter()
            .filter_map(|found| Device::open(found).ok())
            .filter(Device::is_fido2)
            .collect();
        if !devices.is_empty() {
            break devices;
        }
        if Instant::now() >= deadline {
            return Err(TokenError::NoKey);
        }
        if !said {
            send(sock, &TokenEvent::Insert).map_err(TokenError::Other)?;
            said = true;
        }
        thread::sleep(Duration::from_millis(250));
    };
    if devices.len() > 1 {
        touch();
    }
    key::choose(devices, WAIT_FOR_CHOICE)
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
