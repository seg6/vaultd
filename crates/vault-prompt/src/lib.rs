//! Shared, non-persisting desktop controls.

use std::io;

/// A hint for choosing the first prompt. Only the daemon can establish
/// whether the device actually holds one of this vault's credentials.
pub fn key_present() -> bool {
    fn detect() -> io::Result<bool> {
        let mut devices = udev::Enumerator::new()?;
        devices.match_subsystem("hidraw")?;
        devices.match_property("ID_FIDO_TOKEN", "1")?;
        Ok(devices.scan_devices()?.next().is_some())
    }

    detect().unwrap_or(false)
}

pub mod field;
pub mod selection;
mod switcher;
pub mod theme;
pub mod touch;

/// Keeps the typed password out of core dumps and away from debuggers.
pub fn harden() {
    // SAFETY: two settings of this process: whether it can be dumped and
    // attached to, and how large a dump may be. Neither takes a pointer
    // beyond the limit struct, which lives on this stack.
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
