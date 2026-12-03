//! Memory for long-lived keys.
//!
//! Keys are kept in one `memfd_secret` mapping. Such pages are removed from
//! the kernel's direct map, never reach swap or a core dump, and cannot be
//! read through ptrace or `process_vm_readv` even by root-owned debuggers.
//! Where the syscall is unavailable the arena falls back to locked,
//! non-dumpable anonymous memory.

use std::ptr;
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;

/// 4096 key slots. Collections each hold one; everything else is transient.
const ARENA_BYTES: usize = 128 * 1024;

struct Arena {
    base: *mut u8,
    free: Mutex<Vec<u32>>,
    secret: bool,
}

// SAFETY: `base` points at a mapping that lives for the whole process. Slots
// are handed out through the mutex-protected free list, so two keys never
// alias, and a slot is only written before its `Key` is shared.
unsafe impl Send for Arena {}
unsafe impl Sync for Arena {}

static ARENA: OnceLock<Arena> = OnceLock::new();

fn arena() -> &'static Arena {
    ARENA.get_or_init(|| {
        let (base, secret) = match map_secret() {
            Some(base) => (base, true),
            None => (map_locked(), false),
        };
        // A forked child (the prompter, before it execs) must not inherit keys.
        // SAFETY: `base` is a live mapping of ARENA_BYTES.
        unsafe { libc::madvise(base.cast(), ARENA_BYTES, libc::MADV_DONTFORK) };
        let slots = (ARENA_BYTES / KEY_LEN) as u32;
        Arena {
            base,
            free: Mutex::new((0..slots).rev().collect()),
            secret,
        }
    })
}

fn map_secret() -> Option<*mut u8> {
    // SAFETY: plain syscalls on a descriptor this function owns. The mapping
    // outlives the descriptor.
    unsafe {
        let fd = libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) as libc::c_int;
        if fd < 0 {
            return None;
        }
        let mapped = if libc::ftruncate(fd, ARENA_BYTES as libc::off_t) == 0 {
            libc::mmap(
                ptr::null_mut(),
                ARENA_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        } else {
            libc::MAP_FAILED
        };
        libc::close(fd);
        (mapped != libc::MAP_FAILED).then_some(mapped.cast())
    }
}

fn map_locked() -> *mut u8 {
    // SAFETY: an anonymous private mapping with no address hint.
    unsafe {
        let mapped = libc::mmap(
            ptr::null_mut(),
            ARENA_BYTES,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert!(mapped != libc::MAP_FAILED, "cannot map memory for keys");
        // Best effort: either call can fail under a tight RLIMIT_MEMLOCK.
        libc::mlock(mapped, ARENA_BYTES);
        libc::madvise(mapped, ARENA_BYTES, libc::MADV_DONTDUMP);
        mapped.cast()
    }
}

/// Whether keys are held in `memfd_secret` memory.
pub fn is_secret_memory() -> bool {
    arena().secret
}

/// A 256-bit key living in the arena. Wiped when dropped.
pub struct Key {
    slot: u32,
}

impl Key {
    fn alloc() -> (Key, &'static mut [u8; KEY_LEN]) {
        let arena = arena();
        let slot = arena
            .free
            .lock()
            .expect("key arena lock")
            .pop()
            .expect("key arena exhausted");
        // SAFETY: the slot was just taken from the free list, so nothing else
        // refers to these 32 bytes; they lie inside the mapping.
        let bytes = unsafe {
            &mut *arena
                .base
                .add(slot as usize * KEY_LEN)
                .cast::<[u8; KEY_LEN]>()
        };
        (Key { slot }, bytes)
    }

    pub fn random() -> Key {
        let (key, bytes) = Key::alloc();
        vaultd_proto::random_bytes(bytes);
        key
    }

    /// Copies `bytes` into the arena. The caller wipes its own copy.
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Key {
        let (key, slot) = Key::alloc();
        slot.copy_from_slice(bytes);
        key
    }

    /// Lets `fill` write the key in place, so it never exists outside the arena.
    pub fn fill_with<E>(fill: impl FnOnce(&mut [u8; KEY_LEN]) -> Result<(), E>) -> Result<Key, E> {
        let (key, slot) = Key::alloc();
        // On error `key` is dropped here, which wipes and frees the slot.
        fill(slot)?;
        Ok(key)
    }

    pub fn expose(&self) -> &[u8; KEY_LEN] {
        // SAFETY: the slot belongs to this key until it is dropped, and is
        // not written after construction.
        unsafe {
            &*arena()
                .base
                .add(self.slot as usize * KEY_LEN)
                .cast::<[u8; KEY_LEN]>()
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        let arena = arena();
        // SAFETY: the slot is still owned by this key.
        let bytes = unsafe {
            &mut *arena
                .base
                .add(self.slot as usize * KEY_LEN)
                .cast::<[u8; KEY_LEN]>()
        };
        bytes.zeroize();
        arena.free.lock().expect("key arena lock").push(self.slot);
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_distinct() {
        let a = Key::random();
        let b = Key::random();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(a.expose(), &[0u8; KEY_LEN]);
    }

    #[test]
    fn a_dropped_key_is_wiped() {
        let key = Key::from_bytes(&[9u8; KEY_LEN]);
        assert_eq!(key.expose(), &[9u8; KEY_LEN]);
        let slot = key.slot;
        drop(key);

        // Another test may already have taken the slot for a random key, but
        // the old contents must be gone either way.
        // SAFETY: test-only peek at a slot inside the live mapping.
        let freed = unsafe {
            &*arena()
                .base
                .add(slot as usize * KEY_LEN)
                .cast::<[u8; KEY_LEN]>()
        };
        assert_ne!(freed, &[9u8; KEY_LEN]);
    }

    #[test]
    fn fill_with_propagates_failure() {
        let result: Result<Key, &str> = Key::fill_with(|_| Err("no"));
        assert_eq!(result.unwrap_err(), "no");
        let key = Key::fill_with(|bytes| {
            bytes.fill(3);
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(key.expose(), &[3u8; KEY_LEN]);
    }
}
