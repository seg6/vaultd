//! Events on their way to a connection.
//!
//! The core never writes to a client's socket itself: a client that stops
//! reading would stall whoever happened to cause the event. Instead each
//! connection owns a bounded queue. The core adds to it and nudges the
//! connection's thread, which is the only writer its socket has. A connection
//! that lets its queue fill up is closed.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use vaultd_proto::Event;

const MAX_QUEUED: usize = 256;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct Inner {
    id: u64,
    queue: Mutex<VecDeque<Event>>,
    /// An eventfd, readable while the queue has something in it.
    wake: OwnedFd,
    overflowed: AtomicBool,
}

/// The sending side of one connection's event queue.
#[derive(Clone)]
pub struct Sink(Arc<Inner>);

impl Sink {
    pub fn new() -> io::Result<Sink> {
        // SAFETY: eventfd takes no pointers; the result is checked.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Sink(Arc::new(Inner {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            queue: Mutex::new(VecDeque::new()),
            // SAFETY: a fresh descriptor nothing else owns.
            wake: unsafe { OwnedFd::from_raw_fd(fd) },
            overflowed: AtomicBool::new(false),
        })))
    }

    /// Identifies the connection for as long as the process runs.
    pub fn id(&self) -> u64 {
        self.0.id
    }

    /// Queues an event. Never blocks.
    pub fn push(&self, event: Event) {
        {
            let mut queue = self.0.queue.lock().expect("event queue lock");
            if queue.len() >= MAX_QUEUED {
                self.0.overflowed.store(true, Ordering::Relaxed);
            } else {
                queue.push_back(event);
            }
        }
        let one = 1u64.to_ne_bytes();
        // SAFETY: writes eight bytes from a live buffer. The only failure is
        // a counter that is already at its maximum, which still wakes.
        unsafe { libc::write(self.0.wake.as_raw_fd(), one.as_ptr().cast(), one.len()) };
    }

    /// Readable when [`Sink::take`] has something to return.
    pub fn wake_fd(&self) -> BorrowedFd<'_> {
        self.0.wake.as_fd()
    }

    /// Everything queued so far.
    pub fn take(&self) -> Vec<Event> {
        let mut counter = [0u8; 8];
        // SAFETY: reads eight bytes into a live buffer; the descriptor is
        // non-blocking, so an empty counter returns at once.
        unsafe {
            libc::read(
                self.0.wake.as_raw_fd(),
                counter.as_mut_ptr().cast(),
                counter.len(),
            )
        };
        self.0
            .queue
            .lock()
            .expect("event queue lock")
            .drain(..)
            .collect()
    }

    /// The connection fell too far behind and lost events.
    pub fn overflowed(&self) -> bool {
        self.0.overflowed.load(Ordering::Relaxed)
    }
}

/// An entry for [`poll`] that waits for `fd` to become readable.
pub(crate) fn pollfd(fd: BorrowedFd<'_>) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

/// Waits until one of `fds` is ready or `timeout` milliseconds have passed;
/// a negative timeout waits without limit. Returns how many are ready.
pub(crate) fn poll(fds: &mut [libc::pollfd], timeout: i32) -> io::Result<usize> {
    loop {
        // SAFETY: the pointer and length describe the live slice.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if ready >= 0 {
            return Ok(ready as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readable(fd: BorrowedFd<'_>) -> bool {
        matches!(poll(&mut [pollfd(fd)], 0), Ok(1))
    }

    #[test]
    fn events_wake_the_reader_and_come_out_in_order() {
        let sink = Sink::new().unwrap();
        assert!(!readable(sink.wake_fd()));
        sink.push(Event::Locked);
        sink.push(Event::Unlocked);
        assert!(readable(sink.wake_fd()));
        let events = sink.take();
        assert!(matches!(events[..], [Event::Locked, Event::Unlocked]));
        assert!(!readable(sink.wake_fd()));
        assert!(sink.take().is_empty());
    }

    #[test]
    fn a_full_queue_is_reported_and_stays_bounded() {
        let sink = Sink::new().unwrap();
        for _ in 0..MAX_QUEUED + 10 {
            sink.push(Event::Locked);
        }
        assert!(sink.overflowed());
        assert_eq!(sink.take().len(), MAX_QUEUED);
    }

    #[test]
    fn every_sink_has_its_own_id() {
        assert_ne!(Sink::new().unwrap().id(), Sink::new().unwrap().id());
    }
}
