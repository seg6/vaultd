//! The core as another user than the one whose store it keeps.
//!
//! In system mode the core runs as a user of its own, and the store's
//! owner can then neither read its files nor touch its process. The core
//! still has to see what the owner's programs are, and the kernel shows
//! `/proc/<pid>/exe` and the rest of a process only to the process's own
//! user or to a holder of `CAP_SYS_PTRACE`. That capability would show
//! every process on the machine, so it is not asked for.
//!
//! What the kernel goes by is the reader's file-system identity, and that
//! belongs to a thread. A few threads take the owner's when the core
//! starts, which is the one thing it needs `CAP_SETUID` and `CAP_SETGID`
//! for. They inspect callers and do nothing else. Then every thread gives
//! up every capability, for good, before the first request is read.
//!
//! For a process in a user namespace of its own, which is every Flatpak
//! app and the D-Bus proxy in its sandbox, the file-system identity is not
//! enough. Such a process is not in the reader's user namespace, so the
//! kernel lets the reader look only if it is capable in the process's
//! namespace, and a reader is that only by being the namespace's owner:
//! by its effective user. So the readers take the owner's effective user
//! as well. Their real and saved user stay the core's own: a process of
//! the owner can still neither signal them nor trace them. What a process of the owner can do
//! to a thread whose effective user is theirs is lower its priority and
//! set where it runs, which slows the core down and nothing more.
//!
//! Those threads are not held to reading by Landlock, though they never
//! write: a thread under Landlock may not look at a process outside its
//! own domain at all, which is the one thing these are for. So a core
//! that was made to do what it was not written to has the owner's files
//! through them, to read and to write, as the core of user mode has.

use std::io;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

type Job = Box<dyn FnOnce() + Send>;

/// Threads that read files as the store's owner does.
pub struct Readers {
    jobs: Sender<Job>,
}

impl Readers {
    /// Starts `count` of them. Has to be called while this thread is the
    /// only one and still holds the two capabilities.
    pub fn start(uid: u32, gid: u32, count: usize) -> io::Result<Readers> {
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one reader is required",
            ));
        }
        let (jobs, queue) = mpsc::channel::<Job>();
        let queue = Arc::new(Mutex::new(queue));
        let (ready, started) = mpsc::channel();
        for _ in 0..count {
            let queue = Arc::clone(&queue);
            let ready = ready.clone();
            thread::Builder::new()
                .name("reader".into())
                .spawn(move || {
                    let taken = read_as(uid, gid).and_then(|()| give_up());
                    let fit = taken.is_ok();
                    let _ = ready.send(taken);
                    drop(ready);
                    if fit {
                        work(&queue);
                    }
                })?;
        }
        drop(ready);
        for _ in 0..count {
            started
                .recv()
                .map_err(|_| io::Error::other("a reader thread exited early"))??;
        }
        Ok(Readers { jobs })
    }

    /// Runs `job` on one of the threads and waits for what it returns.
    pub fn run<T: Send + 'static>(&self, job: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, result) = mpsc::sync_channel(1);
        self.jobs
            .send(Box::new(move || {
                let _ = done.send(job());
            }))
            .expect("the reading threads are there for as long as the core is");
        // A job that panics takes the process with it (the panic hook
        // aborts), so there is always an answer.
        result.recv().expect("a reading thread answers")
    }
}

fn work(queue: &Mutex<Receiver<Job>>) {
    loop {
        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
        match job {
            Ok(job) => job(),
            Err(_) => return,
        }
    }
}

/// Gives the calling thread the file-system identity of `uid` and `gid`,
/// and the effective user `uid`.
fn read_as(uid: u32, gid: u32) -> io::Result<()> {
    // The system calls and not the C library's functions of the same
    // names, which are free to apply a change to every thread.
    // SAFETY: system calls that take numbers and pointers to three ids
    // on this stack.
    let (fsuid, fsgid, euid) = unsafe {
        libc::syscall(libc::SYS_setfsgid, gid);
        // Sets the file-system user along with the effective one. The real
        // and the saved user are left as they are.
        let keep = libc::uid_t::MAX;
        libc::syscall(libc::SYS_setresuid, keep, uid, keep);
        let (mut real, mut effective, mut saved): (libc::uid_t, libc::uid_t, libc::uid_t) =
            (0, 0, 0);
        libc::syscall(
            libc::SYS_getresuid,
            &raw mut real,
            &raw mut effective,
            &raw mut saved,
        );
        // Neither of the file-system calls says whether it worked. Both
        // return what was set before the call, and with an id nobody has
        // they change nothing.
        (
            libc::syscall(libc::SYS_setfsuid, u32::MAX),
            libc::syscall(libc::SYS_setfsgid, u32::MAX),
            effective,
        )
    };
    if fsuid == libc::c_long::from(uid) && fsgid == libc::c_long::from(gid) && euid == uid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot read files as the store's owner: vaultd was started without \
             CAP_SETUID and CAP_SETGID",
        ))
    }
}

const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// The calling thread's capabilities: none, if everything is zero.
fn capabilities() -> io::Result<[CapData; 2]> {
    let mut header = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: the header and the two data blocks version 3 asks for.
    let rc = unsafe { libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) };
    if rc == 0 {
        Ok(data)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Takes every capability from the calling thread and sees to it that
/// neither it nor a program it starts can get one back. Threads started
/// from this one afterwards are the same.
pub fn give_up() -> io::Result<()> {
    let mut header = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let none = [CapData::default(); 2];
    let on: libc::c_ulong = 1;
    let no: libc::c_ulong = 0;
    // SAFETY: capset with the header and data version 3 asks for, and two
    // prctl calls that take numbers.
    let dropped = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            no,
            no,
            no,
        );
        libc::syscall(libc::SYS_capset, &raw mut header, none.as_ptr()) == 0
            && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, on, no, no, no) == 0
    };
    if !dropped {
        return Err(io::Error::last_os_error());
    }
    // Everything after this assumes it took.
    if capabilities()? != none {
        return Err(io::Error::other("a capability could not be dropped"));
    }
    Ok(())
}

/// Whether the calling thread holds no capability and can gain none.
pub fn powerless() -> bool {
    let no: libc::c_ulong = 0;
    // SAFETY: a prctl call that takes numbers.
    let sealed = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, no, no, no, no) } == 1;
    sealed && capabilities().is_ok_and(|held| held == [CapData::default(); 2])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_pool_is_rejected_before_starting_any_threads() {
        assert!(
            matches!(Readers::start(0, 0, 0), Err(err) if err.kind() == io::ErrorKind::InvalidInput)
        );
    }

    #[test]
    fn a_thread_that_gave_up_is_powerless_and_its_threads_are() {
        // On a thread of its own: what is given up does not come back,
        // and the other tests of this binary start programs.
        thread::spawn(|| {
            give_up().unwrap();
            assert!(powerless());
            assert!(thread::spawn(powerless).join().unwrap());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn without_the_capabilities_no_thread_reads_as_someone_else() {
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        let other = if me == 0 { 1 } else { 0 };
        thread::spawn(move || {
            give_up().unwrap();
            let err = Readers::start(other, other, 1).err().expect("refused");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn readers_run_what_they_are_given() {
        // One's own identity can be taken without any capability.
        // SAFETY: getuid and getgid have no preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let readers = Readers::start(uid, gid, 2).unwrap();
        assert_eq!(readers.run(|| 6 * 7), 42);
        assert!(readers.run(powerless));
        let exe = readers.run(|| std::fs::read_link("/proc/self/exe").is_ok());
        assert!(exe);
    }
}
