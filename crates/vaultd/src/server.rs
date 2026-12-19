//! The socket: one thread per connection, one request at a time on each,
//! with events for the client sent in between.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use vaultd_proto::frame;
use vaultd_proto::{
    Call, Channel, Envelope, ErrorBody, ErrorCode, EventFrame, MAX_REPLY, Outcome, Response,
};

use crate::core::{Caller, Core, Session};
use crate::crypto;
use crate::error::{Error, Result};
use crate::events::{self, Sink};
use crate::subject::{self, Subject};

/// Connections at once: in all, and from one process. A program that
/// leaks connections, or opens them in a loop, runs out of its own and
/// leaves the rest to everyone else.
const MAX_CONNECTIONS: usize = 128;
const MAX_PER_PROCESS: usize = 32;

/// How many connections are open, and whose they are.
#[derive(Default)]
pub(crate) struct Places {
    taken: usize,
    by_process: HashMap<u32, usize>,
}

/// One of a number of places for connections, given back when dropped.
pub(crate) struct Slot {
    places: Arc<Mutex<Places>>,
    pid: u32,
}

impl Slot {
    /// A place for a connection from process `pid`, or why there is none.
    fn take(places: &Arc<Mutex<Places>>, pid: u32) -> std::result::Result<Slot, &'static str> {
        Slot::take_of(places, pid, MAX_CONNECTIONS, MAX_PER_PROCESS)
    }

    /// The same, of `most` places in all and `own` for one process.
    pub(crate) fn take_of(
        places: &Arc<Mutex<Places>>,
        pid: u32,
        most: usize,
        own: usize,
    ) -> std::result::Result<Slot, &'static str> {
        let mut all = places.lock().unwrap_or_else(PoisonError::into_inner);
        if all.by_process.get(&pid).copied().unwrap_or(0) >= own {
            return Err("this process has too many connections open");
        }
        if all.taken >= most {
            return Err("too many connections are open");
        }
        all.taken += 1;
        *all.by_process.entry(pid).or_default() += 1;
        Ok(Slot {
            places: Arc::clone(places),
            pid,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut all = self.places.lock().unwrap_or_else(PoisonError::into_inner);
        all.taken = all.taken.saturating_sub(1);
        if let Some(own) = all.by_process.get_mut(&self.pid) {
            *own = own.saturating_sub(1);
            if *own == 0 {
                all.by_process.remove(&self.pid);
            }
        }
    }
}

/// A socket to [`serve`] on, set up before the first client can reach it
/// to say who wrote each request.
pub fn listen(path: impl AsRef<Path>) -> io::Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    frame::tell_senders(listener.as_fd())?;
    Ok(listener)
}

/// Accepts connections until the listener fails.
pub fn serve(listener: UnixListener, core: Arc<Core>) -> io::Result<()> {
    serve_for(listener, core, false)
}

/// Like [`serve`], on the socket that answers root and nobody else. A
/// core that keeps the store for another user has one, for what takes
/// more than the store's password there.
pub fn serve_root(listener: UnixListener, core: Arc<Core>) -> io::Result<()> {
    serve_for(listener, core, true)
}

fn serve_for(listener: UnixListener, core: Arc<Core>, admin: bool) -> io::Result<()> {
    // For a listener that was made elsewhere, such as one the service
    // manager passed in.
    frame::tell_senders(listener.as_fd())?;
    let places = Arc::new(Mutex::new(Places::default()));
    loop {
        let (stream, _) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        // Counted by the process that called connect(). Who a connection
        // speaks for is settled later and by other means.
        let Ok(pid) = subject::peer_pid(stream.as_fd()) else {
            continue;
        };
        let slot = match Slot::take(&places, pid) {
            Ok(slot) => slot,
            Err(why) => {
                let _ = turn_away(stream.as_fd(), ErrorCode::RateLimited, why);
                continue;
            }
        };
        let core = Arc::clone(&core);
        // The slot travels with the closure, so it is freed when the thread
        // ends and also when the thread could not be started.
        let spawned = thread::Builder::new()
            .name("connection".into())
            .spawn(move || {
                let _slot = slot;
                match connection(&stream, &core, admin) {
                    Ok(()) => {}
                    // A client that goes away mid-request is not news.
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::UnexpectedEof
                        ) => {}
                    Err(err) => eprintln!("vaultd: connection closed: {err}"),
                }
            });
        if let Err(err) = spawned {
            eprintln!("vaultd: cannot start a connection thread: {err}");
        }
    }
}

/// A caller has to be a live process of the store's owner.
pub(crate) fn admit(subject: &Subject, owner: u32) -> Result<()> {
    if subject
        .flags
        .iter()
        .any(|flag| matches!(*flag, "exited" | "no-pidfd-info"))
    {
        return Err(Error::Denied("the calling process has exited".into()));
    }
    if subject.uid != owner {
        return Err(Error::Denied(
            "the caller is not running as the user this socket serves".into(),
        ));
    }
    Ok(())
}

fn connection(stream: &UnixStream, core: &Core, admin: bool) -> io::Result<()> {
    let sock = stream.as_fd();
    // Who may speak here is settled by who they are and not by the mode
    // of the socket's file.
    let expected = if admin { 0 } else { core.inspector().owner() };
    if subject::peer_uid(sock)? != expected {
        // Root's socket tells the user who came to it what to do instead.
        // The core's own socket says nothing to other users: nothing of
        // the store is theirs to know about, its existence included.
        if admin {
            return turn_away(
                sock,
                ErrorCode::Denied,
                "only root can use this socket. Run the command with sudo.",
            );
        }
        return Ok(());
    }
    // A connection made before its listener was told to takes after the
    // listener as it was then. What was written before it was accepted
    // has its sender noted all the same.
    frame::tell_senders(sock)?;
    let mut session = if admin {
        Session::admin(Sink::new()?)
    } else {
        Session::new(Sink::new()?)
    };
    let result = converse(sock, core, &mut session);
    core.disconnect(&session);
    result
}

/// Tells a client why it is being disconnected.
fn turn_away(sock: BorrowedFd<'_>, code: ErrorCode, why: &str) -> io::Result<()> {
    let reply = frame::encode(&Response {
        id: 0,
        outcome: Outcome::Err(ErrorBody::new(code, why)),
    })?;
    frame::send(sock, &reply, None)
}

/// Answers requests and passes on events until the client leaves.
///
/// This thread is the only writer the socket has: the core queues events and
/// they are sent from here, between requests, so a response is never
/// interleaved with one and a client that stops reading stalls nobody else.
fn converse(sock: BorrowedFd<'_>, core: &Core, session: &mut Session) -> io::Result<()> {
    // The process the connection belongs to: whoever wrote its first
    // request. Not whoever called connect(): that process may have handed
    // the socket to another and become a program the store trusts, and
    // the kernel would go on naming it.
    let mut owner: Option<OwnedFd> = None;
    // The program that process ran when it was greeted, and what it has
    // to send back to show that it read the greeting as that program.
    // Who asks is looked at when a request is handled, which can be long
    // after it was written: a process can write its requests and become
    // a program the store trusts before the core gets to them. So the
    // connection is one program's as well as one process's, and it ends
    // when the process runs another.
    //
    // A program the core cannot read (another user's without the
    // capability, or one that hides itself) is pinned as that: it has no
    // identity to lend, and turning into one that can be read is a change
    // like any other.
    let mut program: Option<Option<(u64, u64)>> = None;
    let mut token: Option<String> = None;
    loop {
        for event in session.sink().take() {
            frame::send(sock, &frame::encode(&EventFrame { event })?, None)?;
        }
        if session.sink().overflowed() {
            // Events were lost, and with them the client's picture of the
            // store. It finds out by being disconnected.
            return Ok(());
        }
        let mut fds = [
            events::pollfd(sock),
            events::pollfd(session.sink().wake_fd()),
        ];
        events::poll(&mut fds, -1)?;
        if fds[0].revents == 0 {
            continue;
        }

        let Some(mut request) = frame::recv(sock)? else {
            return Ok(());
        };
        // One connection, one process. A request written by another one,
        // such as a child that inherited the socket, ends it: what was
        // established on the connection, the password above all, was
        // established for its owner.
        let Some(sender) = request.sender.take() else {
            return turn_away(
                sock,
                ErrorCode::Denied,
                "the kernel did not identify the sender of this request",
            );
        };
        match &owner {
            None => owner = Some(sender),
            Some(owner) if subject::same_process(owner.as_fd(), sender.as_fd()) => {}
            Some(_) => {
                return turn_away(
                    sock,
                    ErrorCode::Denied,
                    "this connection was opened by another process",
                );
            }
        }
        let Some(peer) = owner.as_ref().map(AsFd::as_fd) else {
            return Ok(());
        };
        let Ok(Envelope {
            id,
            portal_app,
            portal_owner,
            call,
        }) = frame::decode::<Envelope>(&request.payload)
        else {
            return turn_away(sock, ErrorCode::Invalid, "malformed request");
        };
        let method = call.name();
        let shows = matches!(call, Call::ShowConsent);
        let greets = matches!(call, Call::Hello(_));
        if let Some(expected) = token.take() {
            // Nothing else is handled before the greeting came back. A
            // program that was exec'd into does not know to send it, and
            // the one that does know wrote it after it was greeted.
            let confirmed = matches!(&call, Call::Confirm(confirm)
                if crypto::mac_eq(confirm.token.as_bytes(), expected.as_bytes()));
            if !confirmed || Some(core.inspector().program(peer)) != program {
                return turn_away(
                    sock,
                    ErrorCode::Denied,
                    "the Hello token was not confirmed by the program that sent Hello",
                );
            }
            let reply = frame::encode(&Response {
                id,
                outcome: Outcome::Ok(vaultd_proto::Reply::Done),
            })?;
            frame::send(sock, &reply, None)?;
            continue;
        }

        // Inspected again for every request: the process may have exec'd
        // something else since the last one.
        let peer_subject = core.inspector().inspect(peer);
        let forwarded = match (&request.fd, session.channel()) {
            (Some(fd), Channel::Relayed) => Some((core.inspector().inspect(fd.as_fd()), fd)),
            _ => None,
        };
        let caller = match &forwarded {
            Some((subject, fd)) => Caller {
                subject,
                pidfd: fd.as_fd(),
                relayer: Some(&peer_subject),
                file: None,
                portal_app: portal_app.as_deref(),
                portal_owner,
            },
            None => Caller {
                subject: &peer_subject,
                pidfd: peer,
                relayer: None,
                file: match session.channel() {
                    Channel::Direct => request.fd.as_ref().map(|fd| fd.as_fd()),
                    Channel::Relayed => None,
                },
                portal_app: portal_app.as_deref(),
                portal_owner,
            },
        };

        // After the look at the process, not before: had it become another
        // program in between, the look would have been at that one.
        if program.is_some_and(|pinned| core.inspector().program(peer) != pinned) {
            return turn_away(
                sock,
                ErrorCode::Denied,
                "the process on this connection now runs a different program than the one that opened it",
            );
        }

        let owner = if session.is_admin() {
            0
        } else {
            core.inspector().owner()
        };
        let result = admit(&peer_subject, owner)
            .and_then(|()| admit(caller.subject, owner))
            .and_then(|()| core.dispatch(session, &caller, call));
        let reply_ok = Some(result.is_ok());
        let outcome = match result {
            Ok(vaultd_proto::Reply::Hello(mut hello)) if greets => {
                let mut bytes = [0u8; 16];
                vaultd_proto::random_bytes(&mut bytes);
                hello.token = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                token = Some(hello.token.clone());
                program = Some(core.inspector().program(peer));
                Outcome::Ok(vaultd_proto::Reply::Hello(hello))
            }
            Ok(reply) => Outcome::Ok(reply),
            Err(err) => {
                if err.is_internal() {
                    eprintln!("vaultd: {method} failed: {err}");
                }
                Outcome::Err(err.body())
            }
        };
        // An answer can be a list of everything in the store, and how
        // long that is depends on what programs have put there. One that
        // is too long even so is a refusal, not the end of the connection.
        let reply = match frame::encode_large(&Response { id, outcome }) {
            Ok(reply) if reply.len() <= MAX_REPLY => reply,
            Ok(_) => frame::encode(&Response {
                id,
                outcome: Outcome::Err(ErrorBody::new(
                    ErrorCode::Invalid,
                    "the reply is too long to send. Request fewer items at a time.",
                )),
            })?,
            Err(err) => return Err(err),
        };
        let accepted = matches!(reply_ok, Some(true));
        frame::send(sock, &reply, None)?;
        if shows && accepted {
            // What comes next on this connection is the prompt's talk
            // with the core, which is not this thread's to read.
            core.attach_prompt(UnixStream::from(sock.try_clone_to_owned()?));
            return Ok(());
        }
    }
}
