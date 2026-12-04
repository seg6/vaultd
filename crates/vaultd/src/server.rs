//! The socket: one thread per connection, one request at a time on each.

use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use vaultd_proto::frame;
use vaultd_proto::{Channel, ErrorBody, ErrorCode, Outcome, Request, Response};

use crate::core::{Caller, Core, Session};
use crate::error::{Error, Result};
use crate::subject::{self, Subject};

const MAX_CONNECTIONS: usize = 128;

/// One of the [`MAX_CONNECTIONS`] places, given back when dropped.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accepts connections until the listener fails.
pub fn serve(listener: UnixListener, core: Arc<Core>) -> io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let (stream, _) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let slot = Slot(Arc::clone(&active));
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            continue;
        }
        let core = Arc::clone(&core);
        // The slot travels with the closure, so it is freed when the thread
        // ends and also when the thread could not be started.
        let spawned = thread::Builder::new()
            .name("connection".into())
            .spawn(move || {
                let _slot = slot;
                match connection(&stream, &core) {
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

fn own_uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }
}

/// A caller has to be a live process of the store's owner.
fn admit(subject: &Subject) -> Result<()> {
    if subject
        .flags
        .iter()
        .any(|flag| matches!(*flag, "exited" | "no-pidfd-info"))
    {
        return Err(Error::Denied("the calling process is gone".into()));
    }
    if subject.uid != own_uid() {
        return Err(Error::Denied(
            "the caller does not run as the store's owner".into(),
        ));
    }
    Ok(())
}

fn connection(stream: &UnixStream, core: &Core) -> io::Result<()> {
    let sock = stream.as_fd();
    if subject::peer_uid(sock)? != own_uid() {
        return Ok(());
    }
    // The process that called connect(). Whoever holds the socket later, this
    // is who the connection is attributed to.
    let peer = subject::peer_pidfd(sock)?;
    let mut session = Session::default();

    while let Some(request) = frame::recv(sock)? {
        let Ok(Request { id, call }) = frame::decode::<Request>(&request.payload) else {
            let body = ErrorBody::new(ErrorCode::Invalid, "malformed request");
            let reply = frame::encode(&Response {
                id: 0,
                outcome: Outcome::Err(body),
            })?;
            frame::send(sock, &reply, None)?;
            break;
        };
        let method = call.name();

        // Inspected again for every request: the process may have exec'd
        // something else since the last one.
        let peer_subject = core.inspector().inspect(peer.as_fd());
        let forwarded = match (&request.fd, session.channel()) {
            (Some(fd), Channel::Relayed) => Some((core.inspector().inspect(fd.as_fd()), fd)),
            _ => None,
        };
        let caller = match &forwarded {
            Some((subject, fd)) => Caller {
                subject,
                pidfd: fd.as_fd(),
                relayer: Some(&peer_subject),
            },
            None => Caller {
                subject: &peer_subject,
                pidfd: peer.as_fd(),
                relayer: None,
            },
        };

        let result = admit(&peer_subject)
            .and_then(|()| admit(caller.subject))
            .and_then(|()| core.dispatch(&mut session, &caller, call));
        let outcome = match result {
            Ok(reply) => Outcome::Ok(reply),
            Err(err) => {
                if err.is_internal() {
                    eprintln!("vaultd: {method} failed: {err}");
                }
                Outcome::Err(err.body())
            }
        };
        let reply = frame::encode(&Response { id, outcome })?;
        frame::send(sock, &reply, None)?;
    }
    Ok(())
}
