//! The connection to the core.
//!
//! One relayed connection carries every request. Requests are made by the
//! service's own thread; a second thread watches the socket so events arrive
//! while nothing is being asked. When the core goes away the next request
//! connects again, which also starts a socket-activated core.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use vaultd_proto::{Call, Channel, Client, ClientError, ErrorBody, Event, Reply};

/// Name the core logs for this client.
const CLIENT_NAME: &str = "vault-session";

/// What the core sends without being asked.
pub enum Notice {
    Event(Event),
    /// The connection ended. Requests it was still waiting on are lost.
    Lost,
}

#[derive(Debug)]
pub enum LinkError {
    /// The core cannot be reached. Why, when it is more than that nothing
    /// is listening on the socket.
    Down(Option<String>),
    /// The core answered with an error.
    Refused(ErrorBody),
}

struct Live {
    client: Client,
    /// Tells the watcher of an earlier connection that it is out of date.
    generation: u64,
}

/// What was last said about the core, so each change is said once.
const UNKNOWN: u8 = 0;
const REACHED: u8 = 1;
const LOST: u8 = 2;
const UNREACHABLE: u8 = 3;

struct Shared {
    path: PathBuf,
    live: Mutex<Option<Live>>,
    connections: AtomicU64,
    notices: Sender<Notice>,
    /// One of the states above.
    said: AtomicU8,
}

/// Why the core cannot be reached, in the words a client is given. A
/// socket that is not there or that nobody listens on needs no more words
/// than that the core is not running.
fn down(err: &ClientError) -> LinkError {
    match err {
        ClientError::Io(err)
            if matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            LinkError::Down(None)
        }
        ClientError::Io(err) => LinkError::Down(Some(err.to_string())),
        other => LinkError::Down(Some(other.to_string())),
    }
}

#[derive(Clone)]
pub struct Link(Arc<Shared>);

impl Link {
    /// Does not connect yet: the first request does.
    pub fn new(path: &Path, notices: Sender<Notice>) -> Link {
        Link(Arc::new(Shared {
            path: path.to_owned(),
            live: Mutex::new(None),
            connections: AtomicU64::new(0),
            notices,
            said: AtomicU8::new(UNKNOWN),
        }))
    }

    /// Connects now rather than with the first request, so that a core
    /// that is not there is said at once, and its events are heard from
    /// the start.
    pub fn reach(&self) {
        let mut live = self.live();
        if live.is_none()
            && let Ok(connected) = self.connect()
        {
            *live = Some(connected);
        }
    }

    /// Says in the log when the core comes and goes: once each time, not
    /// for every request that finds it gone.
    fn say(&self, now: u8, err: Option<&LinkError>) {
        let before = self.0.said.swap(now, Ordering::Relaxed);
        if before == now {
            return;
        }
        let path = self.0.path.display();
        match now {
            REACHED if before != UNKNOWN => {
                eprintln!("vault-session: connected to vaultd at {path} again");
            }
            LOST => eprintln!(
                "vault-session: lost the connection to vaultd, the next request connects again"
            ),
            UNREACHABLE => {
                let why = match err {
                    Some(LinkError::Down(Some(why))) => format!(" ({why})"),
                    _ => String::new(),
                };
                eprintln!(
                    "vault-session: cannot reach vaultd at {path}{why}. Requests fail until it is \
                     running."
                );
            }
            _ => {}
        }
    }

    /// The connection ended under a request or the watcher.
    fn lost(&self) {
        self.say(LOST, None);
        self.notify(Notice::Lost);
    }

    /// The core's socket.
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    fn live(&self) -> MutexGuard<'_, Option<Live>> {
        self.0.live.lock().expect("core link lock")
    }

    fn notify(&self, notice: Notice) {
        // The receiver only goes away when the service is shutting down.
        let _ = self.0.notices.send(notice);
    }

    /// Sends one request, for the process behind `pidfd` or, without one,
    /// for this service itself.
    pub fn call(&self, call: Call, pidfd: Option<BorrowedFd<'_>>) -> Result<Reply, LinkError> {
        self.send(call, pidfd, None)
    }

    /// Sends one request that xdg-desktop-portal, the process behind
    /// `pidfd`, makes for the Flatpak or snap app `app`.
    pub fn call_for_portal_app(
        &self,
        call: Call,
        pidfd: BorrowedFd<'_>,
        app: &str,
    ) -> Result<Reply, LinkError> {
        self.send(call, Some(pidfd), Some(app))
    }

    fn send(
        &self,
        call: Call,
        pidfd: Option<BorrowedFd<'_>>,
        app: Option<&str>,
    ) -> Result<Reply, LinkError> {
        let mut live = self.live();
        if live.is_none() {
            *live = Some(self.connect()?);
        }
        let current = live.as_mut().expect("connected above");
        let result = match app {
            Some(app) => current.client.call_for_portal_app(call, pidfd, app),
            None => current.client.call_with_fd(call, pidfd),
        };
        // Events that arrived ahead of the response sit in the client now,
        // where the watcher cannot see them.
        let drained = match &result {
            Err(ClientError::Io(_) | ClientError::Protocol(_)) => Ok(()),
            _ => self.drain(&mut current.client),
        };
        match (result, drained) {
            (Ok(reply), Ok(())) => Ok(reply),
            (Err(ClientError::Server(body)), Ok(())) => Err(LinkError::Refused(body)),
            (Err(err), _) | (_, Err(err)) => {
                *live = None;
                self.lost();
                Err(down(&err))
            }
        }
    }

    /// Passes on every event that can be had without waiting.
    fn drain(&self, client: &mut Client) -> Result<(), ClientError> {
        while let Some(event) = client.next_event(Some(Duration::ZERO))? {
            self.notify(Notice::Event(event));
        }
        Ok(())
    }

    fn connect(&self) -> Result<Live, LinkError> {
        let connected = self.try_connect();
        match &connected {
            Ok(_) => self.say(REACHED, None),
            Err(err) => self.say(UNREACHABLE, Some(err)),
        }
        connected
    }

    fn try_connect(&self) -> Result<Live, LinkError> {
        let failed = |err: &dyn std::fmt::Display| LinkError::Down(Some(err.to_string()));
        let (mut client, _) = Client::connect_on(&self.0.path, CLIENT_NAME, Channel::Relayed)
            .map_err(|err| down(&err))?;
        within(client.as_fd(), CORE_ANSWERS_WITHIN).map_err(|err| failed(&err))?;
        client.call(Call::Subscribe).map_err(|err| down(&err))?;
        let generation = self.0.connections.fetch_add(1, Ordering::Relaxed) + 1;
        let socket = client
            .as_fd()
            .try_clone_to_owned()
            .map_err(|err| failed(&err))?;
        let link = self.clone();
        thread::Builder::new()
            .name("core-events".into())
            .spawn(move || link.watch(socket, generation))
            .map_err(|err| failed(&err))?;
        Ok(Live { client, generation })
    }

    /// How long this service waits for the core to answer one request.
    #[cfg(test)]
    pub(crate) const ANSWERS_WITHIN: Duration = CORE_ANSWERS_WITHIN;

    /// Runs on its own thread for as long as one connection lives.
    fn watch(&self, socket: OwnedFd, generation: u64) {
        loop {
            if readable(socket.as_fd()).is_err() {
                return;
            }
            // A request in flight holds the lock until its response has
            // been read, so whatever is readable after this is an event or
            // the end of the connection.
            let mut live = self.live();
            let Some(current) = live.as_mut().filter(|live| live.generation == generation) else {
                return;
            };
            if self.drain(&mut current.client).is_err() {
                *live = None;
                self.lost();
                return;
            }
        }
    }
}

/// Waits until `fd` has something to read or has been closed by the peer.
fn readable(fd: BorrowedFd<'_>) -> io::Result<()> {
    loop {
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd that lives across the call.
        if unsafe { libc::poll(&mut poll, 1, -1) } >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// The longest the core takes over one request with room to spare: the
/// slowest are an unlock, which hashes the password, and bringing a whole
/// keyring over. Nothing the core is asked here waits for the user.
const CORE_ANSWERS_WITHIN: Duration = Duration::from_secs(120);

/// Bounds every send and receive on `socket`. This service answers the
/// whole session bus from one thread, and a core that stopped answering
/// would stop it with it: every program that keeps a password would hang
/// in its call. After the wait the request fails, the connection is
/// dropped, and the next request makes a new one.
fn within(socket: BorrowedFd<'_>, wait: Duration) -> io::Result<()> {
    let wait = libc::timeval {
        tv_sec: wait.as_secs() as libc::time_t,
        tv_usec: 0,
    };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: the option takes a timeval, which `wait` is for the
        // length given.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const wait).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod deadline {
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    use super::*;

    #[test]
    fn a_peer_that_says_nothing_is_not_waited_for_forever() {
        let (ours, _silent) = UnixStream::pair().unwrap();
        within(ours.as_fd(), Duration::from_secs(1)).unwrap();
        let asked = Instant::now();
        assert!(vaultd_proto::frame::recv_reply(ours.as_fd()).is_err());
        assert!(asked.elapsed() >= Duration::from_millis(900));
        assert!(asked.elapsed() < Duration::from_secs(10));
        assert!(Link::ANSWERS_WITHIN >= Duration::from_secs(30));
    }
}
