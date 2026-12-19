//! The connection to the core.
//!
//! One relayed connection carries every request. Requests are made by the
//! service's own thread; a second thread watches the socket so events arrive
//! while nothing is being asked. When the core goes away the next request
//! connects again, which also starts a socket-activated core.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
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

impl Drop for Live {
    fn drop(&mut self) {
        // Closing one descriptor is insufficient while the watcher owns another.
        let _ = self.client.shutdown();
    }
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
        owner: bool,
    ) -> Result<Reply, LinkError> {
        self.send(call, Some(pidfd), Some((app, owner)))
    }

    fn send(
        &self,
        call: Call,
        pidfd: Option<BorrowedFd<'_>>,
        app: Option<(&str, bool)>,
    ) -> Result<Reply, LinkError> {
        let mut live = self.live();
        let current = match &mut *live {
            Some(current) => current,
            None => live.insert(self.connect()?),
        };
        let result = match app {
            Some((app, owner)) => current.client.portal_call(call, pidfd, app, owner),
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
        let socket = UnixStream::connect(&self.0.path).map_err(|err| down(&err.into()))?;
        let mut client = relay(socket, CORE_ANSWERS_WITHIN).map_err(|err| down(&err))?;
        client.call(Call::Subscribe).map_err(|err| down(&err))?;
        let generation = self.0.connections.fetch_add(1, Ordering::Relaxed) + 1;
        let socket = client
            .as_fd()
            .try_clone_to_owned()
            .map_err(|err| failed(&err))?;
        let link = Arc::downgrade(&self.0);
        thread::Builder::new()
            .name("core-events".into())
            .spawn(move || Self::watch(&link, socket.as_fd(), generation))
            .map_err(|err| failed(&err))?;
        Ok(Live { client, generation })
    }

    /// Runs on its own thread for as long as one connection lives.
    fn watch(shared: &Weak<Shared>, socket: BorrowedFd<'_>, generation: u64) {
        loop {
            if readable(socket).is_err() {
                return;
            }
            // Never keep the last client alive while waiting in poll.
            let Some(link) = shared.upgrade().map(Link) else {
                return;
            };
            // A request in flight holds the lock until its response has
            // been read, so whatever is readable after this is an event or
            // the end of the connection.
            let mut live = link.live();
            let Some(current) = live.as_mut().filter(|live| live.generation == generation) else {
                return;
            };
            if link.drain(&mut current.client).is_err() {
                *live = None;
                link.lost();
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

// Set the timeouts before Hello. The session bus is served by one thread.
fn relay(socket: UnixStream, timeout: Duration) -> Result<Client, ClientError> {
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    Client::over(socket, CLIENT_NAME, Channel::Relayed).map(|(client, _)| client)
}

#[cfg(test)]
mod deadline {
    use super::*;
    use std::time::Instant;

    #[test]
    fn dropping_the_last_link_releases_the_idle_watcher() {
        use std::io::Read;
        use std::os::unix::net::UnixListener;
        use vaultd_proto::{
            HelloReply, Id, Mode, Outcome, PROTOCOL_VERSION, Response, StoreState, frame,
        };

        let path = std::env::temp_dir().join(format!("vault-link-{}", Id::random()));
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            for (id, reply) in [
                (
                    1,
                    Reply::Hello(HelloReply {
                        admin: false,
                        version: PROTOCOL_VERSION,
                        mode: Mode::User,
                        state: StoreState::Locked,
                        token: "test".into(),
                    }),
                ),
                (2, Reply::Done),
                (3, Reply::Done),
            ] {
                frame::recv(socket.as_fd()).unwrap().unwrap();
                let payload = frame::encode(&Response {
                    id,
                    outcome: Outcome::Ok(reply),
                })
                .unwrap();
                frame::send(socket.as_fd(), &payload, None).unwrap();
            }
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let (tx, _) = std::sync::mpsc::channel();
        let link = Link::new(&path, tx);
        link.reach();
        std::fs::remove_file(path).unwrap();
        assert!(link.live().is_some());
        drop(link);
        server.join().unwrap();
    }

    #[test]
    fn a_silent_peer_times_out_during_hello() {
        let (ours, _silent) = UnixStream::pair().unwrap();
        let asked = Instant::now();
        let result = relay(ours, Duration::from_millis(100));
        assert!(matches!(result, Err(ClientError::Io(err))
            if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)));
        assert!(asked.elapsed() >= Duration::from_millis(50));
        assert!(asked.elapsed() < Duration::from_secs(10));
    }
}
