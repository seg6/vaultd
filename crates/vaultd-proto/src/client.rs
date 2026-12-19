//! A blocking client for the core protocol.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::frame;
use crate::{
    Call, Channel, Confirm, ConsentInfo, Envelope, ErrorBody, Event, Hello, HelloReply, Id,
    Incoming, PROTOCOL_VERSION, Reply, Request,
};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot communicate with vaultd: {0}")]
    Io(#[from] io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("{}", .0.msg)]
    Server(ErrorBody),
}

pub struct Client {
    sock: UnixStream,
    next_id: u64,
    /// Events that arrived while a response was being waited for.
    events: VecDeque<Event>,
}

impl AsFd for Client {
    /// The socket, for a caller that waits on several things at once. When
    /// it is readable, [`Client::next_event`] has something to return.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.sock.as_fd()
    }
}

impl Client {
    /// Returns None if another writer invalidated a page. No partial result escapes.
    pub fn inventory(&mut self) -> Result<Option<Vec<crate::ItemRef>>, ClientError> {
        let mut query = crate::InventoryQuery::default();
        let mut items = Vec::new();
        loop {
            let page = match self.call(Call::Inventory(query))? {
                Reply::Inventory(page) => page,
                Reply::InventoryChanged => return Ok(None),
                other => return Err(unexpected(&other)),
            };
            let last = page.items.last().map(|item| item.id);
            items.extend(page.items);
            if !page.more {
                return Ok(Some(items));
            }
            if last.is_none() {
                return Err(ClientError::Protocol("Empty continuation page".into()));
            }
            query = crate::InventoryQuery {
                after: last,
                revision: Some(page.revision),
            };
        }
    }

    pub fn delete_if_current(&mut self, item: &crate::ItemRef) -> Result<(), ClientError> {
        let revision = item
            .revision
            .ok_or_else(|| ClientError::Protocol("Missing item revision".into()))?;
        match self.call(Call::DeleteIfCurrent(crate::ItemRevision {
            id: item.id,
            revision,
        }))? {
            Reply::Done => Ok(()),
            other => Err(unexpected(&other)),
        }
    }

    /// Connects and introduces the client on the direct channel.
    pub fn connect(path: &Path, name: &str) -> Result<(Self, HelloReply), ClientError> {
        Client::connect_on(path, name, Channel::Direct)
    }

    /// Connects on a chosen channel. On [`Channel::Relayed`] each request
    /// made for another process carries that process's pidfd.
    pub fn connect_on(
        path: &Path,
        name: &str,
        channel: Channel,
    ) -> Result<(Self, HelloReply), ClientError> {
        Client::over(UnixStream::connect(path)?, name, channel)
    }

    /// Introduces the client on a connection that already exists.
    pub fn over(
        sock: UnixStream,
        name: &str,
        channel: Channel,
    ) -> Result<(Self, HelloReply), ClientError> {
        Self::introduce(sock, name, channel, Duration::from_secs(30))
    }

    fn introduce(
        sock: UnixStream,
        name: &str,
        channel: Channel,
        timeout: Duration,
    ) -> Result<(Self, HelloReply), ClientError> {
        // Bound both handshake messages, even for clients that then wait
        // indefinitely for events. Preserve tighter caller-supplied limits.
        let read = sock.read_timeout()?;
        let write = sock.write_timeout()?;
        sock.set_read_timeout(Some(read.unwrap_or(timeout).min(timeout)))?;
        sock.set_write_timeout(Some(write.unwrap_or(timeout).min(timeout)))?;
        let mut client = Client {
            sock,
            next_id: 1,
            events: VecDeque::new(),
        };
        let reply = client
            .call(Call::Hello(Hello {
                version: PROTOCOL_VERSION,
                channel,
                client: name.to_owned(),
            }))
            .map_err(another_install)?;
        let hello = match reply {
            Reply::Hello(hello) => hello,
            other => return Err(unexpected(&other)),
        };
        match client.call(Call::Confirm(Confirm {
            token: hello.token.clone(),
        }))? {
            Reply::Done => {
                client.sock.set_read_timeout(read)?;
                client.sock.set_write_timeout(write)?;
                Ok((client, hello))
            }
            other => Err(unexpected(&other)),
        }
    }

    /// Wake readers of duplicated descriptors before retiring this connection.
    pub fn shutdown(&self) -> io::Result<()> {
        self.sock.shutdown(std::net::Shutdown::Both)
    }

    /// The connection itself, for a client whose requests are done with
    /// and that speaks something else on it from here on.
    pub fn into_socket(self) -> UnixStream {
        self.sock
    }

    /// Sends one request and waits for its response.
    pub fn call(&mut self, call: Call) -> Result<Reply, ClientError> {
        self.call_with_fd(call, None)
    }

    /// Like [`Client::call`], attaching a descriptor to the request.
    pub fn call_with_fd(
        &mut self,
        call: Call,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<Reply, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = frame::encode(&Request { id, call })?;
        self.exchange(id, &payload, fd)
    }

    /// Like [`Client::call_with_fd`], for a request that xdg-desktop-portal
    /// relays for the Flatpak or snap app `app`. The core takes the app id
    /// only from the session front end installed with it.
    pub fn call_for_portal_app(
        &mut self,
        call: Call,
        fd: Option<BorrowedFd<'_>>,
        app: &str,
    ) -> Result<Reply, ClientError> {
        self.portal_call(call, fd, app, false)
    }

    pub fn portal_call(
        &mut self,
        call: Call,
        fd: Option<BorrowedFd<'_>>,
        app: &str,
        portal_owner: bool,
    ) -> Result<Reply, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = frame::encode(&Envelope {
            portal_owner,
            id,
            portal_app: Some(app.to_owned()),
            call,
        })?;
        self.exchange(id, &payload, fd)
    }

    fn exchange(
        &mut self,
        id: u64,
        payload: &[u8],
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<Reply, ClientError> {
        if let Err(err) = frame::send(self.sock.as_fd(), payload, fd) {
            // A core that turns a connection away says why and hangs up.
            // The request then fails to go out, and the reason is still
            // there to be read.
            if let Ok(incoming) = self.recv()
                && incoming.id == Some(0)
                && let Some(body) = incoming.err
            {
                return Err(ClientError::Server(body));
            }
            return Err(err.into());
        }

        loop {
            let incoming = self.recv()?;
            if let Some(event) = incoming.event {
                self.events.push_back(event);
                continue;
            }
            // Request numbers start at one. Number nought is the server
            // speaking about the connection itself, before it ends it.
            if incoming.id == Some(0)
                && let Some(body) = incoming.err
            {
                return Err(ClientError::Server(body));
            }
            if incoming.id != Some(id) {
                return Err(ClientError::Protocol(format!(
                    "response {:?} does not match request {id}",
                    incoming.id
                )));
            }
            return match (incoming.ok, incoming.err) {
                (Some(reply), None) => Ok(reply),
                (None, Some(body)) => Err(ClientError::Server(body)),
                _ => Err(ClientError::Protocol(
                    "response is neither ok nor err".into(),
                )),
            };
        }
    }

    fn recv(&mut self) -> Result<Incoming, ClientError> {
        let frame = frame::recv_reply(self.sock.as_fd())?
            .ok_or_else(|| ClientError::Protocol("vaultd closed the connection".into()))?;
        Ok(frame::decode(&frame.payload)?)
    }

    /// The next event, waiting up to `timeout` for one; forever if `None`.
    pub fn next_event(&mut self, timeout: Option<Duration>) -> Result<Option<Event>, ClientError> {
        if let Some(event) = self.events.pop_front() {
            return Ok(Some(event));
        }
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        loop {
            let wait = match deadline {
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    left.as_millis().min(i32::MAX as u128) as i32
                }
                None => -1,
            };
            let mut poll = libc::pollfd {
                fd: self.sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd that lives across the call.
            let ready = unsafe { libc::poll(&mut poll, 1, wait) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
            if ready == 0 {
                return Ok(None);
            }
            return match self.recv()?.event {
                Some(event) => Ok(Some(event)),
                None => Err(ClientError::Protocol(
                    "received a response with no request pending".into(),
                )),
            };
        }
    }

    /// Waits for the outcome of a consent request started on this
    /// connection. Other events that arrive meanwhile are dropped.
    pub fn wait_consent(
        &mut self,
        id: &Id,
        timeout: Option<Duration>,
    ) -> Result<Option<ConsentInfo>, ClientError> {
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        loop {
            let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            match self.next_event(left)? {
                Some(Event::ConsentCompleted(info)) if info.id == *id => return Ok(Some(info)),
                Some(_) => {}
                None => return Ok(None),
            }
        }
    }
}

/// What to do when the core and this program speak different versions of
/// the protocol. The binaries of one install always agree, so the two come
/// from different installs, and the usual reason is a core that was
/// already running when a newer vaultd was installed.
pub const RESTART_HINT: &str = "The running vaultd and this program come from different \
    installs, usually because vaultd was started before an upgrade. Restart it, which \
    locks the store: systemctl --user restart vaultd.service vault-session.service \
    (in system mode: sudo systemctl restart vaultd@$(id -u).service).";

/// A greeting refused for its protocol version, with what to do about it.
fn another_install(err: ClientError) -> ClientError {
    match err {
        ClientError::Server(mut body)
            if body.code == crate::ErrorCode::Unsupported
                && body.msg.starts_with("unsupported protocol version") =>
        {
            body.msg = format!("{} {RESTART_HINT}", body.msg);
            ClientError::Server(body)
        }
        other => other,
    }
}

/// Error for a reply of the wrong kind.
pub fn unexpected(reply: &Reply) -> ClientError {
    ClientError::Protocol(format!("unexpected reply: {reply:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorCode, Outcome, Response};

    #[test]
    fn unexpected_replies_never_include_recovery_codes() {
        let reply = Reply::RecoveryCode("example-do-not-log".into());
        assert_eq!(format!("{reply:?}"), "RecoveryCode");
        assert!(
            !unexpected(&reply)
                .to_string()
                .contains("example-do-not-log")
        );
    }

    fn handshake_reply(socket: &UnixStream, id: u64, reply: Reply) {
        let response = Response {
            id,
            outcome: Outcome::Ok(reply),
        };
        let payload = frame::encode(&response).unwrap();
        frame::send(socket.as_fd(), &payload, None).unwrap();
    }

    fn hello() -> Reply {
        Reply::Hello(HelloReply {
            admin: false,
            version: PROTOCOL_VERSION,
            mode: crate::Mode::User,
            state: crate::StoreState::Locked,
            token: "test".into(),
        })
    }

    #[test]
    fn both_handshake_messages_have_a_timeout() {
        for answer_hello in [false, true] {
            let (ours, peer) = UnixStream::pair().unwrap();
            if answer_hello {
                handshake_reply(&peer, 1, hello());
            }
            // Bound the test itself if the handshake timeout regresses.
            let (done, wait) = std::sync::mpsc::channel();
            let watchdog = std::thread::spawn(move || {
                let _ = wait.recv_timeout(Duration::from_secs(3));
                drop(peer);
            });
            let result =
                Client::introduce(ours, "test", Channel::Direct, Duration::from_millis(100));
            let _ = done.send(());
            watchdog.join().unwrap();
            assert!(matches!(result, Err(ClientError::Io(e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)));
        }
    }

    #[test]
    fn handshake_restores_the_original_read_and_write_timeouts() {
        let (ours, peer) = UnixStream::pair().unwrap();
        ours.set_write_timeout(Some(Duration::from_secs(90)))
            .unwrap();
        handshake_reply(&peer, 1, hello());
        handshake_reply(&peer, 2, Reply::Done);
        let (client, _) = Client::over(ours, "test", Channel::Direct).unwrap();
        let stream = client.into_socket();
        assert_eq!(stream.read_timeout().unwrap(), None);
        assert_eq!(
            stream.write_timeout().unwrap(),
            Some(Duration::from_secs(90))
        );
    }

    /// What a core that turns a connection away writes before hanging up.
    fn turn_away(sock: &UnixStream) {
        let reply = frame::encode(&Response {
            id: 0,
            outcome: Outcome::Err(ErrorBody::new(ErrorCode::Denied, "go away")),
        })
        .unwrap();
        frame::send(sock.as_fd(), &reply, None).unwrap();
    }

    fn told(result: Result<(Client, HelloReply), ClientError>) -> ErrorBody {
        match result {
            Err(ClientError::Server(body)) => body,
            Err(other) => panic!("turned away without a word: {other}"),
            Ok(_) => panic!("let in"),
        }
    }

    #[test]
    fn the_reason_is_read_when_the_first_read_fails() {
        // The Hello is written and left unread, and the core hangs up
        // after its word: the connection is reset, after the word.
        let (ours, theirs) = UnixStream::pair().unwrap();
        let core = std::thread::spawn(move || {
            let mut poll = libc::pollfd {
                fd: theirs.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one pollfd that lives across the call.
            unsafe { libc::poll(&mut poll, 1, 10_000) };
            turn_away(&theirs);
        });
        let body = told(Client::over(ours, "test", Channel::Direct));
        core.join().unwrap();
        assert_eq!(
            (body.code, body.msg.as_str()),
            (ErrorCode::Denied, "go away")
        );
    }

    #[test]
    fn a_core_of_another_version_is_said_to_need_a_restart() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let reply = frame::encode(&Response {
            id: 1,
            outcome: Outcome::Err(ErrorBody::new(
                ErrorCode::Unsupported,
                "unsupported protocol version 2. This vaultd supports version 3.",
            )),
        })
        .unwrap();
        frame::send(theirs.as_fd(), &reply, None).unwrap();
        let body = told(Client::over(ours, "test", Channel::Direct));
        assert_eq!(body.code, ErrorCode::Unsupported);
        assert!(body.msg.starts_with("unsupported protocol version 2."));
        assert!(body.msg.ends_with(RESTART_HINT), "{}", body.msg);
    }

    #[test]
    fn other_refusals_are_passed_on_as_they_are() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let reply = frame::encode(&Response {
            id: 1,
            outcome: Outcome::Err(ErrorBody::new(ErrorCode::Unsupported, "no")),
        })
        .unwrap();
        frame::send(theirs.as_fd(), &reply, None).unwrap();
        assert_eq!(told(Client::over(ours, "test", Channel::Direct)).msg, "no");
    }

    #[test]
    fn the_reason_is_read_when_the_first_send_fails() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        turn_away(&theirs);
        drop(theirs);
        let body = told(Client::over(ours, "test", Channel::Direct));
        assert_eq!(
            (body.code, body.msg.as_str()),
            (ErrorCode::Denied, "go away")
        );
    }
}
