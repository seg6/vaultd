//! The core as an SSH agent.
//!
//! A second socket, which speaks the protocol `ssh`, `ssh-add` and
//! `ssh-keygen` speak to an agent. It lists the keys in the store, signs
//! with one for a program that may read its item, and takes a key that
//! `ssh-add` hands over. Who asks is the process that wrote the request,
//! as on the core's own socket, and a use is asked about and written
//! down as a read of an item is. Nothing here gives a key out: the
//! protocol has no message that would.
//!
//! Not served: removing keys, locking the agent, keys with conditions
//! attached, smartcards and extensions. Each is answered with a failure,
//! which every client takes for "this agent does not do that".

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use vaultd_proto::frame;
use vaultd_proto::{
    ConsentInfo, ConsentState, ConsentWhat, Event, Id, Lifetime, Ops, Reply, RequestAccess,
    StartConsent, StoreState,
};

use crate::core::{Caller, Core, Session};
use crate::error::{Error, Result};
use crate::events::{self, Sink};
use crate::server::{Places, Slot, admit};
use crate::ssh::{Key, Reader, key_use, put_string, put_u32};
use crate::subject;

/// The longest message taken, which is OpenSSH's own limit for one.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// Connections at once, in all and from one process. `ssh` opens one for
/// each connection it makes and closes it when it has logged in.
const MAX_CONNECTIONS: usize = 64;
const MAX_PER_PROCESS: usize = 16;
/// How long a client may take to read an answer.
const WRITE_PATIENCE: Duration = Duration::from_secs(30);

// Message numbers, from the agent protocol.
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const ADD_IDENTITY: u8 = 17;

/// A socket to [`serve`] on, set up to say who wrote each request.
pub fn listen(path: impl AsRef<Path>) -> io::Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    frame::tell_senders(listener.as_fd())?;
    Ok(listener)
}

/// Accepts connections until the listener fails.
pub fn serve(listener: UnixListener, core: Arc<Core>) -> io::Result<()> {
    frame::tell_senders(listener.as_fd())?;
    let places = Arc::new(Mutex::new(Places::default()));
    loop {
        let (stream, _) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let Ok(pid) = subject::peer_pid(stream.as_fd()) else {
            continue;
        };
        // A client that is turned away is told nothing: the protocol has
        // no way to say why, and a closed connection is an agent that is
        // not there.
        let Ok(slot) = Slot::take_of(&places, pid, MAX_CONNECTIONS, MAX_PER_PROCESS) else {
            continue;
        };
        let core = Arc::clone(&core);
        let spawned = thread::Builder::new().name("agent".into()).spawn(move || {
            let _slot = slot;
            match connection(&stream, &core) {
                Ok(()) => {}
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::InvalidData
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) => {}
                Err(err) => eprintln!("vaultd: agent connection closed: {err}"),
            }
        });
        if let Err(err) = spawned {
            eprintln!("vaultd: cannot start an agent thread: {err}");
        }
    }
}

fn connection(stream: &UnixStream, core: &Core) -> io::Result<()> {
    let sock = stream.as_fd();
    if subject::peer_uid(sock)? != core.inspector().owner() {
        return Ok(());
    }
    frame::tell_senders(sock)?;
    stream.set_write_timeout(Some(WRITE_PATIENCE))?;
    let mut session = Session::internal(Sink::new()?, "ssh-agent");
    let result = converse(stream, core, &mut session);
    core.disconnect(&session);
    result
}

fn converse(stream: &UnixStream, core: &Core, session: &mut Session) -> io::Result<()> {
    let sock = stream.as_fd();
    // As on the core's socket: the connection belongs to the process
    // that wrote its first request, and a request from another ends it.
    let mut owner: Option<OwnedFd> = None;
    // And to the program that process ran when its first message was
    // read. The agent protocol has nothing a client sends back, so this
    // is weaker than on the core's socket: a process that writes its
    // first message and becomes another program before the core reads
    // it is taken for that program. After that it cannot change.
    let mut program: Option<(u64, u64)> = None;
    loop {
        let Some(mut message) = frame::recv_agent(sock, MAX_MESSAGE)? else {
            return Ok(());
        };
        let Some(sender) = message.sender.take() else {
            return Ok(());
        };
        match &owner {
            None => {
                program = core.inspector().program(sender.as_fd());
                owner = Some(sender);
            }
            Some(owner) if subject::same_process(owner.as_fd(), sender.as_fd()) => {}
            Some(_) => return Ok(()),
        }
        let Some(peer) = owner.as_ref().map(AsFd::as_fd) else {
            return Ok(());
        };
        let subject = core.inspector().inspect(peer);
        // After the look at the process, as on the core's socket.
        if core.inspector().program(peer) != program {
            return Ok(());
        }
        let caller = Caller {
            subject: &subject,
            pidfd: peer,
            relayer: None,
            file: None,
            portal_app: None,
            portal_owner: false,
        };
        let asker = Asker {
            core,
            session,
            caller: &caller,
            sock,
        };
        let answer = match admit(&subject, core.inspector().owner()) {
            Ok(()) => asker.answer(&message.payload),
            Err(_) => None,
        };
        let answer = answer.unwrap_or_else(|| vec![FAILURE]);
        let mut out = Vec::with_capacity(answer.len() + 4);
        put_string(&mut out, &answer);
        (&*stream).write_all(&out)?;
    }
}

/// What a client asked for, of the things this agent does.
pub enum Request<'a> {
    Identities,
    Sign {
        /// The public half of the key to sign with.
        public: &'a [u8],
        data: &'a [u8],
    },
    Add {
        key: Box<Key>,
        comment: &'a str,
    },
}

/// Reads one message. Nothing comes of a message of another kind, of one
/// that is cut short, or of one with anything after its end.
pub fn parse(message: &[u8]) -> Result<Option<Request<'_>>> {
    let Some((kind, body)) = message.split_first() else {
        return Ok(None);
    };
    let mut body = Reader::new(body);
    let request = match *kind {
        REQUEST_IDENTITIES => Some(Request::Identities),
        SIGN_REQUEST => (|| {
            let public = body.string()?;
            let data = body.string()?;
            // Flags choose among the signatures an RSA key can make.
            // The keys here make one kind.
            body.u32()?;
            Some(Request::Sign { public, data })
        })(),
        ADD_IDENTITY => {
            let key = Box::new(Key::read(&mut body)?);
            body.text().map(|comment| Request::Add { key, comment })
        }
        _ => None,
    };
    Ok(request.filter(|_| body.done()))
}

/// One request and everything needed to answer it.
struct Asker<'a> {
    core: &'a Core,
    session: &'a Session,
    caller: &'a Caller<'a>,
    sock: BorrowedFd<'a>,
}

impl Asker<'_> {
    /// The answer to a message, or nothing, which is sent as a failure.
    fn answer(&self, message: &[u8]) -> Option<Vec<u8>> {
        match parse(message) {
            Ok(Some(Request::Identities)) => self.identities(),
            Ok(Some(Request::Sign { public, data })) => self.sign(public, data),
            Ok(Some(Request::Add { key, comment })) => self.add(&key, comment),
            Ok(None) => None,
            Err(err) => {
                eprintln!("vaultd: SSH key not added: {err}");
                None
            }
        }
    }

    fn identities(&self) -> Option<Vec<u8>> {
        self.opened().then_some(())?;
        let keys = self.core.with_state(|state| state.ssh_keys()).ok()?;
        let mut out = vec![IDENTITIES_ANSWER];
        put_u32(&mut out, keys.len() as u32);
        for key in keys {
            put_string(&mut out, &key.public);
            put_string(&mut out, key.label.as_bytes());
        }
        Some(out)
    }

    fn sign(&self, public: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let (item, collection) = self.core.with_state(|state| state.ssh_find(public)).ok()?;
        let attempt = || {
            self.core.with_state(|state| {
                let cx = state.cx(self.session, self.caller);
                state.ssh_sign(&cx, &item, &collection, public, data)
            })
        };
        let signature = match attempt() {
            Ok(signature) => signature,
            // The user is asked, and what they are asked covers a store
            // that is locked as well: one password opens it and allows
            // the use.
            Err(Error::NeedsConsentFor(..) | Error::Locked) => {
                self.allowed(item, data).then_some(())?;
                attempt().ok()?
            }
            Err(_) => return None,
        };
        let mut out = vec![SIGN_RESPONSE];
        put_string(&mut out, &signature);
        Some(out)
    }

    /// Takes a key from `ssh-add`, which has read it from a file and
    /// asked for its passphrase if it has one.
    fn add(&self, key: &Key, comment: &str) -> Option<Vec<u8>> {
        self.opened().then_some(())?;
        let stored = self.core.with_state(|state| {
            let cx = state.cx(self.session, self.caller);
            state.ssh_store(&cx, "SshAdd", comment, key)
        });
        match stored {
            // Adding a key twice is how people make sure it is there.
            Ok(_) | Err(Error::Exists(_)) => Some(vec![SUCCESS]),
            Err(err) => {
                eprintln!("vaultd: SSH key not added: {err}");
                None
            }
        }
    }

    /// Whether the store is open, after asking for it to be opened if it
    /// is not.
    fn opened(&self) -> bool {
        match self.core.store_state() {
            StoreState::Unlocked => true,
            StoreState::Uninitialised => false,
            StoreState::Locked => self.ask(ConsentWhat::Unlock, None),
        }
    }

    /// Asks the user whether the caller may use a key for what it wants
    /// signed, and waits for the answer.
    fn allowed(&self, item: Id, data: &[u8]) -> bool {
        let request = RequestAccess {
            items: vec![item],
            ops: Ops::READ,
            lifetime: Lifetime::Persistent,
        };
        self.ask(ConsentWhat::Access(request), Some(key_use(data)))
    }

    fn ask(&self, what: ConsentWhat, key_use: Option<vaultd_proto::KeyUse>) -> bool {
        let started = self.core.with_state(|state| -> Result<Reply> {
            let cx = state.cx(self.session, self.caller);
            let start = StartConsent {
                what,
                display: BTreeMap::new(),
            };
            state.start_consent_for(&cx, start, key_use)
        });
        let ticket = match started {
            Ok(Reply::Consent(info)) => info,
            _ => return false,
        };
        match ticket.state {
            ConsentState::Granted => true,
            ConsentState::Pending => self
                .outcome(&ticket.id)
                .is_some_and(|done| done.state == ConsentState::Granted),
            ConsentState::Dismissed | ConsentState::Denied => false,
        }
    }

    /// Waits for a request to the user to end. If the client goes away
    /// first the request is withdrawn, so no prompt stays up for a
    /// program that has stopped waiting.
    fn outcome(&self, ticket: &Id) -> Option<ConsentInfo> {
        let sink = self.session.sink();
        loop {
            for event in sink.take() {
                if let Event::ConsentCompleted(done) = event
                    && done.id == *ticket
                {
                    return Some(done);
                }
            }
            let mut fds = [
                events::pollfd(sink.wake_fd()),
                libc::pollfd {
                    fd: self.sock.as_raw_fd(),
                    events: libc::POLLRDHUP,
                    revents: 0,
                },
            ];
            let gone = match events::poll(&mut fds, -1) {
                Ok(_) => fds[1].revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) != 0,
                Err(_) => true,
            };
            if gone {
                let _ = self.core.with_state(|state| {
                    let cx = state.cx(self.session, self.caller);
                    state.cancel_consent(&cx, ticket)
                });
                return None;
            }
        }
    }
}
