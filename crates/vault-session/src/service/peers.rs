//! Bus identity, relayed calls and sessions owned by each connection.

use super::{Peer, Request, Service, args, file_name, op};
use crate::fault::Fault;
use crate::link::LinkError;
use crate::paths::Target;
use crate::sessions::{Session, Wire};
use crate::{dh, paths, sessions};
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use vaultd_proto::{Access, Call, ErrorCode, ItemRef, Reply, Secret};
use zbus::zvariant::{ObjectPath, OwnedValue, Value};

const MAX_SESSIONS: usize = 32;

/// Bus connections known at once.
const MAX_PEERS: usize = 512;

/// The program behind a pidfd, as the log names it: the file name of its
/// executable. The pidfd is only read here, to say who, never to decide.
fn program(pidfd: &OwnedFd) -> String {
    let fdinfo = format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd());
    let pid = std::fs::read_to_string(fdinfo).ok().and_then(|info| {
        info.lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse::<i32>().ok())
            .filter(|pid| *pid > 0)
    });
    let Some(pid) = pid else {
        return "exited process".to_owned();
    };
    match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(exe) => file_name(&exe.to_string_lossy()).to_owned(),
        Err(_) => format!("pid {pid}"),
    }
}

impl Service {
    /// Makes sure the bus has said which process `sender` is.
    pub(super) fn know(&mut self, sender: &str) -> Result<(), Fault> {
        if self.peers.contains_key(sender) {
            return Ok(());
        }
        // Each one holds a descriptor. A bus lets one user have a few
        // hundred connections, so this is not reached by programs that
        // mean well.
        if self.peers.len() >= MAX_PEERS {
            return Err(Fault::LimitsExceeded(
                "too many programs are using the keyring at once".into(),
            ));
        }
        let pidfd = crate::bus::process_of(&self.bus, sender)?;
        self.peers.insert(
            sender.to_owned(),
            Peer {
                program: program(&pidfd),
                pidfd,
                sessions: HashMap::new(),
                unlocked: HashSet::new(),
            },
        );
        Ok(())
    }

    /// A request to the core for the client that sent the call.
    pub(super) fn ask(&mut self, sender: &str, call: Call) -> Result<Reply, LinkError> {
        self.ask_as(sender, None, call)
    }

    /// Like [`Service::ask`], for a request the portal `sender` makes for
    /// the Flatpak or snap app `app`. The core records it under the app id.
    pub(super) fn ask_for_portal_app(
        &mut self,
        sender: &str,
        app: &str,
        call: Call,
    ) -> Result<Reply, LinkError> {
        self.ask_as(sender, Some(app), call)
    }

    fn ask_as(&mut self, sender: &str, app: Option<&str>, call: Call) -> Result<Reply, LinkError> {
        if let Err(fault) = self.know(sender) {
            return Err(LinkError::Refused(vaultd_proto::ErrorBody::new(
                ErrorCode::Denied,
                fault.message(),
            )));
        }
        let peer = self.peers.get(sender).ok_or_else(|| {
            LinkError::Refused(vaultd_proto::ErrorBody::new(
                ErrorCode::Denied,
                "client disconnected",
            ))
        })?;
        let pidfd = peer.pidfd.as_fd();
        match app {
            Some(app) => {
                let owner = crate::bus::unique_owner(&self.bus, "org.freedesktop.portal.Desktop");
                self.link
                    .call_for_portal_app(call, pidfd, app, owner.as_deref() == Some(sender))
            }
            None => self.link.call(call, Some(pidfd)),
        }
    }

    /// Remembers what a client was told about an item's lock state.
    pub(super) fn told(&mut self, sender: &str, item: &ItemRef) {
        if let Some(peer) = self.peers.get_mut(sender) {
            if item.access == Access::Granted {
                peer.unlocked.insert(item.id);
            } else {
                peer.unlocked.remove(&item.id);
            }
        }
    }

    /// The session a call names, if the caller opened it.
    pub(super) fn session(&self, sender: &str, path: &ObjectPath<'_>) -> Result<&Session, Fault> {
        match paths::parse(path.as_str()) {
            Some(Target::Session(name)) => self
                .peers
                .get(sender)
                .and_then(|peer| peer.sessions.get(&name))
                .ok_or(Fault::NoSession),
            _ => Err(Fault::NoSession),
        }
    }

    pub(super) fn decode(&self, sender: &str, wire: Wire) -> Result<(Secret, String), Fault> {
        let (session, parameters, value, content_type) = wire;
        let secret = self
            .session(sender, &session)?
            .open(&parameters, value)
            .ok_or_else(|| Fault::InvalidArgs("cannot decrypt the secret".into()))?;
        Ok((secret, content_type))
    }

    pub(super) fn open_session(&mut self, rq: &Request<'_>) -> Result<(), Fault> {
        let (algorithm, input): (String, OwnedValue) = args(rq.msg)?;
        if self
            .peers
            .get(rq.sender)
            .ok_or(Fault::NoSession)?
            .sessions
            .len()
            >= MAX_SESSIONS
        {
            return Err(Fault::LimitsExceeded("too many open sessions".into()));
        }
        let (session, output) = match algorithm.as_str() {
            sessions::PLAIN => (Session::plain(rq.sender), Value::from("")),
            sessions::DH_AES => {
                let bad = || {
                    Fault::InvalidArgs(
                        "the input must be the client's public key as an array of bytes".into(),
                    )
                };
                let theirs = Vec::<u8>::try_from(input).map_err(|_| bad())?;
                let ours = dh::Keypair::generate();
                let public = ours.public().to_vec();
                let key = ours.agree(&theirs).ok_or_else(bad)?;
                (Session::encrypted(rq.sender, key), Value::from(public))
            }
            _ => {
                return Err(Fault::NotSupported(format!(
                    "unsupported algorithm (expected `{}` or `{}`)",
                    sessions::PLAIN,
                    sessions::DH_AES
                )));
            }
        };
        let name = self.fresh("s");
        self.peers
            .get_mut(rq.sender)
            .ok_or(Fault::NoSession)?
            .sessions
            .insert(name.clone(), session);
        self.reply(rq.msg, &(output, op(paths::session(&name))));
        Ok(())
    }

    pub(super) fn on_session(
        &mut self,
        rq: &Request<'_>,
        name: &str,
        member: &str,
    ) -> Result<(), Fault> {
        let peer = self.peers.get_mut(rq.sender).ok_or(Fault::NoSuchObject)?;
        if !peer.sessions.contains_key(name) {
            return Err(Fault::NoSuchObject);
        };
        match member {
            "Close" => {
                peer.sessions.remove(name);
                self.reply(rq.msg, &());
                Ok(())
            }
            _ => Err(Fault::UnknownMethod),
        }
    }

    /// A client left the bus: everything it had open goes with it.
    pub(super) fn forget(&mut self, name: &str) {
        self.withdraw_requests(name);
        self.kwallet_forget(name);
        self.peers.remove(name);
    }
}
