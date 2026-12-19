//! Sandbox key retrieval and cancellation through the desktop portal.

use super::{Job, Request, Retrieval, SCHEMA_ATTR, Service, args, odd};
use crate::fault::Fault;
use crate::link::LinkError;
use std::collections::HashMap;
use std::io::Write as _;
use std::os::fd::{AsRawFd, OwnedFd};
use vaultd_proto::{
    Access, Attrs, ById, Call, CollectionRef, ConsentWhat, CreateItem, Reply, Search, Secret,
};
use zbus::message::Message;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

/// Sandboxed programs that may wait for the store to open at one time.
const MAX_WAITING_APPS: usize = 64;

/// What marks the item holding a sandboxed program's key, as GNOME's
/// keyring marks it.
const APP_SCHEMA: &str = "org.freedesktop.portal.Secret";
const APP_ATTR: &str = "app_id";

/// Bytes in a new key for a sandboxed program.
const APP_KEY_BYTES: usize = 64;

/// How a portal request ended, in the portal's numbers.
const PORTAL_DONE: u32 = 0;
pub(super) const PORTAL_CANCELLED: u32 = 1;
const PORTAL_FAILED: u32 = 2;

impl super::Asking {
    fn retrieval_index(&self, sender: &str, handle: &str) -> Option<usize> {
        match &self.job {
            Job::Portal(waiting) if self.owner == sender => {
                waiting.iter().position(|request| request.handle == handle)
            }
            _ => None,
        }
    }
}

impl Service {
    pub(super) fn portal_reply(&self, msg: &Message, response: u32) {
        self.reply(msg, &(response, HashMap::<&str, Value<'_>>::new()));
    }

    /// The desktop portal asking for the key a sandboxed program encrypts
    /// its own keyring file with. The key is an ordinary item that belongs
    /// to the caller, so the vault's rules decide who gets it: the portal
    /// made it and reads it back without a question, and any other program
    /// that asks here gets a key of its own and never that one.
    pub(super) fn on_portal(&mut self, rq: &Request<'_>, member: &str) -> Result<(), Fault> {
        if member != "RetrieveSecret" {
            return Err(Fault::UnknownMethod);
        }

        type Args = (
            OwnedObjectPath,
            String,
            zbus::zvariant::OwnedFd,
            HashMap<String, OwnedValue>,
        );
        let (handle, app, out, _options): Args = args(rq.msg)?;
        let named = !app.is_empty()
            && app.len() <= 255
            && app
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !named {
            // A program outside a sandbox has the Secret Service itself.
            return Err(Fault::InvalidArgs(
                "the portal only provides keys to Flatpak and snap apps, which have an app id"
                    .into(),
            ));
        }
        let retrieval = Retrieval {
            msg: rq.msg.clone(),
            handle: handle.to_string(),
            app,
            out: out.into(),
        };
        if !self.collections()?.iter().any(|info| info.locked) {
            let response = self.hand_over(rq.sender, &retrieval);
            self.portal_reply(rq.msg, response);
            return Ok(());
        }
        // Locked: the call waits for the user. Programs that start together
        // share one question.
        let queue = self
            .asking
            .values_mut()
            .find_map(|asking| match &mut asking.job {
                Job::Portal(waiting) if asking.owner == rq.sender => Some(waiting),
                _ => None,
            });
        match queue {
            Some(waiting) if waiting.len() >= MAX_WAITING_APPS => Err(Fault::LimitsExceeded(
                "too many programs are waiting for the store to be unlocked".into(),
            )),
            Some(waiting) => {
                waiting.push(retrieval);
                Ok(())
            }
            None => {
                let job = Job::Portal(vec![retrieval]);
                let name = self.enqueue("h", rq.sender, ConsentWhat::Unlock, job)?;
                self.start(&name);
                Ok(())
            }
        }
    }

    /// Finds or makes the key and writes it where the portal wants it.
    pub(super) fn hand_over(&mut self, sender: &str, retrieval: &Retrieval) -> u32 {
        let key = match self.app_key(sender, &retrieval.app) {
            Ok(key) => key,
            Err(err) => {
                let why = match Fault::from(err) {
                    Fault::IsLocked => "the store is locked".to_owned(),
                    fault => fault.message(),
                };
                eprintln!(
                    "vault-session: cannot get the key of {}: {why}",
                    retrieval.app
                );
                return PORTAL_FAILED;
            }
        };
        match write_out(&retrieval.out, key.expose()) {
            Ok(()) => PORTAL_DONE,
            Err(err) => {
                eprintln!(
                    "vault-session: cannot pass the key to {}: {}",
                    retrieval.app,
                    io_text(&err)
                );
                PORTAL_FAILED
            }
        }
    }

    /// The key kept for a sandboxed program on behalf of `sender`.
    fn app_key(&mut self, sender: &str, app: &str) -> Result<Secret, LinkError> {
        let attrs: Attrs = [(SCHEMA_ATTR, APP_SCHEMA), (APP_ATTR, app)]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        let search = Search {
            attrs: attrs.clone(),
            collection: None,
        };
        let found = match self.ask_for_portal_app(sender, app, Call::Search(search))? {
            Reply::Items(items) => items,
            other => return Err(odd(other)),
        };
        // Only a key the caller may already read counts. An item somebody
        // else stored under the same name is not this program's key, and
        // asking the user to open it would hand the program a key that the
        // somebody else knows.
        let own = found
            .iter()
            .filter(|item| item.access == Access::Granted)
            .min_by_key(|item| item.meta.as_ref().map_or(i64::MAX, |meta| meta.created));
        if let Some(item) = own {
            return match self.ask_for_portal_app(
                sender,
                app,
                Call::GetSecret(ById { id: item.id }),
            )? {
                Reply::Secret(reply) => Ok(reply.secret),
                other => Err(odd(other)),
            };
        }
        let mut bytes = vec![0u8; APP_KEY_BYTES];
        vaultd_proto::random_bytes(&mut bytes);
        let key = Secret::new(bytes);
        let new = CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: app.to_owned(),
            attrs,
            secret: key.clone(),
            content_type: "application/octet-stream".into(),
            replace: false,
        };
        self.ask_for_portal_app(sender, app, Call::CreateItem(new))?;
        Ok(key)
    }

    pub(super) fn has_retrieval(&self, sender: &str, handle: &str) -> bool {
        self.asking
            .values()
            .any(|asking| asking.retrieval_index(sender, handle).is_some())
    }

    pub(super) fn on_portal_request(
        &mut self,
        rq: &Request<'_>,
        handle: &str,
        member: &str,
    ) -> Result<(), Fault> {
        let (name, asking, at) = self
            .asking
            .iter_mut()
            .find_map(|(name, asking)| {
                let at = asking.retrieval_index(rq.sender, handle)?;
                Some((name, asking, at))
            })
            .ok_or(Fault::NoSuchObject)?;
        if member != "Close" {
            return Err(Fault::UnknownMethod);
        }
        let Job::Portal(waiting) = &mut asking.job else {
            return Err(Fault::NoSuchObject);
        };
        let closed = waiting.remove(at);
        let remove = waiting.is_empty().then(|| (name.clone(), asking.consent));
        self.portal_reply(&closed.msg, PORTAL_CANCELLED);
        if let Some((name, consent)) = remove {
            // Nobody is waiting for the answer any more.
            self.asking.remove(&name);
            if let Some(id) = consent {
                let _ = self.ask(rq.sender, Call::CancelConsent(ById { id }));
            }
        }
        self.reply(rq.msg, &());
        Ok(())
    }
}

/// An I/O error as the log says it: the system's words in lower case,
/// without the error number.
fn io_text(err: &std::io::Error) -> String {
    let text = err.to_string();
    let text = match text.rfind(" (os error ") {
        Some(at) if text.ends_with(')') => &text[..at],
        _ => text.as_str(),
    };
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// Writes a key to the descriptor a caller passed, without ever waiting on
/// it: a pipe nobody reads must not hold up every other client. Not
/// waiting is a property of the open file, which the caller shares; it
/// asked for the key to be written there and gets it written this way.
fn write_out(out: &OwnedFd, bytes: &[u8]) -> std::io::Result<()> {
    // SAFETY: fcntl on a descriptor this process owns.
    let flags = unsafe { libc::fcntl(out.as_raw_fd(), libc::F_GETFL) };
    // SAFETY: as above.
    let set = flags >= 0
        && unsafe { libc::fcntl(out.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0;
    if !set {
        return Err(std::io::Error::last_os_error());
    }
    let mut file = std::fs::File::from(out.try_clone()?);
    file.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::io_text;

    #[test]
    fn io_errors_are_said_without_the_number() {
        let err = std::io::Error::from_raw_os_error(libc::EPIPE);
        assert_eq!(io_text(&err), "broken pipe");
        let err = std::io::Error::other("Something else");
        assert_eq!(io_text(&err), "something else");
    }
}
