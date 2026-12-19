//! Read individual entries or batches, preserving KWallet reply types.

use super::codec::{Stored, from_stored};
use super::{Job, MAX_BATCH, Read, Request, Service, Waiting, args};
use crate::fault::Fault;
use std::collections::HashMap;
use vaultd_proto::{
    Access, ById, Call, ConsentWhat, Id, Lifetime, Ops, Reply, RequestAccess, Secret,
};
use zbus::message::Message;
use zbus::zvariant::Value;

/// Whether `text` fits a pattern in which `*` stands for anything and `?`
/// for one character, as the old list calls took their keys.
fn fits(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if let Some((at, from)) = star {
            p = at + 1;
            t = from + 1;
            star = Some((at, from + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

impl Service {
    /// One of the three reading calls. Where the caller has no grant for
    /// the entry, the answer waits for the user: these calls have no way
    /// to say "unlock first", and to KWallet's programs an empty answer
    /// means there is no such entry.
    pub(super) fn read_entry(&mut self, rq: &Request<'_>, how: Read) -> Result<(), Fault> {
        let (handle, folder, key, _app): (i32, String, String, String) = args(rq.msg)?;
        let item = self
            .held(rq.sender, handle)
            .map(|place| self.entry(rq.sender, place.collection, &folder, &key))
            .transpose()?
            .flatten();
        match item {
            Some(item) if item.access == Access::Granted => {
                let value = self.value(rq.sender, &item.id, how)?;
                self.read_reply(rq.msg, how, value);
            }
            Some(item) if item.access == Access::Ask => {
                let what = ConsentWhat::Access(RequestAccess {
                    items: vec![item.id],
                    ops: Ops::READ,
                    lifetime: Lifetime::Persistent,
                });
                let job = Job::KWallet(Waiting::Read {
                    msg: rq.msg.clone(),
                    handle,
                    item: item.id,
                    how,
                });
                let name = self.enqueue("k", rq.sender, what, job)?;
                self.start(&name);
            }
            _ => self.read_reply(rq.msg, how, None),
        }
        Ok(())
    }

    /// Keep the empty value for absent or inaccessible entries. A failed
    /// transport or audit write must not look like a successful empty read.
    pub(super) fn value(
        &mut self,
        sender: &str,
        id: &Id,
        how: Read,
    ) -> Result<Option<Secret>, Fault> {
        match self.read_value(sender, id, how) {
            Err(
                Fault::NoSuchObject
                | Fault::NotAllowed(_)
                | Fault::AccessDenied(_)
                | Fault::IsLocked,
            ) => Ok(None),
            other => other,
        }
    }

    fn read_value(&mut self, sender: &str, id: &Id, how: Read) -> Result<Option<Secret>, Fault> {
        let item = match self.ask(sender, Call::GetItem(ById { id: *id }))? {
            Reply::Item(item) => item,
            other => return Err(crate::service::unexpected(other)),
        };
        let Some(meta) = item.meta else {
            return Ok(None);
        };
        let stored = Stored::of(&meta.attrs);
        let reply = match self.ask(sender, Call::GetSecret(ById { id: *id }))? {
            Reply::Secret(reply) => reply,
            other => return Err(crate::service::unexpected(other)),
        };
        Ok(from_stored(stored, how, reply.secret.expose()).map(Secret::new))
    }

    pub(super) fn read_reply(&self, msg: &Message, how: Read, value: Option<Secret>) {
        let bytes = value.as_ref().map_or(&[][..], Secret::expose);
        match how {
            Read::Password => self.reply(msg, &(&*String::from_utf8_lossy(bytes),)),
            Read::Entry | Read::Map => self.reply(msg, &(bytes,)),
        }
    }

    /// The calls that read a whole folder, and their older forms that
    /// take a pattern for the key. They hand back what the caller may
    /// read without the user being asked.
    pub(super) fn read_all(
        &mut self,
        rq: &Request<'_>,
        how: Read,
        pattern: bool,
    ) -> Result<(), Fault> {
        let (handle, folder, pattern) = if pattern {
            let (handle, folder, pattern, _app): (i32, String, String, String) = args(rq.msg)?;
            (handle, folder, Some(pattern))
        } else {
            let (handle, folder, _app): (i32, String, String) = args(rq.msg)?;
            (handle, folder, None)
        };
        let mut values: HashMap<String, Value<'_>> = HashMap::new();
        let entries = match self.held(rq.sender, handle) {
            Some(place) => self.named(rq.sender, place.collection, Some(&folder))?,
            None => Vec::new(),
        };
        for (_, key, item) in entries {
            if values.len() >= MAX_BATCH {
                break;
            }
            let wanted = item.access == Access::Granted
                && pattern.as_ref().is_none_or(|pattern| fits(pattern, &key));
            if !wanted {
                continue;
            }
            if let Some(value) = self.value(rq.sender, &item.id, how)? {
                let value = match how {
                    Read::Password => {
                        Value::from(String::from_utf8_lossy(value.expose()).into_owned())
                    }
                    Read::Entry | Read::Map => Value::from(value.expose().to_vec()),
                };
                values.insert(key, value);
            }
        }
        self.reply(rq.msg, &(values,));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn patterns_take_stars_and_question_marks() {
        assert!(fits("*", ""));
        assert!(fits("*", "anything"));
        assert!(fits("*@*", "ada@example.org"));
        assert!(!fits("*@*", "ada"));
        assert!(fits("a?a", "ada"));
        assert!(!fits("a?a", "adda"));
        assert!(fits("ada", "ada"));
        assert!(!fits("ada", "adam"));
        assert!(fits("a*a*", "abracadabra"));
    }
}
