//! Resolve names, aliases and unambiguous ID prefixes consistently across commands.

use crate::output::short;
use crate::session::{Failure, Result, Session};
use std::collections::BTreeMap;
use vaultd_proto::client::unexpected;
use vaultd_proto::{Attrs, Call, CollectionInfo, Id, ItemRef, Reply, Search};

pub(super) fn parse_attr(text: &str) -> std::result::Result<(String, String), String> {
    match text.split_once('=') {
        Some((key, value)) if !key.is_empty() => Ok((key.to_owned(), value.to_owned())),
        _ => Err("expected key=value".into()),
    }
}

pub(super) fn attr_map(pairs: Vec<(String, String)>) -> Attrs {
    pairs.into_iter().collect()
}

pub(super) fn collections(session: &mut Session) -> Result<Vec<CollectionInfo>> {
    match session.call(Call::ListCollections)? {
        Reply::Collections(list) => Ok(list),
        other => Err(unexpected(&other).into()),
    }
}

/// A full id, or the one id in `known` that starts with `text`.
pub(super) fn pick(text: &str, known: impl Iterator<Item = Id>, what: &str) -> Result<Id> {
    let typed = text;
    let text = text.to_ascii_lowercase();
    let mut matches = known.filter(|id| id.to_string().starts_with(&text));
    // Messages show what the user typed, as they typed it.
    let text = typed;
    match (matches.next(), matches.next()) {
        (Some(id), None) if text.len() >= 4 => Ok(id),
        (Some(_), None) => Err(Failure::message(format!(
            "{text} is too short: give at least 4 characters of the {what} id"
        ))),
        (Some(_), Some(_)) => Err(Failure::message(format!(
            "{text} matches more than one {what}"
        ))),
        (None, _) => Err(Failure::message(format!("no {what} matches {text}"))),
    }
}

/// A collection named by alias, id or id prefix.
pub(super) fn collection_id(session: &mut Session, text: &str) -> Result<Id> {
    let known = collections(session)?;
    if let Some(found) = known.iter().find(|c| c.aliases.iter().any(|a| a == text)) {
        if text.len() >= 4
            && known.iter().any(|other| {
                other.id != found.id && other.id.to_string().starts_with(&text.to_ascii_lowercase())
            })
        {
            return Err(Failure::new(
                "an alias and another collection ID both match. Use a full ID",
            ));
        }
        return Ok(found.id);
    }
    pick(text, known.iter().map(|c| c.id), "collection")
}

/// The labels of the collections whose labels can be seen, by id. Only
/// for naming them: a collection that cannot be listed goes by its id.
pub(super) fn collection_labels(session: &mut Session) -> BTreeMap<Id, String> {
    match session.call(Call::ListCollections) {
        Ok(Reply::Collections(list)) => list
            .into_iter()
            .filter_map(|c| Some((c.id, c.label?)))
            .collect(),
        _ => BTreeMap::new(),
    }
}

/// The core cannot say which item it did not find. A call about one item
/// can.
pub(super) fn no_item(id: Id) -> impl FnOnce(Failure) -> Failure {
    move |failure| {
        if failure.kind == crate::session::FailureKind::Server(vaultd_proto::ErrorCode::NotFound) {
            Failure::message(format!("no item {}", short(id)))
        } else {
            failure
        }
    }
}

pub(super) fn items(reply: Reply) -> Result<Vec<ItemRef>> {
    match reply {
        Reply::Items(items) => Ok(items),
        other => Err(unexpected(&other).into()),
    }
}

pub(super) fn item_id(session: &mut Session, text: &str) -> Result<Id> {
    if let Ok(id) = text.parse::<Id>() {
        return Ok(id);
    }
    let all = items(session.request(|| {
        Call::Search(Search {
            attrs: Attrs::new(),
            collection: None,
        })
    })?)?;
    pick(text, all.iter().map(|item| item.id), "item")
}

pub fn named<'a>(key: &str, items: impl Iterator<Item = (Id, &'a str)>, kind: &str) -> Result<Id> {
    let entries = items.collect::<Vec<_>>();
    let mut names = entries.iter().filter(|(_, name)| *name == key);
    if let Some((id, _)) = names.next() {
        if names.next().is_some()
            || key.len() >= 4
                && entries.iter().any(|(other, _)| {
                    other != id && other.to_string().starts_with(&key.to_ascii_lowercase())
                })
        {
            return Err(Failure::message(format!("ambiguous {kind}. Use a full ID")));
        }
        return Ok(*id);
    }
    pick(key, entries.iter().map(|(id, _)| *id), kind)
}
