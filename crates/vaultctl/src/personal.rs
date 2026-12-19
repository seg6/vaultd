//! Personal credentials and exact lookup routes. Observations never leave
//! the connection on which they were collected.
use crate::session::{Failure, Result, Session};
use crate::{interaction, output, resolve};
use std::io::Write;
use std::path::Path;
use vaultd_proto::client::unexpected;
use vaultd_proto::{
    ById, Call, CollectionRef, CreateItem, EditPersonal, Id, ItemMeta, Lifetime, LookupCall,
    LookupStatus, ObjectMatch, Ops, PersonalTarget, Reply, SSH_KEY_TYPE, is_private_key,
};

fn target(session: &mut Session, text: &str) -> Result<(PersonalTarget, Box<ItemMeta>)> {
    session.elevate()?;
    let id = resolve::item_id(session, text)?;
    let Reply::Item(item) = session.call(Call::GetItem(ById { id }))? else {
        return Err(Failure::new("item unavailable"));
    };
    let (Some(meta), Some(revision)) = (item.meta, item.revision) else {
        return Err(Failure::new("item unavailable"));
    };
    if meta.owner.is_some() || is_private_key(&meta.attrs) || meta.content_type == SSH_KEY_TYPE {
        return Err(Failure::new("select a personal credential"));
    }
    Ok((PersonalTarget { id, revision }, meta))
}

pub fn create(
    session: &mut Session,
    label: String,
    kind: String,
    collection: String,
    print_id: bool,
    detail: Option<String>,
) -> Result<()> {
    let col = resolve::collection_id(session, &collection)?;
    let mut attrs = vaultd_proto::Attrs::from([
        ("vaultd:personal".into(), Id::random().to_string()),
        ("vaultd:kind".into(), kind.clone()),
    ]);
    if let Some(detail) = detail {
        let key = match kind.as_str() {
            "password" => "vaultd:username",
            "token" => "vaultd:service",
            _ => return Err(Failure::new("notes have no service or username")),
        };
        attrs.insert(key.into(), detail);
    }
    session.elevate()?;
    let secret = session.secret_to_store()?;
    let reply = session.call(Call::CreatePersonal(CreateItem {
        label,
        collection: CollectionRef::Id(col),
        attrs,
        secret,
        content_type: "text/plain".into(),
        replace: false,
    }))?;
    let Reply::Item(item) = reply else {
        return Err(unexpected(&reply).into());
    };
    if print_id {
        println!("{}", item.id)
    }
    Ok(())
}

pub fn replace(session: &mut Session, text: &str, keep: &[String]) -> Result<()> {
    if !keep.is_empty() {
        session.require_admin("keeping permissions", false)?
    }
    let (target, meta) = target(session, text)?;
    let Reply::Grants(grants) = session.call(Call::ListGrants)? else {
        return Err(Failure::new("permissions unavailable"));
    };
    let keep = keep
        .iter()
        .map(|s| {
            resolve::pick(
                s,
                grants
                    .iter()
                    .filter(|g| g.object == ObjectMatch::Item(target.id) && g.ops == Ops::READ)
                    .map(|g| g.id),
                "read grant",
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let mut review = format!(
        "Replace {} ({})? Other item permissions will be revoked.",
        output::plain(&meta.label),
        output::short(target.id)
    );
    for g in grants.iter().filter(|g| keep.contains(&g.id)) {
        review.push_str(&format!(
            "\nKeep read access for {}",
            output::plain(&output::subject_match(&g.subject))
        ));
    }
    interaction::confirm(&review)?;
    let value = Some(session.secret_to_store()?);
    session.call(Call::EditPersonal(EditPersonal {
        target,
        label: meta.label,
        detail: None,
        value,
        keep,
    }))?;
    Ok(())
}

fn status(session: &mut Session) -> Result<LookupStatus> {
    match session.call(Call::Lookup(LookupCall::Status))? {
        Reply::Lookups(status) => Ok(status),
        other => Err(unexpected(&other).into()),
    }
}

pub fn connect(
    session: &mut Session,
    text: &str,
    exe: String,
    read: Option<Lifetime>,
) -> Result<()> {
    if read == Some(Lifetime::Process) {
        return Err(Failure::new("choose once, session or persistent"));
    }
    let mut tty = interaction::terminal()?;
    let (target, meta) = target(session, text)?;
    session.call(Call::Lookup(LookupCall::Listen { exe: exe.clone() }))?;
    writeln!(
        tty,
        "Waiting for {} to request a credential. 60 seconds.",
        output::plain(&exe)
    )?;
    let observed = loop {
        let current = status(session)?;
        if !current.observed.is_empty() {
            break current.observed;
        }
        if current.remaining == 0 {
            return Err(Failure::new("no unmatched lookup observed"));
        }
        std::thread::sleep(std::time::Duration::from_millis(450))
    };
    for lookup in observed {
        writeln!(
            tty,
            "Application  {}\nItem         {} ({})\nCollection   {}",
            output::plain(&output::subject_match(&lookup.subject)),
            output::plain(&meta.label),
            output::short(target.id),
            lookup
                .collection
                .map(|id| id.to_string())
                .unwrap_or_else(|| "any".into())
        )?;
        for (k, v) in lookup.attrs {
            writeln!(
                tty,
                "Lookup       {}={}",
                output::plain(&k),
                output::plain(&v)
            )?;
        }
        writeln!(
            tty,
            "Read access  {}",
            read.map(output::word)
                .unwrap_or_else(|| "existing policy applies".into())
        )?;
        if output::confirm("Connect this lookup?")? {
            session.call_fresh(
                || {
                    Call::Lookup(LookupCall::Connect {
                        observation: lookup.id,
                        target,
                        read,
                    })
                },
                None,
            )?;
            return Ok(());
        }
    }
    Err(Failure::new("no lookup selected"))
}

pub fn disconnect(session: &mut Session, connection: &str, revoke: Option<String>) -> Result<()> {
    session.elevate()?;
    let routes = status(session)?.connections;
    let connection = resolve::pick(connection, routes.iter().map(|r| r.lookup.id), "lookup")?;
    let route = routes
        .iter()
        .find(|r| r.lookup.id == connection)
        .ok_or_else(|| Failure::new("lookup unavailable"))?;
    let Reply::Grants(grants) = session.call(Call::ListGrants)? else {
        return Err(Failure::new("permissions unavailable"));
    };
    let candidates = grants
        .iter()
        .filter(|g| {
            g.subject == route.lookup.subject
                && g.object == ObjectMatch::Item(route.item)
                && g.ops == Ops::READ
        })
        .map(|g| g.id);
    let revoke = revoke
        .map(|text| resolve::pick(&text, candidates, "read grant"))
        .transpose()?;
    let change = revoke
        .map(|id| format!("Revoke grant {id}."))
        .unwrap_or_else(|| "Existing permissions will remain.".into());
    interaction::confirm(&format!(
        "Disconnect {} from {}? {change}",
        output::plain(&output::subject_match(&route.lookup.subject)),
        route.item
    ))?;
    session.call(Call::Lookup(LookupCall::Disconnect { connection, revoke }))?;
    Ok(())
}

pub fn assign(session: &mut Session, text: &str, exe: &Path) -> Result<()> {
    reviewed_grant(session, text, exe, Ops::READ, true)
}

pub fn reviewed_grant(
    session: &mut Session,
    text: &str,
    exe: &Path,
    ops: Ops,
    assign: bool,
) -> Result<()> {
    let exe = exe
        .canonicalize()?
        .into_os_string()
        .into_string()
        .map_err(|_| Failure::new("executable path is not UTF-8"))?;
    session.elevate()?;
    let id = resolve::item_id(session, text)?;
    let Reply::Item(item) = session.call(Call::GetItem(ById { id }))? else {
        return Err(Failure::new("item unavailable"));
    };
    let (Some(meta), Some(revision)) = (item.meta, item.revision) else {
        return Err(Failure::new("metadata unavailable"));
    };
    if assign != (is_private_key(&meta.attrs) && meta.owner.is_none()) {
        return Err(Failure::new(if assign {
            "expected an unassigned private key"
        } else {
            "review the unassigned key with item assign first"
        }));
    }
    let Reply::GrantSubject(subject) = session.call(Call::ReviewGrant { exe: exe.clone() })? else {
        return Err(Failure::new("identity unavailable"));
    };
    if assign || !session.supplied() {
        let action = if assign {
            "Assign permanent ownership and grant read access".to_string()
        } else {
            format!(
                "Grant persistent {} access",
                ops.list()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        interaction::confirm(&format!(
            "{action} to {} for {} ({id}, collection {})?",
            output::plain(&crate::apps::identity(&subject)),
            output::plain(&meta.label),
            item.collection
        ))?;
    }
    session.call_fresh(
        || Call::GrantIfCurrent {
            grant: vaultd_proto::AddGrant {
                exe: exe.clone(),
                object: ObjectMatch::Item(id),
                ops,
            },
            revision,
            subject: subject.clone(),
            assign,
        },
        None,
    )?;
    Ok(())
}

pub fn reveal(session: &mut Session, text: &str) -> Result<()> {
    let mut tty = interaction::terminal()?;
    let id = resolve::item_id(session, text)?;
    let Reply::Secret(result) = session.request(|| Call::GetSecret(ById { id }))? else {
        return Err(Failure::new("secret unavailable"));
    };
    let bytes = result.secret.expose();
    if let Ok(text) = std::str::from_utf8(bytes)
        && !text.contains('\0')
    {
        let escaped = zeroize::Zeroizing::new(output::plain(text));
        writeln!(tty, "{}", *escaped)?;
    } else {
        writeln!(tty, "Binary secret ({} bytes)", bytes.len())?;
    }
    Ok(())
}
