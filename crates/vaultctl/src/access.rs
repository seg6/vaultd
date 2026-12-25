//! Consent decisions, standing permissions and policy management.

use crate::output::word;
use crate::resolve::{collection_id, collection_labels, item_id, pick};
use crate::session::{Failure, Result, Session};
use crate::{keyring, output};
use clap::Subcommand;
use std::path::PathBuf;
use vaultd_proto::client::unexpected;
use vaultd_proto::{
    AnswerConsent, ById, Call, ConsentInfo, ConsentState, KeyPin, Lifetime, ObjectMatch, Ops,
    Policy, Reply, SetPolicy,
};

#[derive(Subcommand)]
pub(super) enum ConsentCommand {
    /// List pending requests
    List,
    /// Inspect a pending request
    Show { request: String },
    /// Allow a request with the required proof
    Allow {
        /// Request id. Not needed when only one request is pending
        request: Option<String>,
        /// How long the access lasts [default: the shortest offered]
        #[arg(long = "for", value_name = "LIFETIME")]
        lifetime: Option<LifetimeArg>,
    },
    /// Deny a request
    Deny {
        /// Request id. Not needed when only one request is pending
        request: Option<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum LifetimeArg {
    /// For one use
    Once,
    /// Until the program exits
    Process,
    /// Until the store locks
    Session,
    /// Until revoked
    Persistent,
}

impl From<LifetimeArg> for Lifetime {
    fn from(arg: LifetimeArg) -> Lifetime {
        match arg {
            LifetimeArg::Once => Lifetime::Once,
            LifetimeArg::Process => Lifetime::Process,
            LifetimeArg::Session => Lifetime::Session,
            LifetimeArg::Persistent => Lifetime::Persistent,
        }
    }
}

#[derive(Subcommand)]
pub(super) enum GrantCommand {
    /// Inspect a recorded permission
    Show { grant: String },
    /// Evaluate a desktop request without releasing a secret
    Check {
        #[arg(required_unless_present = "request")]
        app: Option<String>,
        #[arg(value_enum, required_unless_present = "request")]
        action: Option<OpArg>,
        #[arg(required_unless_present = "request")]
        item: Option<String>,
        #[arg(long,conflicts_with_all=["app","action","item","direct"])]
        request: Option<String>,
        #[arg(long)]
        direct: bool,
    },
    /// Grant an explicit operation on one item to an executable
    Grant {
        exe: PathBuf,
        #[arg(value_enum)]
        action: OpArg,
        item: String,
    },
    /// List grants
    List {
        /// Also show what each grant matches the program on: its path, and
        /// its digest for one exact build
        #[arg(short, long)]
        verbose: bool,
    },
    /// Revoke a grant
    Revoke {
        /// Grant id
        grant: String,
    },
    /// Give a program access to an item, or to a whole collection, without
    /// asking each time
    Add {
        /// Path of the program's executable
        #[arg(long, value_name = "PATH")]
        exe: PathBuf,
        /// Item id
        #[arg(long, required_unless_present = "collection")]
        item: Option<String>,
        /// Collection alias or id
        #[arg(long, conflicts_with = "item")]
        collection: Option<String>,
        /// Operations to allow
        #[arg(
            long,
            value_enum,
            value_delimiter = ',',
            default_value = "read,write,delete"
        )]
        ops: Vec<OpArg>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(super) enum OpArg {
    Read,
    Write,
    Delete,
}

#[derive(Subcommand)]
pub(super) enum PolicyCommand {
    /// Show rules and minimum approval
    Summary,
    /// Print the policy as TOML
    Show,
    /// Replace the policy with the rules in a TOML file
    Set {
        /// TOML file with the new rules
        file: PathBuf,
        /// Accept a file with no rules. vaultd then asks for the password
        /// on every access and remembers nothing
        #[arg(long)]
        allow_empty: bool,
    },
}

/// The request a command is about: the one named, or the only one waiting.
fn waiting_request(waiting: &[ConsentInfo], named: Option<&str>) -> Result<ConsentInfo> {
    match (named, waiting) {
        (Some(text), _) => {
            let id = pick(text, waiting.iter().map(|info| info.id), "request")?;
            waiting
                .iter()
                .find(|info| info.id == id)
                .cloned()
                .ok_or_else(|| Failure::new("that request is no longer pending"))
        }
        (None, [only]) => Ok(only.clone()),
        (None, []) => Err(Failure::new("no request is pending")),
        (None, _) => Err(Failure::new(
            "several requests are pending. Give a request id from `vaultctl consent list`.",
        )),
    }
}

pub(super) fn consent(session: &mut Session, command: ConsentCommand) -> Result<()> {
    let waiting = match session.call(Call::ListConsents)? {
        Reply::Consents(waiting) => waiting,
        other => return Err(unexpected(&other).into()),
    };
    let (request, answer, lifetime) = match command {
        ConsentCommand::Show { request } => {
            let info = waiting_request(&waiting, Some(&request))?;
            if output::structured() {
                return output::json(&info);
            }
            output::consent(&info);
            return Ok(());
        }
        ConsentCommand::List => {
            if output::structured() {
                return output::json(&waiting);
            }
            output::consents(&waiting);
            return Ok(());
        }
        ConsentCommand::Allow { request, lifetime } => {
            (request, true, lifetime.map(Lifetime::from))
        }
        ConsentCommand::Deny { request } => (request, false, None),
    };
    let info = waiting_request(&waiting, request.as_deref())?;
    if let Some(lifetime) = lifetime
        && !info.unlock
        && !info.lifetimes.contains(&lifetime)
    {
        let offered: Vec<String> = info.lifetimes.iter().map(|l| word(*l)).collect();
        return Err(Failure::message(format!(
            "this request can only be allowed for: {}",
            offered.join(", ")
        )));
    }
    if answer && !session.supplied() {
        crate::interaction::prompt(&format!(
            "Allow {} to {}?",
            output::plain(&info.subject.exe),
            output::plain(&output::wanted(&info))
        ))?;
    }
    let touch = answer
        && (info.required == Some(vaultd_proto::Level::Touch)
            || matches!(session.call(Call::Status)?, Reply::Status(status) if status.touch));
    let reply = if touch {
        None
    } else {
        let password = answer
            .then(|| session.password("Vault password"))
            .transpose()?;
        session.answer_password(AnswerConsent {
            id: info.id,
            password,
            key: None,
            lifetime,
        })?
    };
    let done = match reply {
        Some(Reply::Consent(done)) => done,
        Some(other) => return Err(unexpected(&other).into()),
        None => session.with_key(
            "Use your security key to allow it.",
            |pin| {
                Call::AnswerConsent(AnswerConsent {
                    id: info.id,
                    password: None,
                    key: Some(KeyPin { pin, device: None }),
                    lifetime,
                })
            },
            |reply| match reply {
                Reply::Consent(done) => Some(done),
                _ => None,
            },
        )?,
    };
    match (done.state, answer) {
        (ConsentState::Granted, _) | (ConsentState::Dismissed, false) => {}
        (ConsentState::Denied, _) => {
            return Err(Failure::new(
                "request denied: the policy forbids it, or the program changed after it asked",
            ));
        }
        _ => {
            return Err(Failure::new(
                "the request was closed before it could be allowed",
            ));
        }
    }
    Ok(())
}

pub(super) fn grant(session: &mut Session, command: GrantCommand) -> Result<()> {
    let list = |session: &mut Session| match session.request(|| Call::ListGrants)? {
        Reply::Grants(grants) => Ok(grants),
        other => Err(Failure::from(unexpected(&other))),
    };
    match command {
        GrantCommand::Show { grant } => {
            let grants = list(session)?;
            let id = pick(&grant, grants.iter().map(|g| g.id), "grant")?;
            let g = grants
                .iter()
                .find(|g| g.id == id)
                .ok_or_else(|| Failure::new("unknown grant"))?;
            if output::structured() {
                return output::json(g);
            }
            let mut fields = vec![
                ("Holder", output::subject_match(&g.subject)),
                ("Target", target(g.object)),
                ("Operations", ops(g.ops)),
                ("Lifetime", word(g.lifetime)),
                ("Origin", word(g.origin)),
                ("Grant uses", g.uses.to_string()),
            ];
            if let ObjectMatch::Item(id) = g.object
                && let Reply::Item(item) = session.call(Call::GetItem(ById { id }))?
                && let Some(m) = item.meta
                && let Some(app) = vaultd_proto::application::Application::of(&m)
                && app.holder == g.subject
                && let Some(id) = app.client
            {
                fields.push(("For", id))
            }
            output::fields(&fields)
        }
        GrantCommand::Check {
            app,
            action,
            item,
            request,
            direct,
        } => {
            use vaultd_proto::{Channel, Preview};
            let query = if let Some(text) = request {
                session.elevate()?;
                let Reply::Consents(requests) = session.call(Call::ListConsents)? else {
                    return Err(Failure::new("request unavailable"));
                };
                Preview::Request(waiting_request(&requests, Some(&text))?.id)
            } else if let (Some(name), Some(op), Some(text)) = (app, action, item) {
                let report = crate::apps::Report::load(session, false, false)?;
                let item = pick(&text, report.items.keys().copied(), "item")?;
                let (app, _) = report.resolve(&name, false, None)?;
                Preview::Application {
                    application: app.clone(),
                    item,
                    op: op.into(),
                    channel: if direct {
                        Channel::Direct
                    } else {
                        Channel::Relayed
                    },
                }
            } else {
                return Err(Failure::new("expected APP ACTION ITEM or --request ID"));
            };
            let caller = match &query {
                Preview::Application { application, .. } => {
                    crate::apps::identity(&application.holder)
                }
                Preview::Request(id) => format!("request {id}"),
            };
            let live = matches!(query, Preview::Request(_));
            let Reply::Preview(preview) = session.call(Call::Preview(query))? else {
                return Err(Failure::new("preview unavailable"));
            };
            if output::structured() {
                return output::json(
                    &serde_json::json!({"caller":caller,"live":live,"preview":preview}),
                );
            }
            let mut pairs = vec![
                ("Decision", word(preview.decision)),
                ("Reason", preview.reason),
                (
                    if live {
                        "Live request"
                    } else {
                        "Hypothetical caller"
                    },
                    caller,
                ),
                (
                    "Channel",
                    if preview.channel == Channel::Relayed {
                        "desktop".into()
                    } else {
                        "direct".into()
                    },
                ),
            ];
            if let Some(level) = preview.approval {
                pairs.push(("Approval", word(level)))
            }
            if let Some(id) = preview.grant {
                pairs.push(("Grant", output::short(id)))
            }
            output::fields(&pairs)
        }
        GrantCommand::Grant { exe, action, item } => {
            let ops = Ops {
                read: action == OpArg::Read,
                write: action == OpArg::Write,
                delete: action == OpArg::Delete,
            };
            crate::personal::reviewed_grant(session, &item, &exe, ops, false)?;
        }
        GrantCommand::List { verbose } => {
            let grants = list(session)?;
            if output::structured() {
                return output::json(&grants);
            }
            if !verbose {
                let ids = output::identifiers(grants.iter().map(|g| g.id));
                let rows = grants
                    .iter()
                    .map(|g| {
                        vec![
                            ids[&g.id].clone(),
                            output::grant_program(&g.subject),
                            target(g.object),
                            ops(g.ops),
                        ]
                    })
                    .collect::<Vec<_>>();
                output::table(&["GRANT", "HOLDER", "TARGET", "OPERATIONS"], &rows, "");
                return Ok(());
            }
            let mut labels = collection_labels(session);
            for grant in &grants {
                if let ObjectMatch::Item(id) = grant.object
                    && !labels.contains_key(&id)
                    && let Ok(Reply::Item(item)) = session.call(Call::GetItem(ById { id }))
                    && let Some(meta) = item.meta
                {
                    labels.insert(id, meta.label);
                }
            }
            output::grants(&grants, &labels, verbose);
        }
        GrantCommand::Revoke { grant } => {
            let known = list(session)?;
            let id = pick(&grant, known.iter().map(|g| g.id), "grant")?;
            if !session.supplied() {
                let grant = known
                    .iter()
                    .find(|g| g.id == id)
                    .ok_or_else(|| Failure::new("unknown grant"))?;
                crate::interaction::confirm(&format!(
                    "Revoke {} for {} on {}? Released copies may remain.",
                    ops(grant.ops),
                    output::plain(&crate::apps::identity(&grant.subject)),
                    target(grant.object)
                ))?;
            }
            session.request(|| Call::RevokeGrant(ById { id }))?;
        }
        GrantCommand::Add {
            exe,
            item,
            collection,
            ops,
        } => {
            session.elevate()?;
            let object = match (item, collection) {
                (Some(item), _) => ObjectMatch::Item(item_id(session, &item)?),
                (None, Some(collection)) => {
                    ObjectMatch::Collection(collection_id(session, &collection)?)
                }
                (None, None) => return Err(Failure::new("give --item or --collection")),
            };
            let ops = Ops {
                read: ops.contains(&OpArg::Read),
                write: ops.contains(&OpArg::Write),
                delete: ops.contains(&OpArg::Delete),
            };
            if !session.supplied() {
                let scope = match object {
                    ObjectMatch::Collection(id) => {
                        format!("all current and future items in collection {id}")
                    }
                    ObjectMatch::Item(id) => format!(
                        "item {id}, assigning ownership if this is an unassigned private key"
                    ),
                };
                crate::interaction::confirm(&format!(
                    "Grant {} access to {} for {scope}?",
                    self::ops(ops),
                    output::plain(&exe.to_string_lossy())
                ))?;
            }
            keyring::grant(session, &exe, object, ops)?;
        }
    }
    Ok(())
}

pub(super) fn policy(session: &mut Session, command: PolicyCommand) -> Result<()> {
    match command {
        PolicyCommand::Summary => {
            session.elevate()?;
            let version = session.revision()?;
            let Reply::Policy(policy) = session.call(Call::GetPolicy)? else {
                return Err(Failure::new("policy unavailable"));
            };
            let Reply::Status(status) = session.call(Call::Status)? else {
                return Err(Failure::new("status unavailable"));
            };
            if version != session.revision()? {
                return Err(Failure::new("policy changed during inspection. Retry"));
            }
            let method = if status.touch {
                "security key"
            } else {
                "password"
            };
            if output::structured() {
                return output::json(&serde_json::json!({"approval":method,"policy":policy}));
            }
            output::fields(&[("Approval minimum", method.into())]);
            for (index, rule) in policy.rules.iter().enumerate() {
                println!("\nRule {}", index + 1);
                let mut fields = vec![("Action", word(rule.action))];
                if matches!(
                    rule.action,
                    vaultd_proto::Action::Ask | vaultd_proto::Action::AskAlways
                ) {
                    let configured = rule.level.unwrap_or(vaultd_proto::Level::Password);
                    fields.push(("Configured", word(configured)));
                    fields.push((
                        "Effective",
                        word(if status.touch {
                            vaultd_proto::Level::Touch
                        } else {
                            configured
                        }),
                    ));
                }
                if let Some(limit) = rule.max_lifetime {
                    fields.push(("Max grant", word(limit)))
                }
                if let Some(classes) = &rule.subject.class {
                    fields.push((
                        "Class",
                        classes.iter().map(word).collect::<Vec<_>>().join(", "),
                    ))
                }
                if let Some(v) = &rule.subject.exe {
                    fields.push(("Executable", v.clone()))
                }
                if let Some(v) = &rule.subject.package {
                    fields.push(("Package", v.join(", ")))
                }
                if let Some(v) = &rule.subject.app_id {
                    fields.push(("App ID", v.join(", ")))
                }
                if let Some(v) = &rule.object.collection {
                    fields.push(("Collection", v.join(", ")))
                }
                if let Some(v) = &rule.channel {
                    fields.push(("Channel", v.iter().map(word).collect::<Vec<_>>().join(", ")))
                }
                if let Some(v) = &rule.op {
                    fields.push((
                        "Operation",
                        v.iter().map(word).collect::<Vec<_>>().join(", "),
                    ))
                }
                if rule.notify {
                    fields.push(("Notify", "yes".into()))
                }
                output::fields(&fields)
            }
        }
        PolicyCommand::Show => match session.request(|| Call::GetPolicy)? {
            Reply::Policy(policy) => {
                let text = toml::to_string(&policy)
                    .map_err(|err| Failure::message(format!("cannot render the policy: {err}")))?;
                print!("{text}");
            }
            other => return Err(unexpected(&other).into()),
        },
        PolicyCommand::Set { file, allow_empty } => {
            let text = std::fs::read_to_string(&file).map_err(|err| {
                Failure::message(format!(
                    "cannot read {}: {}",
                    file.display(),
                    output::os_error(&err)
                ))
            })?;
            let policy: Policy = match toml::from_str(&text) {
                Ok(policy) => policy,
                Err(err) => {
                    // The parser points at the line of the user's own file
                    // over several lines, and they are kept.
                    output::error_lines(&format!(
                        "{} is not valid, nothing was changed: {}",
                        file.display(),
                        err.to_string().trim_end()
                    ));
                    return Err(Failure::new(""));
                }
            };
            if policy.rules.is_empty() && !allow_empty {
                return Err(Failure::message(format!(
                    "{} has no rules. Pass --allow-empty if that is intended.",
                    file.display()
                )));
            }
            session.request(|| {
                Call::SetPolicy(SetPolicy {
                    policy: policy.clone(),
                })
            })?;
        }
    }
    Ok(())
}

fn target(object: ObjectMatch) -> String {
    match object {
        ObjectMatch::Item(id) => output::short(id),
        ObjectMatch::Collection(id) => format!("collection {}", output::short(id)),
    }
}

fn ops(ops: Ops) -> String {
    ops.list()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

impl From<OpArg> for vaultd_proto::Op {
    fn from(op: OpArg) -> Self {
        match op {
            OpArg::Read => Self::Read,
            OpArg::Delete => Self::Delete,
            OpArg::Write => Self::Write,
        }
    }
}
