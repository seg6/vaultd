//! Operator views of ownership, permission records and observed use.
//! None of these commands requests a secret.

use std::collections::{BTreeMap, BTreeSet};

use vaultd_proto::client::unexpected;
use vaultd_proto::{
    ApproveUpdate, AuditTail, Call, GrantInfo, Id, ItemMeta, ObjectMatch, Reply, SubjectMatch,
    is_private_key,
};

use crate::output::{self, short, subject_match, table};
use crate::session::{Failure, Result, Session};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Show items and grants for a program, path or sandbox app ID
    #[command(name = "show", alias = "inspect")]
    Inspect {
        application: String,
        #[arg(long)]
        portal: bool,
        /// Match a single holder when the same portal ID has multiple brokers
        #[arg(long, requires = "portal")]
        holder: Option<String>,
    },
    /// List applications or group by underlying permission holder
    List {
        #[arg(long)]
        brokers: bool,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Show an item's owner, creator, last writer and relevant grants
    Item { item: String },
    /// Summarize recent events by caller, optionally for one item
    Activity {
        #[arg(long)]
        item: Option<String>,
        /// Only count events after this audit sequence number
        #[arg(long, default_value_t = 0)]
        after: u64,
    },
    /// Give a reviewed new build read access to one existing private key
    ApproveUpdate {
        item: String,
        /// Full SHA-256 of the new executable at the original path
        #[arg(long)]
        sha256: String,
    },
}

use vaultd_proto::application::{Application, Associations, applications};
use vaultd_proto::{AuditEntry, LookupCall, LookupStatus};

pub struct Report {
    labels: BTreeMap<Id, String>,
    pub apps: BTreeMap<Application, Associations>,
    pub items: BTreeMap<Id, (Id, Box<ItemMeta>)>,
    pub grants: Vec<GrantInfo>,
    pub lookups: LookupStatus,
    pub hidden: usize,
    pub history: Vec<AuditEntry>,
}

impl Report {
    pub fn load(session: &mut Session, brokers: bool, history: bool) -> Result<Self> {
        session.elevate()?;
        for _ in 0..3 {
            let version = session.revision()?;
            let items = session.inventory()?;
            let labels = if history {
                crate::resolve::collection_labels(session)
            } else {
                BTreeMap::new()
            };
            let Reply::Grants(grants) = session.call(Call::ListGrants)? else {
                return Err(Failure::new("permissions unavailable"));
            };
            let Reply::Lookups(lookups) = session.call(Call::Lookup(LookupCall::Status))? else {
                return Err(Failure::new("lookups unavailable"));
            };
            let history = if history {
                let Reply::Audit(log) = session.call(Call::AuditTail(AuditTail { count: 80 }))?
                else {
                    return Err(Failure::new("history unavailable"));
                };
                log
            } else {
                Vec::new()
            };
            if version != session.revision()? {
                continue;
            }
            let hidden = items.iter().filter(|i| i.meta.is_none()).count();
            let items = items
                .into_iter()
                .filter_map(|i| Some((i.id, (i.collection, i.meta?))))
                .collect::<BTreeMap<_, _>>();
            let apps = applications(
                items.iter().map(|(id, (col, m))| (*id, *col, m.as_ref())),
                &grants,
                &lookups,
                brokers,
            );
            return Ok(Self {
                labels,
                items,
                grants,
                apps,
                lookups,
                hidden,
                history,
            });
        }
        Err(Failure::new("vault changed during inspection. Retry"))
    }

    pub fn resolve(
        &self,
        text: &str,
        portal: bool,
        holder: Option<&str>,
    ) -> Result<(&Application, &Associations)> {
        let matching = self
            .apps
            .iter()
            .filter(|(a, _)| {
                (!portal || a.client.as_deref() == Some(text))
                    && holder.is_none_or(|s| identity(&a.holder) == s)
                    && (a.matches(text) || (a.client.is_none() && identity(&a.holder) == text))
            })
            .collect::<Vec<_>>();
        match matching.as_slice() {
            [one] => Ok(*one),
            [] => Err(Failure::new("no matching application")),
            many => {
                let mut msg = Failure::new("more than one application matches");
                for (a, _) in many {
                    msg.notes.push(format!(
                        "{}  {}  {}",
                        a.source.label(),
                        a.client.as_deref().unwrap_or_default(),
                        identity(&a.holder)
                    ))
                }
                Err(msg)
            }
        }
    }
}

pub(crate) fn identity(subject: &SubjectMatch) -> String {
    match subject {
        SubjectMatch::Package { name, exe } => format!("{name} ({exe})"),
        SubjectMatch::Digest { exe, sha256 } => format!("{exe} sha256 {sha256}"),
        _ => subject_match(subject),
    }
}

fn restriction(meta: &ItemMeta, grant: &GrantInfo) -> &'static str {
    if let Some(reason) =
        vaultd_proto::application::restriction(meta, &grant.subject, vaultd_proto::Op::Read)
    {
        if matches!(reason, vaultd_proto::application::Evidence::Signing) {
            return "signing only";
        }

        "blocked by ownership"
    } else if meta
        .written
        .as_ref()
        .is_some_and(|w| w.by != grant.subject && grant.seq <= w.at)
    {
        "predates a different writer"
    } else {
        "subject to policy"
    }
}

pub fn show(session: &mut Session, command: Option<Command>) -> Result<()> {
    session.elevate()?;
    if let Some(Command::Activity { item, after }) = command {
        return activity(session, item, after);
    }
    let report = Report::load(
        session,
        matches!(command, Some(Command::List { brokers: true, .. })),
        matches!(command, Some(Command::Inspect { .. })),
    )?;
    let index = &report.items;
    if let Some(Command::ApproveUpdate { item, sha256 }) = command {
        let item = crate::resolve::pick(&item, index.keys().copied(), "item")?;
        let previous = index
            .get(&item)
            .and_then(|(_, m)| m.owner.clone())
            .ok_or_else(|| Failure::new("no application owner for this item"))?;
        if !session.supplied() {
            crate::interaction::confirm(&format!(
                "Replace item permissions for {item} from {} with read access for build {}?",
                output::plain(&identity(&previous)),
                output::plain(&sha256)
            ))?;
        }
        let update = ApproveUpdate {
            item,
            previous,
            sha256: sha256.to_ascii_lowercase(),
        };
        return match session.call_fresh(|| Call::ApproveUpdate(update.clone()), None)? {
            Reply::Grant(_) => Ok(()),
            other => Err(unexpected(&other).into()),
        };
    }
    let grants = &report.grants;
    if let Some(Command::Item { item }) = command {
        let id = crate::resolve::pick(&item, index.keys().copied(), "item")?;
        let (collection, meta) = index
            .get(&id)
            .ok_or_else(|| Failure::new("item metadata unavailable"))?;
        let owner = if is_private_key(&meta.attrs) {
            "unassigned"
        } else {
            "user managed or unknown"
        };
        output::fields(&[
            ("item", id.to_string()),
            ("kind", vaultd_proto::application::kind(meta).into()),
            (
                "owner",
                meta.owner
                    .as_ref()
                    .map(identity)
                    .unwrap_or_else(|| owner.into()),
            ),
            (
                "creator",
                meta.creator
                    .as_ref()
                    .map(identity)
                    .unwrap_or_else(|| "unknown".into()),
            ),
            (
                "last writer",
                meta.written
                    .as_ref()
                    .map(|w| identity(&w.by))
                    .unwrap_or_else(|| "unknown".into()),
            ),
        ]);
        let rows = grants
            .iter()
            .filter_map(|g| {
                let scope = match g.object {
                    ObjectMatch::Item(i) if i == id => "item",
                    ObjectMatch::Collection(c) if c == *collection => "collection",
                    _ => return None,
                };
                let ops = g
                    .ops
                    .list()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                Some(vec![
                    short(g.id),
                    subject_match(&g.subject),
                    scope.into(),
                    ops,
                    restriction(meta, g).into(),
                ])
            })
            .collect::<Vec<_>>();
        table(
            &["GRANT", "APPLICATION", "SCOPE", "OPS", "LIMIT"],
            &rows,
            "no matching grants",
        );
        return Ok(());
    }
    if let Some(Command::Inspect {
        application,
        portal,
        holder,
    }) = command
    {
        let (app, group) = report.resolve(&application, portal, holder.as_deref())?;
        let relevant = grants
            .iter()
            .filter(|g| group.relevant(g))
            .collect::<Vec<_>>();
        let history = report
            .history
            .iter()
            .filter(|e| group.activity(app, e))
            .collect::<Vec<_>>();
        let routes = report
            .lookups
            .connections
            .iter()
            .filter(|c| group.connections.contains(&c.lookup.id))
            .collect::<Vec<_>>();
        if output::structured() {
            return output::json(
                &serde_json::json!({"application":app,"records":group,"grants":relevant,"activity":history,"lookups":routes,"hidden":report.hidden}),
            );
        }
        let mut fields = vec![
            ("Application", group.name.clone()),
            ("Source", app.source.label().into()),
        ];
        if let Some(client) = &app.client {
            fields.push(("App ID", client.clone()))
        }
        fields.push((
            if app.client.is_some() {
                "Key holder"
            } else {
                "Identity"
            },
            identity(&app.holder),
        ));
        output::fields(&fields);
        let labels = &report.labels;
        let owned = group
            .items
            .iter()
            .map(|id| {
                let (col, m) = &index[id];
                vec![
                    short(id),
                    vaultd_proto::application::kind(m).into(),
                    labels.get(col).cloned().unwrap_or_else(|| short(col)),
                    m.label.clone(),
                ]
            })
            .collect::<Vec<_>>();
        section(&["ITEM", "KIND", "COLLECTION", "NAME"], &owned);
        section(
            &["GRANT", "HOLDER", "TARGET", "OPERATIONS"],
            &relevant
                .iter()
                .map(|g| {
                    vec![
                        short(g.id),
                        output::grant_program(&g.subject),
                        match g.object {
                            ObjectMatch::Item(i) => short(i),
                            ObjectMatch::Collection(c) => format!("collection {}", short(c)),
                        },
                        g.ops
                            .list()
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", "),
                    ]
                })
                .collect::<Vec<_>>(),
        );
        section(
            &["LOOKUP", "ITEM", "MATCHES", "RELEASES"],
            &routes
                .iter()
                .map(|r| {
                    vec![
                        short(r.lookup.id),
                        short(r.item),
                        r.matches.to_string(),
                        r.releases.to_string(),
                    ]
                })
                .collect::<Vec<_>>(),
        );
        if let (Some(first), Some(last)) = (report.history.first(), report.history.last()) {
            println!("\nACTIVITY  records {}-{}", first.seq, last.seq);
            if history.is_empty() {
                println!("No matching events in this range.")
            } else {
                table(
                    &["SEQ", "CALLER", "ACTION", "RESULT"],
                    &history
                        .iter()
                        .map(|e| {
                            vec![
                                e.seq.to_string(),
                                vaultd_proto::application::actor_name(&e.record),
                                vaultd_proto::shown::event(&e.record),
                                vaultd_proto::shown::outcome(&e.record),
                            ]
                        })
                        .collect::<Vec<_>>(),
                    "",
                )
            }
        }
    } else {
        let mut list = report.apps.iter().collect::<Vec<_>>();
        list.sort_by_cached_key(|(_, group)| group.name.to_lowercase());
        if output::structured() {
            return output::json(
                &serde_json::json!({"applications":list.iter().map(|(app,group)|serde_json::json!({"application":app,"records":group})).collect::<Vec<_>>(),"hidden":report.hidden}),
            );
        }
        let verbose = matches!(command, Some(Command::List { verbose: true, .. }));
        let mut heads = vec!["APPLICATION", "SOURCE", "ITEMS", "GRANTS"];
        if verbose {
            heads.push("HOLDER")
        }
        let rows = list
            .into_iter()
            .map(|(app, group)| {
                let mut row = vec![
                    group.name.clone(),
                    app.source.label().into(),
                    group.items.len().to_string(),
                    group.grants.len().to_string(),
                ];
                if verbose {
                    row.push(identity(&app.holder))
                }
                row
            })
            .collect::<Vec<_>>();
        table(&heads, &rows, "");
    }
    if report.hidden > 0 {
        output::note(&format!(
            "{} hidden items. Counts may be incomplete.",
            report.hidden
        ))
    }
    Ok(())
}

fn section(headers: &[&str], rows: &[Vec<String>]) {
    if !rows.is_empty() {
        println!();
        table(headers, rows, "")
    }
}

#[derive(Default)]
struct Counts {
    releases: usize,
    created: usize,
    denied: usize,
    updates: usize,
    last: u64,
    items: BTreeSet<Id>,
}

fn activity(session: &mut Session, item: Option<String>, after: u64) -> Result<()> {
    let mut groups = BTreeMap::new();
    crate::audit::scan(session, after, item.as_deref(), |entry| {
        let r = entry.record;
        let Some(s) = r.subject else { return };
        let release = r.event == "GetSecret" && r.outcome == "released";
        let created = r.event == "CreateItem" && r.outcome == "ok";
        let denied = r.outcome == "denied";
        let update = r.event == "ApproveUpdate" && r.outcome == "ok";
        if !(release || created || denied || update) {
            return;
        }
        let build = s
            .package
            .or(s.sha256)
            .unwrap_or_else(|| format!("process #{}", s.instance));
        let app = r.portal.map(|p| p.app_id).or(s.app_id).unwrap_or_default();
        let counts = groups
            .entry((s.exe, build, app, s.flags))
            .or_insert_with(Counts::default);
        counts.releases += usize::from(release);
        counts.created += usize::from(created);
        counts.denied += usize::from(denied);
        counts.updates += usize::from(update);
        counts.last = entry.seq;
        counts.items.extend(r.items);
    })?;
    let rows = groups
        .into_iter()
        .map(|((exe, build, app, flags), c)| {
            vec![
                exe,
                app,
                c.releases.to_string(),
                c.created.to_string(),
                c.denied.to_string(),
                c.updates.to_string(),
                c.items.len().to_string(),
                c.last.to_string(),
                flags.join(","),
                build,
            ]
        })
        .collect::<Vec<_>>();
    table(
        &[
            "CALLER", "APP ID", "RELEASES", "CREATED", "DENIED", "UPDATES", "ITEMS", "LAST SEQ",
            "FLAGS", "IDENTITY",
        ],
        &rows,
        "no matching activity",
    );
    Ok(())
}
