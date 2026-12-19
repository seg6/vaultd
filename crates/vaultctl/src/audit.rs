//! Audit display and verification against the system journal.

use crate::resolve::collection_labels;
use crate::session::{Failure, Result, Session};
use crate::{journal, output};
use clap::Subcommand;
use vaultd_proto::client::unexpected;
use vaultd_proto::{AuditTail, Call, Reply};

#[derive(Subcommand)]
pub(super) enum AuditCommand {
    /// Inspect a recorded event
    Show { sequence: u64 },
    /// Show the newest records
    Tail {
        /// Number of records to show
        #[arg(short = 'n', long, default_value_t = 20)]
        count: u32,
        /// Show each program's full path and pid, and the full date
        #[arg(short, long)]
        verbose: bool,
    },
    /// Verify that no record was changed or removed
    Verify {
        /// Also compare the log's end with the copy in the journal, which
        /// shows records cut from the end. In system mode the copy is the
        /// core's, readable by root and the systemd-journal group
        #[arg(long)]
        with_journal: bool,
    },
}

#[derive(clap::Args, Default)]
pub struct Filter {
    #[arg(long)]
    app: Option<String>,
    #[arg(long)]
    item: Option<String>,
    #[arg(long)]
    failed: bool,
    #[arg(long)]
    after: Option<u64>,
    #[arg(long,default_value_t=20,value_parser=clap::value_parser!(u32).range(1..=10000))]
    limit: u32,
}

impl Filter {
    fn matches(&self, e: &vaultd_proto::AuditEntry) -> bool {
        let r = &e.record;
        if self.failed
            && vaultd_proto::shown::outcome(r) != "refused"
            && !matches!(
                r.outcome.as_str(),
                "denied" | "failed" | "wrong" | "refused" | "error" | "timed-out" | "dismissed"
            )
        {
            return false;
        }
        if let Some(name) = &self.app
            && !r.portal.as_ref().is_some_and(|p| p.app_id == *name)
            && !r
                .subject
                .as_ref()
                .is_some_and(|s| s.exe == *name || output::program(s).eq_ignore_ascii_case(name))
        {
            return false;
        }
        true
    }
}

fn filtered(session: &mut Session, filter: &Filter) -> Result<Vec<vaultd_proto::AuditEntry>> {
    use std::collections::VecDeque;
    let mut matched = VecDeque::new();
    scan(
        session,
        filter.after.unwrap_or_default(),
        filter.item.as_deref(),
        |entry| {
            if filter.matches(&entry) {
                if matched.len() >= filter.limit as usize {
                    matched.pop_front();
                }
                matched.push_back(entry);
            }
        },
    )?;
    Ok(matched.into())
}

pub(super) fn scan(
    session: &mut Session,
    mut after: u64,
    item: Option<&str>,
    mut visit: impl FnMut(vaultd_proto::AuditEntry),
) -> Result<()> {
    let mut through = None;
    let mut selected = None;
    if let Some(id) = item
        && (id.len() < 4 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(Failure::new("expected an item ID"));
    }
    loop {
        let Reply::AuditPage(page) =
            session.call(Call::AuditPage(vaultd_proto::AuditQuery { after, through }))?
        else {
            return Err(Failure::new("audit unavailable"));
        };
        through = Some(page.through);
        if let Some(seq) = page.unreadable.first() {
            return Err(Failure::message(format!(
                "unreadable audit record {seq}. Run vaultctl audit verify"
            )));
        }
        if after < page.pruned_through {
            if output::structured() {
                return Err(Failure::new(format!(
                    "audit records through {} are outside retention",
                    page.pruned_through
                )));
            }
            output::note(&format!(
                "records through {} are outside retention",
                page.pruned_through
            ));
            after = page.pruned_through;
        }
        for e in page.entries {
            if e.seq != after.saturating_add(1) {
                return Err(Failure::new(format!(
                    "audit gap before record {}. Run vaultctl audit verify",
                    e.seq
                )));
            }
            after = e.seq;
            if let Some(text) = item {
                let mut hit = false;
                for id in &e.record.items {
                    if id.to_string().starts_with(&text.to_ascii_lowercase()) {
                        if selected.is_some_and(|prev| prev != *id) {
                            return Err(Failure::new("ambiguous item ID"));
                        }
                        selected = Some(*id);
                        hit = true
                    }
                }
                if !hit {
                    continue;
                }
            }
            visit(e);
        }
        let Some(next) = page.next else {
            if after < page.through {
                return Err(Failure::new("audit range changed during inspection"));
            }
            break;
        };
        if next != after {
            return Err(Failure::new("invalid audit cursor"));
        }
    }
    Ok(())
}

fn summary(entries: &[vaultd_proto::AuditEntry]) {
    let (Some(first), Some(last)) = (entries.first(), entries.last()) else {
        return;
    };
    let routine = |e: &vaultd_proto::AuditEntry| {
        e.record.event == "AuthenticateKey"
            && e.record.outcome == "ok"
            && e.record
                .subject
                .as_ref()
                .is_some_and(|s| s.exe == "/usr/bin/vaultctl" && s.flags.is_empty())
    };
    let grouped = entries.iter().filter(|e| routine(e)).count();
    if grouped > 0 {
        println!(
            "Records {}-{}    {} summarized\n",
            first.seq,
            last.seq,
            output::count(grouped, "routine key check")
        )
    }
    let rows = entries
        .iter()
        .filter(|e| !routine(e))
        .map(|e| {
            let r = &e.record;
            vec![
                e.seq.to_string(),
                output::time_short(e.ts),
                vaultd_proto::application::actor_name(r),
                vaultd_proto::shown::event(r),
                vaultd_proto::shown::outcome(r),
            ]
        })
        .collect::<Vec<_>>();
    output::table(
        &["SEQ", "TIME", "APPLICATION", "ACTION", "RESULT"],
        &rows,
        "",
    )
}

pub(super) fn run(
    session: &mut Session,
    command: Option<AuditCommand>,
    filter: Filter,
) -> Result<()> {
    let Some(command) = command else {
        let entries = if filter.app.is_none()
            && filter.item.is_none()
            && !filter.failed
            && filter.after.is_none()
        {
            let Reply::Audit(entries) = session.call(Call::AuditTail(AuditTail {
                count: filter.limit,
            }))?
            else {
                return Err(Failure::new("history unavailable"));
            };
            entries
        } else {
            filtered(session, &filter)?
        };
        if output::structured() {
            return output::json(&entries);
        }
        summary(&entries);
        return Ok(());
    };
    if filter.app.is_some()
        || filter.item.is_some()
        || filter.failed
        || filter.after.is_some()
        || filter.limit != 20
    {
        return Err(Failure::new("filters apply to audit without a subcommand"));
    }
    match command {
        AuditCommand::Show { sequence } => {
            if sequence == 0 {
                return Err(Failure::new("sequence numbers start at 1"));
            }
            let Reply::AuditPage(page) =
                session.call(Call::AuditPage(vaultd_proto::AuditQuery {
                    after: sequence - 1,
                    through: Some(sequence),
                }))?
            else {
                return Err(Failure::new("history unavailable"));
            };
            if !page.unreadable.is_empty() {
                return Err(Failure::new("unreadable record"));
            }
            let e = page
                .entries
                .first()
                .ok_or_else(|| Failure::new("record unavailable or outside retention"))?;
            if output::structured() {
                return output::json(e);
            }
            let r = &e.record;
            let mut rows = vec![
                ("Sequence", e.seq.to_string()),
                ("Time", output::time(e.ts)),
                ("Action", vaultd_proto::shown::event(r)),
                ("Result", vaultd_proto::shown::outcome(r)),
            ];
            if let Some(s) = &r.subject {
                rows.push(("Caller", s.exe.clone()));
                if let Some(app) = &s.app_id {
                    rows.push(("App ID", app.clone()))
                }
            }
            if let Some(portal) = &r.portal {
                rows.push(("Reported ID", portal.app_id.clone()));
                rows.push((
                    "Source",
                    if portal.service_owner {
                        "portal"
                    } else {
                        "reported"
                    }
                    .into(),
                ));
            }
            if let Some(channel) = r.channel {
                rows.push(("Channel", output::word(channel)))
            }
            for item in &r.items {
                rows.push(("Item", item.to_string()))
            }
            if let Some(detail) = &r.detail {
                rows.push(("Detail", detail.clone()))
            }
            output::fields(&rows);
        }
        AuditCommand::Tail { count, verbose } => {
            let Reply::Audit(entries) = session.call(Call::AuditTail(AuditTail { count }))? else {
                return Err(Failure::new("history unavailable"));
            };
            if output::structured() {
                return output::json(&entries);
            }
            let labels = collection_labels(session);
            output::audit(&entries, &labels, verbose);
        }
        AuditCommand::Verify { with_journal } => match session.call(Call::AuditVerify)? {
            Reply::AuditVerify(verdict) if verdict.ok => {
                println!(
                    "{}, chain intact",
                    output::count(verdict.records as usize, "record")
                );
                if with_journal {
                    against_journal(&verdict)?;
                }
            }
            Reply::AuditVerify(verdict) => {
                return Err(Failure::message(format!(
                    "audit log broken at record {}, the {} before it are intact",
                    verdict.first_bad.unwrap_or(0),
                    output::count(verdict.records as usize, "record")
                )));
            }
            other => return Err(unexpected(&other).into()),
        },
    }
    Ok(())
}

/// Compares the end of an intact chain with the journal's copy.
fn against_journal(verdict: &vaultd_proto::AuditVerifyReply) -> Result<()> {
    let (Some(store), Some(last)) = (&verdict.store, verdict.last) else {
        return Err(Failure::new(
            "the core does not say where its log ends; it is older than this vaultctl",
        ));
    };
    match journal::newest(store) {
        journal::Witness::Saw(seen) if seen > last => Err(Failure::message(format!(
            "the journal saw record {seen}, the log ends at {last}: {} cut from the end",
            if seen == last + 1 {
                format!("record {seen} was")
            } else {
                format!("records {} to {seen} were", last + 1)
            }
        ))),
        journal::Witness::Saw(seen) if seen == last => {
            println!("the journal's copy ends at the same record, {last}");
            Ok(())
        }
        journal::Witness::Saw(seen) => {
            // Records the journal dropped, or sent while it was not running.
            println!(
                "the journal's copy ends at record {seen}, before the log's {last}: nothing was cut"
            );
            Ok(())
        }
        journal::Witness::Nothing => {
            println!(
                "the journal holds no records of this store that you can read; \
                 in system mode they are the core's, readable by root and the systemd-journal group"
            );
            Ok(())
        }
        journal::Witness::Unavailable(why) => Err(Failure::message(why)),
    }
}
