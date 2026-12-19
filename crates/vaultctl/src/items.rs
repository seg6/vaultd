//! Create, retrieve and change items. Only explicit reads print secret bytes.

use crate::output;
use crate::output::{fields, short, table, word};
use crate::resolve::{
    attr_map, collection_id, collection_labels, item_id, items, no_item, parse_attr,
};
use crate::session::{Failure, Result, Session};
use clap::Subcommand;
use std::io::{self, IsTerminal, Write};
use vaultd_proto::client::unexpected;
use vaultd_proto::{
    Access, ById, Call, CollectionRef, CreateItem, ItemRef, ListItems, Reply, Search, Secret,
    UpdateItem,
};

#[derive(Subcommand)]
pub(super) enum ItemCommand {
    /// Create a personal credential
    Create {
        label: String,
        #[arg(long,default_value="password",value_parser=["password","note","token"])]
        kind: String,
        #[arg(short, long, default_value = "default")]
        collection: String,
        #[arg(long)]
        print_id: bool,
        #[arg(long)]
        detail: Option<String>,
    },
    /// Replace the value of a personal credential
    Replace {
        item: String,
        #[arg(long)]
        keep: Vec<String>,
    },
    /// Detect and connect an application's next unmatched search
    Connect {
        item: String,
        #[arg(long)]
        exe: String,
        #[arg(long, value_enum)]
        read: Option<crate::access::LifetimeArg>,
    },
    /// Remove a route, optionally revoking its read grant
    Disconnect {
        connection: String,
        #[arg(long)]
        revoke: Option<String>,
    },
    /// Bind an unassigned private key to an executable
    Assign {
        item: String,
        #[arg(long)]
        exe: std::path::PathBuf,
    },
    /// Display an escaped secret on the controlling terminal
    Reveal { item: String },
    /// Add an item
    ///
    /// The secret is read from standard input. On a terminal it is typed
    /// at a prompt and not shown.
    Add {
        /// Display name of the item
        #[arg(long)]
        label: String,
        /// Attribute to find the item by (repeatable)
        #[arg(short, long = "attr", value_name = "KEY=VALUE", value_parser = parse_attr)]
        attrs: Vec<(String, String)>,
        /// Collection alias or id
        #[arg(short, long, default_value = "default")]
        collection: String,
        /// Replace the item that has exactly these attributes
        #[arg(long)]
        replace: bool,
        /// Content type of the secret
        #[arg(long = "type", value_name = "MIME", default_value = "text/plain")]
        content_type: String,
    },
    /// Find items that have all the given attributes
    Search {
        /// Attribute the item must have (repeatable)
        #[arg(short, long = "attr", value_name = "KEY=VALUE", value_parser = parse_attr)]
        attrs: Vec<(String, String)>,
        /// Search only this collection (alias or id)
        #[arg(short, long)]
        collection: Option<String>,
    },
    /// List the items in a collection
    List {
        #[arg(long, conflicts_with = "collection")]
        all: bool,
        /// Collection alias or id
        #[arg(short, long, default_value = "default")]
        collection: String,
    },
    /// Inspect metadata and permissions
    Show {
        #[arg(short, long)]
        verbose: bool,
        /// Item id
        item: String,
    },
    /// Print an item's secret
    Get {
        /// Item id. Leave it out to select the item with --attr
        item: Option<String>,
        /// Attribute the item must have (repeatable)
        #[arg(short, long = "attr", value_name = "KEY=VALUE", value_parser = parse_attr)]
        attrs: Vec<(String, String)>,
    },
    /// Change an item's label
    Rename {
        /// Item id
        item: String,
        /// New label
        label: String,
    },
    /// Delete an item
    #[command(name = "delete", alias = "rm")]
    Rm {
        /// Item id
        item: String,
    },
}

/// Runs a listing, and once more with the password if some of it came back
/// locked or without its metadata.
fn listing(session: &mut Session, make: impl Fn() -> Call) -> Result<Vec<ItemRef>> {
    let found = items(session.request(&make)?)?;
    let hidden = found.iter().any(|item| {
        item.access == Access::Locked || (item.access == Access::Ask && item.meta.is_none())
    });
    if !hidden {
        return Ok(found);
    }
    session.elevate()?;
    items(session.call(make())?)
}

fn print_items(found: &[ItemRef]) -> Result<()> {
    if crate::output::structured() {
        return crate::output::json(&found);
    }
    let ids = output::identifiers(found.iter().map(|i| i.id));
    let rows = found
        .iter()
        .map(|i| {
            let mut row = vec![ids[&i.id].clone()];
            if let Some(m) = &i.meta {
                row.push(if i.access != Access::Granted {
                    "Unavailable".into()
                } else {
                    vaultd_proto::application::Application::of(m)
                        .map(|a| a.name())
                        .unwrap_or_else(|| {
                            if m.attrs.contains_key("vaultd:personal") {
                                "You".into()
                            } else {
                                "Unassigned".into()
                            }
                        })
                });
                row.push(vaultd_proto::application::kind(m).into());
                row.push(m.label.clone());
            } else {
                row.extend(["-".into(), word(i.access), "-".into()])
            }
            row
        })
        .collect::<Vec<_>>();
    table(&["ITEM", "APPLICATION", "KIND", "NAME"], &rows, "");
    Ok(())
}

pub(super) fn run(session: &mut Session, command: ItemCommand) -> Result<()> {
    match command {
        ItemCommand::Create {
            label,
            kind,
            collection,
            print_id,
            detail,
        } => return crate::personal::create(session, label, kind, collection, print_id, detail),
        ItemCommand::Connect { item, exe, read } => {
            return crate::personal::connect(session, &item, exe, read.map(Into::into));
        }
        ItemCommand::Disconnect { connection, revoke } => {
            return crate::personal::disconnect(session, &connection, revoke);
        }
        ItemCommand::Replace { item, keep } => {
            return crate::personal::replace(session, &item, &keep);
        }
        ItemCommand::Assign { item, exe } => return crate::personal::assign(session, &item, &exe),
        ItemCommand::Reveal { item } => return crate::personal::reveal(session, &item),
        ItemCommand::Add {
            label,
            attrs,
            collection,
            replace,
            content_type,
        } => {
            let secret = session.secret_to_store()?;
            let attrs = attr_map(attrs);
            let collection = CollectionRef::Id(collection_id(session, &collection)?);
            let reply = session.request(|| {
                Call::CreateItem(CreateItem {
                    collection: collection.clone(),
                    label: label.clone(),
                    attrs: attrs.clone(),
                    secret: Secret::new(secret.expose().to_vec()),
                    content_type: content_type.clone(),
                    replace,
                })
            })?;
            match reply {
                Reply::Item(item) => println!("{}", item.id),
                other => return Err(unexpected(&other).into()),
            }
        }
        ItemCommand::Search { attrs, collection } => {
            let attrs = attr_map(attrs);
            let collection = match collection {
                Some(text) => Some(CollectionRef::Id(collection_id(session, &text)?)),
                None => None,
            };
            let found = listing(session, || {
                Call::Search(Search {
                    attrs: attrs.clone(),
                    collection: collection.clone(),
                })
            })?;
            print_items(&found)?;
        }
        ItemCommand::List { all: true, .. } => {
            session.elevate()?;
            return print_items(&session.inventory()?);
        }
        ItemCommand::List { collection, .. } => {
            let collection = CollectionRef::Id(collection_id(session, &collection)?);
            let found = listing(session, || {
                Call::ListItems(ListItems {
                    collection: collection.clone(),
                })
            })?;
            print_items(&found)?;
        }
        ItemCommand::Show { item, verbose } => {
            let id = item_id(session, &item)?;
            session.elevate()?;
            let version = session.revision()?;
            let Reply::Item(shown) = session
                .call(Call::GetItem(ById { id }))
                .map_err(no_item(id))?
            else {
                return Err(Failure::new("item unavailable"));
            };
            let Reply::Grants(grants) = session.call(Call::ListGrants)? else {
                return Err(Failure::new("permissions unavailable"));
            };
            let grants = grants
                .iter()
                .filter(|g| match g.object {
                    vaultd_proto::ObjectMatch::Item(item) => item == id,
                    vaultd_proto::ObjectMatch::Collection(col) => col == shown.collection,
                })
                .collect::<Vec<_>>();
            let labels = collection_labels(session);
            if version != session.revision()? {
                return Err(Failure::new("vault changed during inspection. Retry"));
            }
            if output::structured() {
                return output::json(&serde_json::json!({"item":shown,"grants":grants}));
            }
            let mut pairs = Vec::new();
            if let Some(meta) = &shown.meta {
                pairs.push(("Name", meta.label.clone()));
            }
            pairs.push(("item", shown.id.to_string()));
            pairs.push(("collection", output::labelled(&shown.collection, &labels)));
            if verbose {
                pairs.push(("caller access", word(shown.access)));
            }
            if let Some(meta) = &shown.meta {
                pairs.push(("Kind", vaultd_proto::application::kind(meta).into()));
                if let Some(app) = vaultd_proto::application::Application::of(meta) {
                    pairs.push(("Application", app.name()));
                    pairs.push(("Source", app.source.label().into()));
                    if let Some(client) = app.client {
                        pairs.push(("App ID", client));
                    }
                    pairs.push(("Holder", crate::output::subject_match(&app.holder)));
                }
                if let Some(creator) = &meta.creator
                    && (verbose || Some(creator) != meta.owner.as_ref())
                {
                    pairs.push(("Creator", crate::apps::identity(creator)));
                }
                if let Some(writer) = &meta.written
                    && (verbose || Some(&writer.by) != meta.owner.as_ref())
                {
                    pairs.push(("Last writer", crate::apps::identity(&writer.by)));
                }
                if verbose {
                    pairs.push(("Type", meta.content_type.clone()));
                    pairs.push(("Created", output::time_zone(meta.created)));
                    pairs.push(("Modified", output::time_zone(meta.modified)));
                    for (key, value) in &meta.attrs {
                        pairs.push(("Attribute", format!("{key}={value}")));
                    }
                }
            } else {
                pairs.push(("Metadata", "hidden".into()));
            }
            fields(&pairs);
            if !grants.is_empty() {
                let rows = grants
                    .iter()
                    .map(|g| {
                        vec![
                            short(g.id),
                            output::grant_program(&g.subject),
                            match g.object {
                                vaultd_proto::ObjectMatch::Item(_) => "item".into(),
                                vaultd_proto::ObjectMatch::Collection(_) => "collection".into(),
                            },
                            g.ops
                                .list()
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", "),
                            word(g.lifetime),
                        ]
                    })
                    .collect::<Vec<_>>();
                println!("\nRECORDED PERMISSIONS");
                table(
                    &["GRANT", "HOLDER", "SCOPE", "OPERATIONS", "LIFETIME"],
                    &rows,
                    "",
                );
            }
        }
        ItemCommand::Get { item, attrs } => {
            if io::stdout().is_terminal() {
                return Err(Failure::new(
                    "use item reveal to display a secret or pipe item get to a command",
                ));
            }
            let id = match (item, attrs.is_empty()) {
                (Some(text), true) => item_id(session, &text)?,
                (None, false) => {
                    let found = items(session.request(|| {
                        Call::Search(Search {
                            attrs: attr_map(attrs.clone()),
                            collection: None,
                        })
                    })?)?;
                    match found.as_slice() {
                        [one] => one.id,
                        [] => return Err(Failure::new("no item matches these attributes")),
                        many => {
                            return Err(Failure::message(format!(
                                "{} items match these attributes. Use an item id instead.",
                                many.len()
                            )));
                        }
                    }
                }
                _ => return Err(Failure::new("give either an item id or --attr")),
            };
            match session
                .request(|| Call::GetSecret(ById { id }))
                .map_err(no_item(id))?
            {
                Reply::Secret(reply) => {
                    let mut out = io::stdout().lock();
                    out.write_all(reply.secret.expose())?;
                    out.flush()?;
                }
                other => return Err(unexpected(&other).into()),
            }
        }
        ItemCommand::Rename { item, label } => {
            let item = reviewed_item(session, &item)?;
            session.call_fresh(
                || Call::UpdateIfCurrent {
                    update: UpdateItem {
                        id: item.id,
                        label: Some(label.clone()),
                        attrs: None,
                        secret: None,
                        content_type: None,
                    },
                    revision: item.revision,
                },
                None,
            )?;
        }
        ItemCommand::Rm { item } => {
            let target = reviewed_item(session, &item)?;
            if !session.supplied() {
                crate::interaction::confirm(&format!("Delete item {} and its secret?", target.id))?;
            }
            session.call_fresh(|| Call::DeleteIfCurrent(target), None)?;
        }
    }
    Ok(())
}

fn reviewed_item(session: &mut Session, text: &str) -> Result<vaultd_proto::ItemRevision> {
    session.elevate()?;
    let id = item_id(session, text)?;
    let Reply::Item(item) = session
        .call(Call::GetItem(ById { id }))
        .map_err(no_item(id))?
    else {
        return Err(Failure::new("item unavailable"));
    };
    let revision = item
        .revision
        .ok_or_else(|| Failure::new("item unavailable"))?;
    Ok(vaultd_proto::ItemRevision { id, revision })
}
