//! Manage collections and their aliases.

use crate::output::{table, word};
use crate::resolve::{collection_id, collections};
use crate::session::{Result, Session};
use clap::Subcommand;
use vaultd_proto::client::unexpected;
use vaultd_proto::{ById, Call, CreateCollection, MetadataMode, Reply, SetAlias};

#[derive(Subcommand)]
pub(super) enum CollectionCommand {
    /// List collections
    List,
    /// Create a collection
    Create {
        /// Display name of the collection
        label: String,
        /// Let every program of this user read item labels and attributes
        /// (never secrets) without asking
        #[arg(long)]
        open: bool,
        /// Short name to refer to the collection by
        #[arg(long)]
        alias: Option<String>,
    },
    /// Delete a collection and everything in it
    Delete {
        /// Collection alias or id
        collection: String,
    },
    /// Point an alias at a collection, or remove it with --remove
    Alias {
        /// The alias
        name: String,
        /// Collection alias or id
        #[arg(required_unless_present = "remove")]
        collection: Option<String>,
        /// Remove the alias
        #[arg(long, conflicts_with = "collection")]
        remove: bool,
    },
}

pub(super) fn run(session: &mut Session, command: CollectionCommand) -> Result<()> {
    match command {
        CollectionCommand::List => {
            let entries = collections(session)?;
            if crate::output::structured() {
                return crate::output::json(&entries);
            }
            let ids = crate::output::identifiers(entries.iter().map(|c| c.id));
            let rows: Vec<Vec<String>> = entries
                .into_iter()
                .map(|c| {
                    vec![
                        c.label.unwrap_or_else(|| "-".into()),
                        ids[&c.id].clone(),
                        c.items.to_string(),
                        word(c.metadata),
                        c.aliases.join(","),
                    ]
                })
                .collect();
            table(
                &["LABEL", "COLLECTION", "ITEMS", "METADATA", "ALIASES"],
                &rows,
                "no collections",
            );
        }
        CollectionCommand::Create { label, open, alias } => {
            let reply = session.request(|| {
                Call::CreateCollection(CreateCollection {
                    label: label.clone(),
                    metadata: if open {
                        MetadataMode::Open
                    } else {
                        MetadataMode::Private
                    },
                    alias: alias.clone(),
                })
            })?;
            match reply {
                Reply::Collection(info) => println!("{}", info.id),
                other => return Err(unexpected(&other).into()),
            }
        }
        CollectionCommand::Delete { collection } => {
            let id = collection_id(session, &collection)?;
            if !session.supplied() {
                crate::interaction::confirm(&format!("Delete collection {id} and all its items?"))?;
            }
            session.request(|| Call::DeleteCollection(ById { id }))?;
        }
        CollectionCommand::Alias {
            name, collection, ..
        } => {
            let target = match collection {
                Some(text) => Some(collection_id(session, &text)?),
                None => None,
            };
            session.request(|| {
                Call::SetAlias(SetAlias {
                    name: name.clone(),
                    collection: target,
                })
            })?;
        }
    }
    Ok(())
}
