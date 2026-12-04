//! Command-line client for the vaultd secret store.

mod backup;
mod doctor;
mod keyring;
mod output;
mod session;

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vaultd_proto::client::unexpected;
use vaultd_proto::{
    Access, AnswerConsent, Attrs, AuditTail, ById, Call, CollectionInfo, CollectionRef,
    ConsentInfo, ConsentState, CreateCollection, CreateItem, Credential, GetSecretFor, Id, Init,
    ItemRef, Lifetime, ListItems, MetadataMode, ObjectMatch, Ops, Policy, Reply, Search, Secret,
    SetAlias, SetPassword, SetPolicy, SshGenerate, SshKeyInfo, StoreState,
};

use crate::output::{fields, short, table, time, word};
use crate::session::{Failure, Result, Session};

#[derive(Parser)]
#[command(
    name = "vaultctl",
    version,
    about = "Command-line client for the vaultd secret store"
)]
struct Cli {
    /// Socket of the core
    #[arg(long, global = true, value_name = "PATH")]
    socket: Option<PathBuf>,

    /// As root: act on the store the system keeps for USER (name or number)
    #[arg(long, global = true, value_name = "USER")]
    owner: Option<String>,

    /// Read the store password from this descriptor instead of the terminal
    #[arg(long, global = true, value_name = "FD")]
    password_fd: Option<i32>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the store and print its recovery code
    Init,
    /// Show whether the store is unlocked and how much it holds
    Status,
    /// Show how the core sees this process
    Whoami,
    /// Unlock the store
    Unlock {
        /// Use the recovery code instead of the password
        #[arg(long)]
        recovery: bool,
        /// Do nothing, and read no password, unless the store is locked
        #[arg(long)]
        if_locked: bool,
    },
    /// Drop every key from the core's memory
    Lock,
    /// Change the store password
    Passwd {
        /// Prove ownership with the recovery code instead of the old password
        #[arg(long)]
        recovery: bool,
    },
    /// Manage collections
    #[command(subcommand)]
    Collection(CollectionCommand),
    /// Store, find and read items
    #[command(subcommand)]
    Item(ItemCommand),
    /// Keep SSH keys in the store and have the core sign with them
    #[command(subcommand)]
    Ssh(SshCommand),
    /// Answer programs that are waiting for consent
    #[command(subcommand)]
    Consent(ConsentCommand),
    /// Inspect and revoke standing permissions
    #[command(subcommand)]
    Grant(GrantCommand),
    /// Show or replace the access policy
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Read the decision log
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Start a command with secrets in its environment
    ///
    /// The password is asked for every time. For a job that runs with
    /// nobody there, this is the wrong tool.
    Run {
        /// A variable and the item whose secret it gets: NAME=ITEM, where
        /// ITEM is an id or attributes as key=value,key=value
        #[arg(long = "env", short = 'e', value_name = "NAME=ITEM", value_parser = parse_env, required = true)]
        env: Vec<(String, String)>,
        /// The command and its arguments
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Read everything back and say what does not hold up
    Check,
    /// Print the completion script for a shell
    Completions {
        /// bash, zsh, fish, elvish or powershell
        shell: clap_complete::Shell,
    },
    /// Look over this install and say what is wrong with it
    Doctor {
        /// Look at the bus at this address instead of the session's own
        #[arg(long, value_name = "ADDRESS")]
        bus: Option<String>,
    },
    /// Write an encrypted backup, or everything in the clear with --plain
    Export {
        /// Where to write. With --plain, `-` is standard output
        file: PathBuf,
        /// Write readable JSON with every secret in the clear, for leaving
        /// vaultd or looking at what the store holds
        #[arg(long)]
        plain: bool,
        /// Encrypt the backup under a passphrase of its own instead of the
        /// store password
        #[arg(long, conflicts_with = "plain")]
        passphrase: bool,
    },
    /// Add what a backup holds and the store does not, or what another
    /// keyring holds with --from-secret-service
    Import {
        /// The backup to read
        #[arg(required_unless_present = "from_secret_service")]
        file: Option<PathBuf>,
        /// Ask for the passphrase of the backup without trying the store
        /// password first
        #[arg(long)]
        passphrase: bool,
        /// Leave out the standing permissions, so every program asks again
        #[arg(long)]
        no_permissions: bool,
        /// Read the keyring that answers the Secret Service (GNOME Keyring,
        /// KWallet, KeePassXC and others) instead of a backup
        #[arg(long, conflicts_with_all = ["file", "passphrase", "no_permissions"])]
        from_secret_service: bool,
        /// The message bus that keyring is on, when it is not the session
        /// bus
        #[arg(long, value_name = "ADDRESS", requires = "from_secret_service")]
        bus: Option<String>,
        /// Let the browsers whose keys come over read them without asking,
        /// instead of being asked about each on a terminal
        #[arg(long, requires = "from_secret_service")]
        allow_known: bool,
    },
}

#[derive(Subcommand)]
enum CollectionCommand {
    /// List collections
    List,
    /// Create a collection
    Create {
        label: String,
        /// Let every program of this user read labels and attributes
        #[arg(long)]
        open: bool,
        /// Name the collection can be referred to by
        #[arg(long)]
        alias: Option<String>,
    },
    /// Delete a collection and everything in it
    Delete { collection: String },
    /// Point an alias at a collection, or remove it with --remove
    Alias {
        name: String,
        #[arg(required_unless_present = "remove")]
        collection: Option<String>,
        #[arg(long, conflicts_with = "collection")]
        remove: bool,
    },
}

#[derive(Subcommand)]
enum ItemCommand {
    /// Store a secret read from standard input or typed at the prompt
    Add {
        #[arg(long)]
        label: String,
        /// Attribute to find the item by, as key=value
        #[arg(short, long = "attr", value_name = "KEY=VALUE", value_parser = parse_attr)]
        attrs: Vec<(String, String)>,
        #[arg(short, long, default_value = "default")]
        collection: String,
        /// Overwrite the item that has exactly these attributes
        #[arg(long)]
        replace: bool,
        #[arg(long = "type", value_name = "MIME", default_value = "text/plain")]
        content_type: String,
    },
    /// Find items carrying every given attribute
    Search {
        #[arg(short, long = "attr", value_name = "KEY=VALUE", value_parser = parse_attr)]
        attrs: Vec<(String, String)>,
        #[arg(short, long)]
        collection: Option<String>,
    },
    /// List the items of a collection
    List {
        #[arg(short, long, default_value = "default")]
        collection: String,
    },
    /// Show an item's label and attributes
    Show { item: String },
    /// Print an item's secret
    Get {
        /// Item id, or leave out and select with --attr
        item: Option<String>,
        #[arg(short, long = "attr", value_name = "KEY=VALUE", value_parser = parse_attr)]
        attrs: Vec<(String, String)>,
    },
    /// Delete an item
    Rm { item: String },
}

#[derive(Subcommand)]
enum SshCommand {
    /// List the keys
    List {
        /// Print only the public keys, one to a line, as a server's
        /// `authorized_keys` takes them
        #[arg(long)]
        public: bool,
    },
    /// Make a new key in the core and print its public half
    Generate {
        /// What to call the key
        #[arg(long)]
        label: String,
    },
    /// Hand the keys in these files to the core, with `ssh-add`
    Add {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Delete a key
    Rm {
        /// The key, by its id or its label
        key: String,
    },
    /// Print where the core answers as an SSH agent: what SSH_AUTH_SOCK
    /// is set to
    Socket,
}

#[derive(Subcommand)]
enum ConsentCommand {
    /// List the requests waiting for an answer
    List,
    /// Allow a request, with the store password
    Allow {
        /// Request id; not needed while only one request is waiting
        request: Option<String>,
        /// How long the access lasts; the shortest on offer if left out
        #[arg(long = "for", value_name = "LIFETIME")]
        lifetime: Option<LifetimeArg>,
    },
    /// Turn a request down
    Deny {
        /// Request id; not needed while only one request is waiting
        request: Option<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum LifetimeArg {
    /// One read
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
enum GrantCommand {
    /// List every grant
    List,
    /// Revoke a grant
    Revoke { grant: String },
    /// Let a program use an item, or everything in a collection, without
    /// being asked
    Add {
        /// The program, by the path of its executable
        #[arg(long, value_name = "PATH")]
        exe: PathBuf,
        /// The item, by id
        #[arg(long, required_unless_present = "collection")]
        item: Option<String>,
        /// The collection, by alias or id
        #[arg(long, conflicts_with = "item")]
        collection: Option<String>,
        /// What it may do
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
enum OpArg {
    Read,
    Write,
    Delete,
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Print the policy as TOML
    Show,
    /// Replace the policy with the rules in a TOML file
    Set {
        file: PathBuf,
        /// Accept a file without rules, which leaves only the built-in
        /// fallback: ask for the password every time and remember nothing
        #[arg(long)]
        allow_empty: bool,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Show the newest records
    Tail {
        #[arg(short = 'n', long, default_value_t = 20)]
        count: u32,
    },
    /// Check the log's chain for edits and gaps
    Verify,
}

fn parse_attr(text: &str) -> std::result::Result<(String, String), String> {
    match text.split_once('=') {
        Some((key, value)) if !key.is_empty() => Ok((key.to_owned(), value.to_owned())),
        _ => Err("expected key=value".into()),
    }
}

fn parse_env(text: &str) -> std::result::Result<(String, String), String> {
    let (name, item) = text
        .split_once('=')
        .filter(|(name, item)| !name.is_empty() && !item.is_empty())
        .ok_or_else(|| format!("expected NAME=ITEM, got {text:?}"))?;
    if name.contains('\0') {
        return Err("a variable's name has no NUL in it".into());
    }
    Ok((name.to_owned(), item.to_owned()))
}

/// Reads the secrets and becomes the command, which finds them in its
/// environment and nowhere else: not in an argument, where every program
/// could read them, and not in a file.
fn run_with(
    session: &mut Session,
    env: Vec<(String, String)>,
    command: Vec<std::ffi::OsString>,
) -> Result<()> {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::process::CommandExt;

    let (program, args) = command
        .split_first()
        .ok_or_else(|| Failure::new("no command"))?;
    let named = program.to_string_lossy().into_owned();
    // Whatever this program was allowed before: its word is anybody's.
    session.elevate()?;
    let mut child = std::process::Command::new(program);
    child.args(args);
    // Every item is found before any secret is read: a name that is
    // wrong reads nothing.
    let mut wanted = Vec::new();
    for (name, item) in env {
        let id = if item.contains('=') {
            let attrs = item
                .split(',')
                .map(parse_attr)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(Failure)?;
            let found = items(session.call(Call::Search(Search {
                attrs: attr_map(attrs),
                collection: None,
            }))?)?;
            match found.as_slice() {
                [one] => one.id,
                [] => return Err(Failure(format!("{name}: no item has these attributes"))),
                many => {
                    return Err(Failure(format!(
                        "{name}: {} items have these attributes; name one by id",
                        many.len()
                    )));
                }
            }
        } else {
            item_id(session, &item)?
        };
        wanted.push((name, id));
    }
    for (name, id) in wanted {
        let command = named.clone();
        let reply = session.call_fresh(
            || {
                Call::GetSecretFor(GetSecretFor {
                    id,
                    command: command.clone(),
                })
            },
            None,
        )?;
        let Reply::Secret(reply) = reply else {
            return Err(unexpected(&reply).into());
        };
        if reply.secret.expose().contains(&0) {
            return Err(Failure(format!(
                "{name}: the secret has a NUL in it and cannot be in an environment"
            )));
        }
        child.env(
            name,
            std::ffi::OsString::from_vec(reply.secret.expose().to_vec()),
        );
    }
    let err = child.exec();
    Err(Failure(format!("cannot run {named}: {err}")))
}

fn attr_map(pairs: Vec<(String, String)>) -> Attrs {
    pairs.into_iter().collect()
}

fn collections(session: &mut Session) -> Result<Vec<CollectionInfo>> {
    match session.call(Call::ListCollections)? {
        Reply::Collections(list) => Ok(list),
        other => Err(unexpected(&other).into()),
    }
}

/// A full id, or the one id in `known` that starts with `text`.
fn pick(text: &str, known: impl Iterator<Item = Id>, what: &str) -> Result<Id> {
    if let Ok(id) = text.parse::<Id>() {
        return Ok(id);
    }
    let text = text.to_ascii_lowercase();
    let mut matches = known.filter(|id| id.to_string().starts_with(&text));
    match (matches.next(), matches.next()) {
        (Some(id), None) if text.len() >= 4 => Ok(id),
        (Some(_), None) => Err(Failure(format!("give at least 4 digits of the {what} id"))),
        (Some(_), Some(_)) => Err(Failure(format!("more than one {what} starts with {text}"))),
        (None, _) => Err(Failure(format!("no {what} starts with {text}"))),
    }
}

/// A collection named by alias, id or id prefix.
fn collection_id(session: &mut Session, text: &str) -> Result<Id> {
    let known = collections(session)?;
    if let Some(found) = known.iter().find(|c| c.aliases.iter().any(|a| a == text)) {
        return Ok(found.id);
    }
    pick(text, known.iter().map(|c| c.id), "collection")
}

fn items(reply: Reply) -> Result<Vec<ItemRef>> {
    match reply {
        Reply::Items(items) => Ok(items),
        other => Err(unexpected(&other).into()),
    }
}

fn item_id(session: &mut Session, text: &str) -> Result<Id> {
    if let Ok(id) = text.parse::<Id>() {
        return Ok(id);
    }
    let all = items(session.call(Call::Search(Search {
        attrs: Attrs::new(),
        collection: None,
    }))?)?;
    pick(text, all.iter().map(|item| item.id), "item")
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

fn print_items(found: &[ItemRef]) {
    let rows: Vec<Vec<String>> = found
        .iter()
        .map(|item| {
            let (label, attrs) = match &item.meta {
                Some(meta) => (
                    meta.label.clone(),
                    meta.attrs
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                None => ("-".into(), String::new()),
            };
            vec![short(item.id), word(item.access), label, attrs]
        })
        .collect();
    table(&["ITEM", "ACCESS", "LABEL", "ATTRIBUTES"], &rows);
}

fn run(cli: Cli) -> Result<()> {
    let socket = match &cli.owner {
        // Where a core that keeps a store for someone else answers root.
        Some(owner) => {
            let uid = uid_of(owner).ok_or_else(|| Failure::new(format!("no user {owner}")))?;
            let core = cli
                .socket
                .unwrap_or_else(|| vaultd_proto::system_socket_path(uid));
            vaultd_proto::admin_socket_beside(&core)
        }
        None => cli.socket.unwrap_or_else(vaultd_proto::default_socket_path),
    };
    // The commands that have to work when the core does not.
    match &cli.command {
        Command::Doctor { bus } => return doctor::run(&socket, bus.as_deref()),
        Command::Completions { shell } => {
            let mut command = <Cli as clap::CommandFactory>::command();
            clap_complete::generate(*shell, &mut command, "vaultctl", &mut io::stdout());
            return Ok(());
        }
        Command::Ssh(SshCommand::Socket) => {
            println!("{}", vaultd_proto::agent_socket_beside(&socket).display());
            return Ok(());
        }
        // The key goes from `ssh-add` to the core's agent socket and not
        // through this program. A locked store is opened at the prompt.
        Command::Ssh(SshCommand::Add { files }) => {
            use std::os::unix::process::CommandExt;
            let err = std::process::Command::new("ssh-add")
                .arg("--")
                .args(files)
                .env("SSH_AUTH_SOCK", vaultd_proto::agent_socket_beside(&socket))
                .exec();
            return Err(Failure(format!("cannot run ssh-add: {err}")));
        }
        _ => {}
    }
    let mut session = Session::connect(&socket, cli.password_fd)?;

    match cli.command {
        Command::Init => {
            if session.hello.state != StoreState::Uninitialised {
                return Err(Failure::new("the store already exists"));
            }
            let password = session.new_password("New password")?;
            match session.call(Call::Init(Init { password }))? {
                Reply::Init(init) => {
                    println!("The store is ready and unlocked.");
                    println!();
                    println!("Recovery code: {}", init.recovery_code);
                    println!();
                    println!(
                        "It unlocks the store if the password is lost, and is not shown again."
                    );
                }
                other => return Err(unexpected(&other).into()),
            }
        }
        Command::Status => match session.call(Call::Status)? {
            Reply::Status(status) => fields(&[
                ("state", word(status.state)),
                ("mode", word(status.mode)),
                ("collections", status.collections.to_string()),
                ("items", status.items.to_string()),
            ]),
            other => return Err(unexpected(&other).into()),
        },
        Command::Whoami => match session.call(Call::Whoami)? {
            Reply::Whoami(subject) => output::subject(&subject),
            other => return Err(unexpected(&other).into()),
        },
        Command::Unlock {
            recovery,
            if_locked,
        } => {
            if if_locked && session.hello.state != StoreState::Locked {
                return Ok(());
            }
            let credential = if recovery {
                Credential::Recovery(session.password("Recovery code")?)
            } else {
                Credential::Password(session.password("Password")?)
            };
            session.unlock(credential)?;
            if recovery {
                println!("Unlocked. Set a new password with `vaultctl passwd --recovery`.");
            }
        }
        Command::Lock => {
            session.call(Call::Lock)?;
        }
        Command::Passwd { recovery } => {
            if recovery {
                let code = session.password("Recovery code")?;
                session.unlock(Credential::Recovery(code))?;
            } else {
                session.elevate()?;
            }
            let password = session.new_password("New password")?;
            session.call(Call::SetPassword(SetPassword { password }))?;
        }
        Command::Collection(command) => collection(&mut session, command)?,
        Command::Item(command) => item(&mut session, command)?,
        Command::Ssh(command) => ssh(&mut session, command)?,
        Command::Consent(command) => consent(&mut session, command)?,
        Command::Grant(command) => grant(&mut session, command)?,
        Command::Policy(command) => policy(&mut session, command)?,
        Command::Audit(AuditCommand::Tail { count }) => {
            match session.call(Call::AuditTail(AuditTail { count }))? {
                Reply::Audit(entries) => output::audit(&entries),
                other => return Err(unexpected(&other).into()),
            }
        }
        Command::Audit(AuditCommand::Verify) => match session.call(Call::AuditVerify)? {
            Reply::AuditVerify(verdict) if verdict.ok => {
                println!("{} records, chain intact", verdict.records);
                println!(
                    "This shows that no record in the store was changed or taken out of \
                     the middle. Records removed from the end do not show here: the \
                     journal has a copy of each (`journalctl --user -t vaultd`)."
                );
            }
            Reply::AuditVerify(verdict) => {
                return Err(Failure(format!(
                    "the chain breaks at record {} ({} records before it are intact)",
                    verdict.first_bad.unwrap_or(0),
                    verdict.records
                )));
            }
            other => return Err(unexpected(&other).into()),
        },
        Command::Run { env, command } => run_with(&mut session, env, command)?,
        Command::Check => backup::check(&mut session)?,
        Command::Doctor { .. } | Command::Completions { .. } => {
            unreachable!("handled before the core was reached")
        }
        Command::Export {
            file,
            plain,
            passphrase,
        } => backup::export(&mut session, &file, plain, passphrase)?,
        Command::Import {
            file: Some(file),
            passphrase,
            no_permissions,
            ..
        } => backup::import(&mut session, &file, passphrase, !no_permissions)?,
        Command::Import {
            file: None,
            bus,
            allow_known,
            ..
        } => keyring::import(&mut session, bus.as_deref(), allow_known)?,
    }
    Ok(())
}

fn collection(session: &mut Session, command: CollectionCommand) -> Result<()> {
    match command {
        CollectionCommand::List => {
            let rows: Vec<Vec<String>> = collections(session)?
                .into_iter()
                .map(|c| {
                    vec![
                        short(c.id),
                        c.label.unwrap_or_else(|| "-".into()),
                        c.items.to_string(),
                        word(c.metadata),
                        c.aliases.join(","),
                    ]
                })
                .collect();
            table(
                &["COLLECTION", "LABEL", "ITEMS", "METADATA", "ALIASES"],
                &rows,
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
            session.request(|| Call::DeleteCollection(ById { id }))?;
        }
        CollectionCommand::Alias {
            name,
            collection,
            remove: _,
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

fn item(session: &mut Session, command: ItemCommand) -> Result<()> {
    match command {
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
            print_items(&found);
        }
        ItemCommand::List { collection } => {
            let collection = CollectionRef::Id(collection_id(session, &collection)?);
            let found = listing(session, || {
                Call::ListItems(ListItems {
                    collection: collection.clone(),
                })
            })?;
            print_items(&found);
        }
        ItemCommand::Show { item } => {
            let id = item_id(session, &item)?;
            let mut shown = match session.request(|| Call::GetItem(ById { id }))? {
                Reply::Item(item) => item,
                other => return Err(unexpected(&other).into()),
            };
            if shown.meta.is_none() && matches!(shown.access, Access::Ask | Access::Locked) {
                session.elevate()?;
                shown = match session.call(Call::GetItem(ById { id }))? {
                    Reply::Item(item) => item,
                    other => return Err(unexpected(&other).into()),
                };
            }
            let mut pairs = vec![
                ("item", shown.id.to_string()),
                ("collection", shown.collection.to_string()),
                ("access", word(shown.access)),
            ];
            if let Some(meta) = &shown.meta {
                pairs.push(("label", meta.label.clone()));
                pairs.push(("type", meta.content_type.clone()));
                pairs.push(("created", time(meta.created)));
                pairs.push(("modified", time(meta.modified)));
                for (key, value) in &meta.attrs {
                    pairs.push(("attribute", format!("{key}={value}")));
                }
            }
            fields(&pairs);
        }
        ItemCommand::Get { item, attrs } => {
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
                        [] => return Err(Failure::new("no item has these attributes")),
                        many => {
                            return Err(Failure(format!(
                                "{} items have these attributes; name one by id",
                                many.len()
                            )));
                        }
                    }
                }
                _ => return Err(Failure::new("name an item by id or by --attr, not both")),
            };
            match session.request(|| Call::GetSecret(ById { id }))? {
                Reply::Secret(reply) => {
                    let mut out = io::stdout().lock();
                    out.write_all(reply.secret.expose())?;
                    if out.is_terminal() {
                        out.write_all(b"\n")?;
                    }
                    out.flush()?;
                }
                other => return Err(unexpected(&other).into()),
            }
        }
        ItemCommand::Rm { item } => {
            let id = item_id(session, &item)?;
            session.request(|| Call::DeleteItem(ById { id }))?;
        }
    }
    Ok(())
}

fn ssh_keys(session: &mut Session) -> Result<Vec<SshKeyInfo>> {
    match session.request(|| Call::SshList)? {
        Reply::SshKeys(keys) => Ok(keys),
        other => Err(unexpected(&other).into()),
    }
}

fn ssh(session: &mut Session, command: SshCommand) -> Result<()> {
    match command {
        SshCommand::List { public: true } => {
            for key in ssh_keys(session)? {
                println!("{} {}", key.public, key.label);
            }
        }
        SshCommand::List { public: false } => {
            let rows: Vec<Vec<String>> = ssh_keys(session)?
                .into_iter()
                .map(|key| vec![short(key.id), word(key.access), key.label, key.fingerprint])
                .collect();
            table(&["KEY", "ACCESS", "LABEL", "FINGERPRINT"], &rows);
        }
        SshCommand::Generate { label } => {
            let make = || {
                Call::SshGenerate(SshGenerate {
                    label: label.clone(),
                })
            };
            match session.request(make)? {
                Reply::SshKey(key) => println!("{} {}", key.public, key.label),
                other => return Err(unexpected(&other).into()),
            }
        }
        SshCommand::Rm { key } => {
            let keys = ssh_keys(session)?;
            let id = match keys.iter().filter(|known| known.label == key).count() {
                1 => keys.iter().find(|known| known.label == key).map(|k| k.id),
                0 => None,
                _ => return Err(Failure(format!("more than one key is called {key}"))),
            };
            let id = match id {
                Some(id) => id,
                None => pick(&key, keys.iter().map(|known| known.id), "key")?,
            };
            session.request(|| Call::DeleteItem(ById { id }))?;
        }
        SshCommand::Add { .. } | SshCommand::Socket => {
            unreachable!("handled before the core was reached")
        }
    }
    Ok(())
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
                .ok_or_else(|| Failure::new("that request is not waiting any more"))
        }
        (None, [only]) => Ok(only.clone()),
        (None, []) => Err(Failure::new("no request is waiting")),
        (None, _) => Err(Failure::new(
            "several requests are waiting; name one of those `vaultctl consent list` shows",
        )),
    }
}

fn consent(session: &mut Session, command: ConsentCommand) -> Result<()> {
    let waiting = match session.call(Call::ListConsents)? {
        Reply::Consents(waiting) => waiting,
        other => return Err(unexpected(&other).into()),
    };
    let (request, answer, lifetime) = match command {
        ConsentCommand::List => {
            if waiting.is_empty() {
                println!("No request is waiting.");
            } else {
                output::consents(&waiting);
            }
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
        return Err(Failure(format!(
            "this request can be allowed for: {}",
            offered.join(", ")
        )));
    }
    let password = if answer {
        // What is being agreed to, before the password is asked for.
        output::consent(&info);
        Some(session.password("Password")?)
    } else {
        None
    };
    let done = match session.call(Call::AnswerConsent(AnswerConsent {
        id: info.id,
        password,
        lifetime,
    }))? {
        Reply::Consent(done) => done,
        other => return Err(unexpected(&other).into()),
    };
    match (done.state, answer) {
        (ConsentState::Granted, _) if done.unlock => println!("Unlocked."),
        (ConsentState::Granted, _) => println!(
            "Allowed {} {}.",
            output::count(done.granted.len(), "item"),
            done.lifetime.map_or("", output::lasting)
        ),
        (ConsentState::Dismissed, false) => println!("Turned down."),
        (ConsentState::Denied, _) => {
            return Err(Failure::new(
                "not allowed: policy denies the request, or the program changed since it asked",
            ));
        }
        _ => return Err(Failure::new("the request ended without being allowed")),
    }
    Ok(())
}

fn grant(session: &mut Session, command: GrantCommand) -> Result<()> {
    let list = |session: &mut Session| match session.request(|| Call::ListGrants)? {
        Reply::Grants(grants) => Ok(grants),
        other => Err(Failure::from(unexpected(&other))),
    };
    match command {
        GrantCommand::List => output::grants(&list(session)?),
        GrantCommand::Revoke { grant } => {
            let known = list(session)?;
            let id = pick(&grant, known.iter().map(|g| g.id), "grant")?;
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
                (None, None) => return Err(Failure::new("name an item or a collection")),
            };
            let ops = Ops {
                read: ops.contains(&OpArg::Read),
                write: ops.contains(&OpArg::Write),
                delete: ops.contains(&OpArg::Delete),
            };
            keyring::grant(session, &exe, object, ops)?;
        }
    }
    Ok(())
}

fn policy(session: &mut Session, command: PolicyCommand) -> Result<()> {
    match command {
        PolicyCommand::Show => match session.request(|| Call::GetPolicy)? {
            Reply::Policy(policy) => {
                let text = toml::to_string(&policy)
                    .map_err(|err| Failure(format!("cannot render the policy: {err}")))?;
                print!("{text}");
            }
            other => return Err(unexpected(&other).into()),
        },
        PolicyCommand::Set { file, allow_empty } => {
            let text = std::fs::read_to_string(&file)
                .map_err(|err| Failure(format!("cannot read {}: {err}", file.display())))?;
            let policy: Policy = toml::from_str(&text)
                .map_err(|err| Failure(format!("{}: {err}", file.display())))?;
            let rules = policy.rules.len();
            if rules == 0 && !allow_empty {
                return Err(Failure(format!(
                    "{} has no rules; pass --allow-empty if that is intended",
                    file.display()
                )));
            }
            session.request(|| {
                Call::SetPolicy(SetPolicy {
                    policy: policy.clone(),
                })
            })?;
            println!("{rules} rules in force");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(msg)) => {
            eprintln!("vaultctl: {}", output::plain(&msg));
            ExitCode::FAILURE
        }
    }
}

/// The number of a user given by name or by number.
fn uid_of(user: &str) -> Option<u32> {
    if let Ok(uid) = user.parse() {
        return Some(uid);
    }
    let name = std::ffi::CString::new(user).ok()?;
    // SAFETY: passwd is plain data, filled in by getpwnam_r.
    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let mut buf = vec![0u8; 16 * 1024];
    // SAFETY: every pointer is to something that outlives the call, and
    // the buffer's length is the one given.
    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut passwd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    (rc == 0 && !found.is_null()).then_some(passwd.pw_uid)
}
