//! Command-line client for the vaultd secret store.

mod backup;
mod doctor;
mod env_file;
mod journal;
mod keyring;
mod output;
mod session;
mod setup;

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vaultd_proto::client::unexpected;
use vaultd_proto::{
    Access, AnswerConsent, Attrs, AuditTail, ById, Call, CollectionInfo, CollectionRef,
    ConsentInfo, ConsentState, CreateCollection, CreateItem, Credential, GetSecretFor, Id, Init,
    ItemRef, KeyAdd, KeyPin, Lifetime, ListItems, MetadataMode, ObjectMatch, Ops, Policy, Reply,
    Search, Secret, SetAlias, SetKeyConsent, SetPassword, SetPolicy, SshGenerate, SshKeyInfo,
    StoreState, UpdateItem,
};

use crate::output::{Paint, fields, short, table, time, word};
use crate::session::{Failure, Result, Session};

/// How help and usage errors look on a terminal.
const STYLES: clap::builder::Styles = {
    use clap::builder::styling::{AnsiColor, Style};
    clap::builder::Styles::styled()
        .header(Style::new().bold())
        .usage(Style::new().bold())
        .literal(AnsiColor::Cyan.on_default())
        .placeholder(AnsiColor::Green.on_default())
        .error(AnsiColor::Red.on_default().bold())
        .valid(AnsiColor::Green.on_default())
        .invalid(AnsiColor::Yellow.on_default())
};

/// The heading of the options every command takes.
const GLOBAL: &str = "Global options";

#[derive(Parser)]
#[command(
    name = "vaultctl",
    version,
    about = "Command-line client for the vaultd secret store",
    styles = STYLES,
    after_help = "Run `vaultctl doctor` to check the installation.\n\
                  Run `vaultctl <COMMAND> --help` for the options of a command.",
    term_width = 80,
    subcommand_required = true,
    arg_required_else_help = true
)]
struct Cli {
    /// Path of the vaultd socket
    #[arg(long, global = true, value_name = "PATH", help_heading = GLOBAL)]
    socket: Option<PathBuf>,

    /// As root, manage USER's store in system mode (user name or uid)
    #[arg(long, global = true, value_name = "USER", help_heading = GLOBAL)]
    owner: Option<String>,

    /// Read passwords from this file descriptor, one per line, instead of
    /// the terminal
    #[arg(long, global = true, value_name = "FD", help_heading = GLOBAL)]
    password_fd: Option<i32>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the store and print its recovery code
    Init,
    /// Show the store's state and how many items it holds
    Status,
    /// Show how vaultd identifies this program
    Whoami,
    /// Unlock the store
    Unlock {
        /// Use the recovery code instead of the password
        #[arg(long, conflicts_with = "key")]
        recovery: bool,
        /// Use a security key instead of the password
        #[arg(long)]
        key: bool,
        /// Do nothing unless the store is locked (no password is read)
        #[arg(long)]
        if_locked: bool,
    },
    /// Lock the store
    Lock,
    /// Change the store password
    Passwd {
        /// Use the recovery code instead of the old password
        #[arg(long)]
        recovery: bool,
    },
    /// Replace the recovery code
    #[command(subcommand)]
    Recovery(RecoveryCommand),
    /// Manage collections
    #[command(subcommand)]
    Collection(CollectionCommand),
    /// Add, find, read and delete items
    #[command(subcommand)]
    Item(ItemCommand),
    /// Manage the SSH keys that vaultd signs with
    #[command(subcommand)]
    Ssh(SshCommand),
    /// Answer pending consent requests
    #[command(subcommand)]
    Consent(ConsentCommand),
    /// Manage the security keys (FIDO2) that unlock the store and can
    /// answer for consent
    #[command(subcommand)]
    Key(KeyCommand),
    /// List, add and revoke grants (standing permissions)
    #[command(subcommand)]
    Grant(GrantCommand),
    /// Show or replace the access policy
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Read and verify the audit log
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Run a command with secrets in its environment or on its input
    ///
    /// Asks for the store password every time, so it does not suit
    /// unattended jobs.
    #[command(group = clap::ArgGroup::new("secrets").required(true).multiple(true).args(["env", "env_file", "stdin"]))]
    Run {
        /// Set the variable NAME to the secret of ITEM. ITEM is an item id,
        /// or attributes as key=value,key=value
        #[arg(long = "env", short = 'e', value_name = "NAME=ITEM", value_parser = parse_env)]
        env: Vec<(String, String)>,
        /// Set the variables in FILE, one NAME=VALUE to a line. A value
        /// vault:ITEM is the secret of ITEM; any other is set as written.
        /// The file holds no secrets, so it can be kept with the project
        #[arg(long = "env-file", value_name = "FILE")]
        env_file: Vec<PathBuf>,
        /// Give the command the secret of ITEM on its standard input
        #[arg(long, value_name = "ITEM")]
        stdin: Option<String>,
        /// The command and its arguments
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// Verify that every item and the audit log can be read
    Check,
    /// Print a shell completion script
    Completions {
        /// The shell to write completions for
        shell: clap_complete::Shell,
    },
    /// Make vaultd the session's keyring, or with --undo put back what
    /// setup changed
    ///
    /// Imports the keyring that provides the Secret Service now, stops it
    /// from starting again, starts vaultd in its place and points the
    /// Flatpak portal at vaultd. It shows what it will change and asks
    /// first. What needs root it only explains.
    Setup {
        /// Reverse what earlier runs of setup changed
        #[arg(long, conflicts_with_all = ["dry_run", "skip_import", "allow_known"])]
        undo: bool,
        /// Show what would change, and change nothing
        #[arg(long)]
        dry_run: bool,
        /// Go ahead without asking
        #[arg(long, short = 'y')]
        yes: bool,
        /// Leave the current keyring's items where they are
        #[arg(long)]
        skip_import: bool,
        /// Grant known browsers access to their own imported keys without
        /// asking about each one
        #[arg(long)]
        allow_known: bool,
    },
    /// Check the installation and report problems
    Doctor {
        /// Check the D-Bus at this address instead of the session bus
        #[arg(long, value_name = "ADDRESS")]
        bus: Option<String>,
        /// List every check, with an explanation of each finding
        #[arg(short, long)]
        verbose: bool,
    },
    /// Write an encrypted backup, or unencrypted JSON with --plain
    Export {
        /// Output file. With --plain, `-` means standard output
        file: PathBuf,
        /// Write readable JSON with every secret unencrypted, to move to
        /// another tool or to inspect the store
        #[arg(long)]
        plain: bool,
        /// Encrypt the backup with a separate passphrase instead of the
        /// store password
        #[arg(long, conflicts_with = "plain")]
        passphrase: bool,
    },
    /// Import a backup, or another keyring with --from-secret-service
    ///
    /// Only what the store does not have yet is added. Nothing is
    /// overwritten.
    Import {
        /// The backup file
        #[arg(required_unless_present = "from_secret_service")]
        file: Option<PathBuf>,
        /// Ask for the backup's passphrase without trying the store
        /// password first
        #[arg(long)]
        passphrase: bool,
        /// Do not import grants, so every program has to ask again
        #[arg(long)]
        no_permissions: bool,
        /// Import from the keyring that currently provides the Secret
        /// Service (GNOME Keyring, KWallet, KeePassXC and others)
        #[arg(long, conflicts_with_all = ["file", "passphrase", "no_permissions"])]
        from_secret_service: bool,
        /// D-Bus address of that keyring's bus, if it is not the session
        /// bus
        #[arg(long, value_name = "ADDRESS", requires = "from_secret_service")]
        bus: Option<String>,
        /// Grant known browsers access to their own imported keys without
        /// asking about each one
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

#[derive(Subcommand)]
enum ItemCommand {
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
        /// Collection alias or id
        #[arg(short, long, default_value = "default")]
        collection: String,
    },
    /// Show an item's label and attributes
    Show {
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
    Rm {
        /// Item id
        item: String,
    },
}

#[derive(Subcommand)]
enum SshCommand {
    /// List SSH keys
    List {
        /// Print only the public keys, one per line, in the format of
        /// `authorized_keys`
        #[arg(long)]
        public: bool,
    },
    /// Generate a new key inside vaultd and print the public key
    Generate {
        /// Name for the key
        #[arg(long)]
        label: String,
    },
    /// Add existing private key files to vaultd (runs `ssh-add`)
    Add {
        /// Private key files
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Delete a key
    Rm {
        /// Key id or label
        key: String,
    },
    /// Print the path of the SSH agent socket, the value for SSH_AUTH_SOCK
    Socket,
}

#[derive(Subcommand)]
enum KeyCommand {
    /// List the store's security keys
    List,
    /// Add a security key. It takes two touches
    Add {
        /// Name for the key. Defaults to what the key calls itself
        #[arg(long, default_value = "")]
        label: String,
    },
    /// Touch a key to check that it is one of the store's
    Test,
    /// Remove a key
    Rm {
        /// Key id or label
        key: String,
    },
    /// Whether consent takes a touch of a key instead of the password.
    /// With `on` the password still unlocks the store, and nothing more
    Consent {
        #[arg(value_enum)]
        setting: OnOff,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Subcommand)]
enum ConsentCommand {
    /// List pending requests
    List,
    /// Allow a request (asks for the store password)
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
enum LifetimeArg {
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
enum GrantCommand {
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
enum OpArg {
    Read,
    Write,
    Delete,
}

#[derive(Subcommand)]
enum RecoveryCommand {
    /// Make a new recovery code and print it; the old one stops working
    Rotate,
}

#[derive(Subcommand)]
enum PolicyCommand {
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

#[derive(Subcommand)]
enum AuditCommand {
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
        return Err("a variable name cannot contain a NUL byte".into());
    }
    Ok((name.to_owned(), item.to_owned()))
}

/// Compares the end of an intact chain with the journal's copy.
fn against_journal(verdict: &vaultd_proto::AuditVerifyReply) -> Result<()> {
    let (Some(store), Some(last)) = (&verdict.store, verdict.last) else {
        return Err(Failure::new(
            "the core does not say where its log ends; it is older than this vaultctl",
        ));
    };
    match journal::newest(store) {
        journal::Witness::Saw(seen) if seen > last => Err(Failure(format!(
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
        journal::Witness::Unavailable(why) => Err(Failure(why)),
    }
}

/// Reads the secrets and becomes the command, which finds them in its
/// environment and nowhere else: not in an argument, where every program
/// could read them, and not in a file.
fn run_with(
    session: &mut Session,
    vars: Vec<(String, env_file::Value)>,
    stdin: Option<String>,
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
    // Where each secret goes: a variable, or the input when unnamed.
    let mut wanted: Vec<(Option<String>, Id)> = Vec::new();
    for (name, value) in vars {
        match value {
            env_file::Value::Plain(text) => {
                // The last value given for a name is the one it gets.
                wanted.retain(|(target, _)| target.as_deref() != Some(name.as_str()));
                child.env(&name, text);
            }
            env_file::Value::Item(item) => {
                let id = find_item(session, &name, &item)?;
                wanted.retain(|(target, _)| target.as_deref() != Some(name.as_str()));
                wanted.push((Some(name), id));
            }
        }
    }
    if let Some(item) = &stdin {
        let id = find_item(session, "--stdin", item)?;
        wanted.push((None, id));
    }
    for (target, id) in wanted {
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
        let secret = reply.secret.expose();
        let Some(name) = target else {
            child.stdin(secret_pipe(secret)?);
            continue;
        };
        if secret.contains(&0) {
            return Err(Failure(format!(
                "{name}: the secret contains a NUL byte and cannot be an environment variable"
            )));
        }
        child.env(name, std::ffi::OsString::from_vec(secret.to_vec()));
    }
    let err = child.exec();
    Err(Failure(format!(
        "cannot run {named}: {}",
        output::os_error(&err)
    )))
}

/// A pipe that holds the whole secret, for the command to read on its
/// input. It is written before the command starts and closed, so the
/// command reads the secret and then the end of its input, and nothing
/// stays behind to feed it.
fn secret_pipe(secret: &[u8]) -> Result<std::process::Stdio> {
    use std::io::Write;
    use std::os::fd::AsRawFd;

    let (reader, mut writer) = std::io::pipe()
        .map_err(|e| Failure(format!("cannot make a pipe: {}", output::os_error(&e))))?;
    // A pipe holds 64 KiB unless asked for more. Writing past what it
    // holds would wait for a reader that has not started.
    if secret.len() > 65536 {
        // SAFETY: fcntl on a pipe this function owns.
        let size = unsafe {
            libc::fcntl(
                writer.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                secret.len() as libc::c_int,
            )
        };
        if size < 0 || (size as usize) < secret.len() {
            return Err(Failure::new(
                "the secret is larger than a pipe can hold; see /proc/sys/fs/pipe-max-size",
            ));
        }
    }
    writer.write_all(secret).map_err(|e| {
        Failure(format!(
            "cannot write the secret to the pipe: {}",
            output::os_error(&e)
        ))
    })?;
    drop(writer);
    Ok(reader.into())
}

/// The item a reference names: an item id, or attributes as
/// key=value,key=value that exactly one item has.
fn find_item(session: &mut Session, name: &str, item: &str) -> Result<Id> {
    if !item.contains('=') {
        return item_id(session, item);
    }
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
        [one] => Ok(one.id),
        [] => Err(Failure(format!("{name}: no item matches these attributes"))),
        many => Err(Failure(format!(
            "{name}: {} items match these attributes. Use an item id instead.",
            many.len()
        ))),
    }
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
    let typed = text;
    let text = text.to_ascii_lowercase();
    let mut matches = known.filter(|id| id.to_string().starts_with(&text));
    // Messages show what the user typed, as they typed it.
    let text = typed;
    match (matches.next(), matches.next()) {
        (Some(id), None) if text.len() >= 4 => Ok(id),
        (Some(_), None) => Err(Failure(format!(
            "{text} is too short: give at least 4 characters of the {what} id"
        ))),
        (Some(_), Some(_)) => Err(Failure(format!("{text} matches more than one {what}"))),
        (None, _) => Err(Failure(format!("no {what} matches {text}"))),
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

/// The labels of the collections whose labels can be seen, by id. Only
/// for naming them: a collection that cannot be listed goes by its id.
fn collection_labels(session: &mut Session) -> BTreeMap<Id, String> {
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
fn no_item(id: Id) -> impl FnOnce(Failure) -> Failure {
    move |failure| {
        if failure.0 == "item not found" {
            Failure(format!("no item {}", short(id)))
        } else {
            failure
        }
    }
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
            vec![label, short(item.id), word(item.access), attrs]
        })
        .collect();
    table(
        &["LABEL", "ITEM", "ACCESS", "ATTRIBUTES"],
        &rows,
        "no items",
    );
}

fn run(cli: Cli) -> Result<()> {
    let socket = match &cli.owner {
        // Where a core that keeps a store for someone else answers root.
        Some(owner) => {
            let uid =
                uid_of(owner).ok_or_else(|| Failure::new(format!("no such user: {owner}")))?;
            let core = cli
                .socket
                .unwrap_or_else(|| vaultd_proto::system_socket_path(uid));
            vaultd_proto::admin_socket_beside(&core)
        }
        None => cli.socket.unwrap_or_else(vaultd_proto::default_socket_path),
    };
    // The commands that have to work when the core does not.
    match &cli.command {
        Command::Doctor { bus, verbose } => {
            return doctor::run(&socket, bus.as_deref(), *verbose);
        }
        Command::Setup {
            undo: true, yes, ..
        } => return setup::undo(*yes),
        Command::Setup {
            dry_run,
            yes,
            skip_import,
            allow_known,
            ..
        } => {
            if cli.owner.is_some() {
                return Err(Failure::new(
                    "setup is run by the user whose keyring it sets up, without --owner",
                ));
            }
            return setup::run(
                &socket,
                setup::Options {
                    assume_yes: *yes,
                    dry_run: *dry_run,
                    skip_import: *skip_import,
                    allow_known: *allow_known,
                    password_fd: cli.password_fd,
                },
            );
        }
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
                return Err(Failure::new("a store already exists"));
            }
            let password = session.new_password("New password")?;
            match session.call(Call::Init(Init { password }))? {
                Reply::Init(init) => {
                    println!(
                        "recovery code: {}",
                        output::paint(Paint::Bold, &init.recovery_code)
                    );
                    println!(
                        "Shown once. It unlocks the store without the password: \
                         vaultctl unlock --recovery"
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
                ("security keys", status.keys.to_string()),
                (
                    "consent",
                    if status.touch {
                        "security key"
                    } else {
                        "password"
                    }
                    .to_owned(),
                ),
            ]),
            other => return Err(unexpected(&other).into()),
        },
        Command::Whoami => match session.call(Call::Whoami)? {
            Reply::Whoami(subject) => output::subject(&subject),
            other => return Err(unexpected(&other).into()),
        },
        Command::Unlock {
            recovery,
            key,
            if_locked,
        } => {
            if if_locked && session.hello.state != StoreState::Locked {
                return Ok(());
            }
            if key {
                return session.unlock_key();
            }
            let credential = if recovery {
                Credential::Recovery(session.password("Recovery code")?)
            } else {
                Credential::Password(session.password("Password")?)
            };
            session.unlock(credential)?;
            if recovery {
                output::note("set a new password with `vaultctl passwd --recovery`");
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
        Command::Recovery(RecoveryCommand::Rotate) => {
            session.elevate()?;
            match session.call(Call::NewRecoveryCode)? {
                Reply::RecoveryCode(code) => {
                    println!("recovery code: {}", output::paint(Paint::Bold, &code));
                    println!("Shown once. The code from before no longer unlocks the store.");
                }
                other => return Err(unexpected(&other).into()),
            }
        }
        Command::Collection(command) => collection(&mut session, command)?,
        Command::Item(command) => item(&mut session, command)?,
        Command::Ssh(command) => ssh(&mut session, command)?,
        Command::Consent(command) => consent(&mut session, command)?,
        Command::Key(command) => key(&mut session, command)?,
        Command::Grant(command) => grant(&mut session, command)?,
        Command::Policy(command) => policy(&mut session, command)?,
        Command::Audit(AuditCommand::Tail { count, verbose }) => {
            match session.call(Call::AuditTail(AuditTail { count }))? {
                Reply::Audit(entries) => {
                    // Collections are named where their labels can be
                    // seen; the core names the items.
                    let labels = collection_labels(&mut session);
                    output::audit(&entries, &labels, verbose);
                }
                other => return Err(unexpected(&other).into()),
            }
        }
        Command::Audit(AuditCommand::Verify { with_journal }) => {
            match session.call(Call::AuditVerify)? {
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
                    return Err(Failure(format!(
                        "audit log broken at record {}, the {} before it are intact",
                        verdict.first_bad.unwrap_or(0),
                        output::count(verdict.records as usize, "record")
                    )));
                }
                other => return Err(unexpected(&other).into()),
            }
        }
        Command::Run {
            env,
            env_file,
            stdin,
            command,
        } => {
            let mut vars = Vec::new();
            for file in &env_file {
                let text = std::fs::read_to_string(file).map_err(|e| {
                    Failure(format!("{}: {}", file.display(), output::os_error(&e)))
                })?;
                vars.extend(
                    env_file::parse(&text)
                        .map_err(|e| Failure(format!("{}: {e}", file.display())))?,
                );
            }
            // The command line has the last word over a file.
            vars.extend(
                env.into_iter()
                    .map(|(name, item)| (name, env_file::Value::Item(item))),
            );
            run_with(&mut session, vars, stdin, command)?
        }
        Command::Check => backup::check(&mut session)?,
        Command::Doctor { .. } | Command::Completions { .. } | Command::Setup { .. } => {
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
                        c.label.unwrap_or_else(|| "-".into()),
                        short(c.id),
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
            let mut shown = match session
                .request(|| Call::GetItem(ById { id }))
                .map_err(no_item(id))?
            {
                Reply::Item(item) => item,
                other => return Err(unexpected(&other).into()),
            };
            if shown.meta.is_none() && matches!(shown.access, Access::Ask | Access::Locked) {
                session.elevate()?;
                shown = match session
                    .call(Call::GetItem(ById { id }))
                    .map_err(no_item(id))?
                {
                    Reply::Item(item) => item,
                    other => return Err(unexpected(&other).into()),
                };
            }
            let labels = collection_labels(session);
            let mut pairs = Vec::new();
            if let Some(meta) = &shown.meta {
                pairs.push(("label", meta.label.clone()));
            }
            pairs.push(("item", shown.id.to_string()));
            pairs.push(("collection", output::labelled(&shown.collection, &labels)));
            pairs.push(("access", word(shown.access)));
            if let Some(meta) = &shown.meta {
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
                        [] => return Err(Failure::new("no item matches these attributes")),
                        many => {
                            return Err(Failure(format!(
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
                    if out.is_terminal() {
                        out.write_all(b"\n")?;
                    }
                    out.flush()?;
                }
                other => return Err(unexpected(&other).into()),
            }
        }
        ItemCommand::Rename { item, label } => {
            let id = item_id(session, &item)?;
            session
                .request(|| {
                    Call::UpdateItem(UpdateItem {
                        id,
                        label: Some(label.clone()),
                        attrs: None,
                        secret: None,
                        content_type: None,
                    })
                })
                .map_err(no_item(id))?;
        }
        ItemCommand::Rm { item } => {
            let id = item_id(session, &item)?;
            session
                .request(|| Call::DeleteItem(ById { id }))
                .map_err(no_item(id))?;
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
                .map(|key| vec![key.label, short(key.id), word(key.access), key.fingerprint])
                .collect();
            table(
                &["LABEL", "KEY", "ACCESS", "FINGERPRINT"],
                &rows,
                "no SSH keys",
            );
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
                _ => {
                    return Err(Failure(format!(
                        "more than one key is labelled {key}. Use the key id instead."
                    )));
                }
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
                .ok_or_else(|| Failure::new("that request is no longer pending"))
        }
        (None, [only]) => Ok(only.clone()),
        (None, []) => Err(Failure::new("no request is pending")),
        (None, _) => Err(Failure::new(
            "several requests are pending. Give a request id from `vaultctl consent list`.",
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
        return Err(Failure(format!(
            "this request can only be allowed for: {}",
            offered.join(", ")
        )));
    }
    // A store that takes a key for consent says so only while unlocked.
    let touch =
        answer && matches!(session.call(Call::Status)?, Reply::Status(status) if status.touch);
    let done = if touch {
        output::consent(&info);
        session.with_key(
            "Touch your security key to allow it.",
            |pin| {
                Call::AnswerConsent(AnswerConsent {
                    id: info.id,
                    password: None,
                    key: Some(KeyPin { pin }),
                    lifetime,
                })
            },
            |reply| match reply {
                Reply::Consent(done) => Some(done),
                _ => None,
            },
        )?
    } else {
        let password = if answer {
            // What is being agreed to, before the password is asked for.
            output::consent(&info);
            Some(session.password("Password")?)
        } else {
            None
        };
        match session.call(Call::AnswerConsent(AnswerConsent {
            id: info.id,
            password,
            key: None,
            lifetime,
        }))? {
            Reply::Consent(done) => done,
            other => return Err(unexpected(&other).into()),
        }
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

fn key(session: &mut Session, command: KeyCommand) -> Result<()> {
    let list = |session: &mut Session| match session.request(|| Call::KeyList)? {
        Reply::Keys(keys) => Ok(keys),
        other => Err(Failure::from(unexpected(&other))),
    };
    match command {
        KeyCommand::List => {
            let keys = list(session)?;
            let rows: Vec<Vec<String>> = keys
                .keys
                .into_iter()
                .map(|key| {
                    vec![
                        key.label,
                        short(key.id),
                        key.product,
                        time(key.added),
                        time(key.last_used.unwrap_or(0)),
                    ]
                })
                .collect();
            table(
                &["LABEL", "KEY", "MODEL", "ADDED", "LAST USED"],
                &rows,
                "no security keys",
            );
            if keys.touch {
                output::note("consent takes a touch of one of these keys");
            }
        }
        KeyCommand::Add { label } => {
            session.elevate()?;
            let key = session.with_key(
                "Touch your security key, then touch it again when it blinks.",
                |pin| {
                    Call::KeyAdd(KeyAdd {
                        label: label.clone(),
                        pin,
                    })
                },
                |reply| match reply {
                    Reply::Key(key) => Some(key),
                    _ => None,
                },
            )?;
            println!("added {} ({})", key.label, short(key.id));
            output::note("it unlocks the store from now on: `vaultctl unlock --key`");
        }
        KeyCommand::Test => {
            let key = session.touch_key()?;
            println!("{} is one of the store's keys", key.label);
        }
        KeyCommand::Rm { key } => {
            let keys = list(session)?.keys;
            let named: Vec<_> = keys.iter().filter(|k| k.label == key).collect();
            let id = match named.as_slice() {
                [one] => one.id,
                [] => pick(&key, keys.iter().map(|k| k.id), "security key")?,
                _ => {
                    return Err(Failure(format!(
                        "several keys are called {key:?}. Give the key id."
                    )));
                }
            };
            session.elevate()?;
            session.call_fresh(|| Call::KeyRemove(ById { id }), None)?;
        }
        KeyCommand::Consent { setting } => {
            session.elevate()?;
            let touch = matches!(setting, OnOff::On);
            session.call_fresh(|| Call::SetKeyConsent(SetKeyConsent { touch }), None)?;
            if touch {
                output::note(
                    "the password now only unlocks the store. Keep the recovery code: \
                     it stands in for a lost key",
                );
            }
        }
    }
    Ok(())
}

fn grant(session: &mut Session, command: GrantCommand) -> Result<()> {
    let list = |session: &mut Session| match session.request(|| Call::ListGrants)? {
        Reply::Grants(grants) => Ok(grants),
        other => Err(Failure::from(unexpected(&other))),
    };
    match command {
        GrantCommand::List { verbose } => {
            let grants = list(session)?;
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
            let text = std::fs::read_to_string(&file).map_err(|err| {
                Failure(format!(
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
                return Err(Failure(format!(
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

fn main() -> ExitCode {
    // Output that goes to a reader who stopped reading, as `head` does,
    // ends the program quietly instead of failing every write after it.
    // The socket to the core and the D-Bus connections send with
    // MSG_NOSIGNAL and are not affected.
    // SAFETY: before any thread is started; SIG_DFL is always valid.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(msg)) => {
            // A command that printed its own report has nothing to add.
            if !msg.is_empty() {
                output::error(&msg);
            }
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
