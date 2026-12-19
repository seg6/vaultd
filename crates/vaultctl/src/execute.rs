//! Prepare a command environment and replace this process after all reads succeed.

use crate::resolve::{attr_map, item_id, items, parse_attr};
use crate::session::{Failure, Result, Session};
use crate::{env_file, output};
use std::path::PathBuf;
use vaultd_proto::client::unexpected;
use vaultd_proto::{Call, GetSecretFor, Id, Reply, Search};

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

#[derive(clap::Args)]
#[command(group = clap::ArgGroup::new("secrets").required(true).multiple(true).args(["env", "env_file", "stdin"]))]
pub(super) struct Run {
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
}

pub(super) fn run(session: &mut Session, options: Run) -> Result<()> {
    let Run {
        env,
        env_file,
        stdin,
        command,
    } = options;
    let mut vars = Vec::new();
    for file in &env_file {
        let text = std::fs::read_to_string(file).map_err(|e| {
            Failure::message(format!("{}: {}", file.display(), output::os_error(&e)))
        })?;
        vars.extend(
            env_file::parse(&text)
                .map_err(|e| Failure::message(format!("{}: {e}", file.display())))?,
        );
    }
    // The command line has the last word over a file.
    vars.extend(
        env.into_iter()
            .map(|(name, item)| (name, env_file::Value::Item(item))),
    );
    run_with(session, vars, stdin.as_deref(), &command)
}

/// Reads the secrets and becomes the command, which finds them in its
/// environment and nowhere else: not in an argument, where every program
/// could read them, and not in a file.
fn run_with(
    session: &mut Session,
    vars: Vec<(String, env_file::Value)>,
    stdin: Option<&str>,
    command: &[std::ffi::OsString],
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
    if let Some(item) = stdin {
        let id = find_item(session, "--stdin", item)?;
        wanted.push((None, id));
    }
    for (target, id) in wanted {
        let reply = session.call_fresh(
            || {
                Call::GetSecretFor(GetSecretFor {
                    id,
                    command: named.clone(),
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
            return Err(Failure::message(format!(
                "{name}: the secret contains a NUL byte and cannot be an environment variable"
            )));
        }
        child.env(name, std::ffi::OsString::from_vec(secret.to_vec()));
    }
    let err = child.exec();
    Err(Failure::message(format!(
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
        .map_err(|e| Failure::message(format!("cannot make a pipe: {}", output::os_error(&e))))?;
    // Capacity depends on the kernel and the user's current pipe usage.
    // SAFETY: the writer owns a live pipe descriptor.
    let capacity = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETPIPE_SZ) };
    if capacity < 0 || secret.len() > capacity as usize {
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
        Failure::message(format!(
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
        .map_err(Failure::message)?;
    let found = items(session.call(Call::Search(Search {
        attrs: attr_map(attrs),
        collection: None,
    }))?)?;
    match found.as_slice() {
        [one] => Ok(one.id),
        [] => Err(Failure::message(format!(
            "{name}: no item matches these attributes"
        ))),
        many => Err(Failure::message(format!(
            "{name}: {} items match these attributes. Use an item id instead.",
            many.len()
        ))),
    }
}
