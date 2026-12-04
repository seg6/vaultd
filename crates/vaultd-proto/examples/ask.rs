//! Asks the user for access to one item and prints its secret.
//!
//! The smallest client that goes through consent, and a way to see a real
//! prompt: `cargo run --example ask -- ITEM [SOCKET]`.

use std::collections::BTreeMap;
use std::process::ExitCode;

use vaultd_proto::{
    ById, Call, Client, ClientError, ConsentInfo, ConsentState, ConsentWhat, ErrorCode, Id,
    Lifetime, Ops, Reply, RequestAccess, StartConsent,
};

/// Where this session shows windows, for a core that was started before
/// the session and has no display of its own.
fn display() -> BTreeMap<String, String> {
    [
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XAUTHORITY",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
    ]
    .into_iter()
    .filter_map(|name| Some((name.to_owned(), std::env::var(name).ok()?)))
    .collect()
}

/// Starts a request and waits for the user's answer.
fn ask(client: &mut Client, what: ConsentWhat) -> Result<ConsentInfo, ClientError> {
    let ticket = match client.call(Call::StartConsent(StartConsent {
        what,
        display: display(),
    }))? {
        Reply::Consent(ticket) => ticket,
        other => return Err(vaultd_proto::client::unexpected(&other)),
    };
    if ticket.state != ConsentState::Pending {
        // Nothing needed asking.
        return Ok(ticket);
    }
    eprintln!(
        "Waiting for consent. Answer at the prompt, or run `vaultctl consent allow` in a terminal."
    );
    match client.wait_consent(&ticket.id, None)? {
        Some(outcome) => Ok(outcome),
        None => Err(ClientError::Protocol(
            "the wait ended without an outcome".into(),
        )),
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let item: Id = args
        .next()
        .ok_or("usage: ask ITEM [SOCKET]")?
        .parse()
        .map_err(|_| "ITEM must be a full item ID, as printed by `vaultctl item list`")?;
    let socket = args
        .next()
        .map_or_else(vaultd_proto::default_socket_path, Into::into);
    let (mut client, _) = Client::connect(&socket, "ask").map_err(|err| err.to_string())?;

    loop {
        match client.call(Call::GetSecret(ById { id: item })) {
            Ok(Reply::Secret(reply)) => {
                println!("{}", String::from_utf8_lossy(reply.secret.expose()));
                return Ok(());
            }
            Ok(other) => return Err(format!("unexpected reply: {other:?}")),
            // One request covers both a locked store and a missing grant.
            Err(ClientError::Server(body))
                if matches!(body.code, ErrorCode::Locked | ErrorCode::NeedsConsent) =>
            {
                let outcome = ask(
                    &mut client,
                    ConsentWhat::Access(RequestAccess {
                        items: vec![item],
                        ops: Ops::READ,
                        lifetime: Lifetime::Persistent,
                    }),
                )
                .map_err(|err| err.to_string())?;
                if outcome.state != ConsentState::Granted {
                    return Err(format!("not allowed ({:?})", outcome.state).to_lowercase());
                }
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ask: {msg}");
            ExitCode::FAILURE
        }
    }
}
