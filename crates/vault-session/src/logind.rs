//! Locking the store when the machine sleeps and when the user logs out.
//!
//! Both are learned from logind on the system bus.
//!
//! Before a suspend or hibernate logind waits a short while for whoever
//! holds a delay lock. This holds one, locks the store when the
//! announcement comes and then lets go, so the keys are out of memory
//! before the machine goes down. Unlocking afterwards is the screen
//! locker's part: it checks the password through PAM, and the PAM module
//! opens the store with it.
//!
//! Logging out usually ends this service and the core with it. It does not
//! when the user's services are kept running without a session (lingering),
//! so the store is also locked when logind says the user's last session is
//! gone.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use vaultd_proto::{Call, Client};
use zbus::blocking::{Connection, MessageIterator, connection};
use zbus::zvariant::Value;
use zbus::{MatchRule, message};

const LOGIND: &str = "org.freedesktop.login1";
const LOGIND_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const USER: &str = "org.freedesktop.login1.User";

/// What to lock for.
#[derive(Debug, Clone)]
pub struct Watch {
    /// Address of the bus logind is on. The system bus when `None`.
    pub address: Option<String>,
    /// Lock before the machine sleeps.
    pub sleep: bool,
    /// Lock when the user's last session ends.
    pub logout: bool,
}

/// How long the core gets to lock. Shorter than the five seconds logind
/// waits for a delay lock by default, and short enough that a core that
/// does not answer holds up neither a suspend nor a logout.
const LOCK_WITHIN: Duration = Duration::from_secs(3);

/// Asks the core to drop its keys, on a connection of its own so it works
/// whatever the rest of the service is doing. True when the core did in
/// time.
pub fn lock(socket: &Path) -> bool {
    let socket = socket.to_owned();
    let (done, outcome) = mpsc::channel();
    // On a thread of its own: a core that is stopped or being shut down
    // may accept the connection and never answer.
    let asked = thread::Builder::new().name("lock".into()).spawn(move || {
        let locked = match Client::connect(&socket, "vault-session") {
            Ok((mut core, _)) => core.call(Call::Lock).is_ok(),
            Err(_) => false,
        };
        let _ = done.send(locked);
    });
    asked.is_ok() && outcome.recv_timeout(LOCK_WITHIN).unwrap_or(false)
}

/// Asks logind to wait for us before sleeping. The lock is held for as
/// long as the descriptor is open.
fn delay(system: &Connection) -> Option<OwnedFd> {
    let reply = system
        .call_method(
            Some(LOGIND),
            LOGIND_PATH,
            Some(MANAGER),
            "Inhibit",
            &("sleep", "vaultd", "Locking the secret store", "delay"),
        )
        .ok()?;
    let fd: zbus::zvariant::OwnedFd = reply.body().deserialize().ok()?;
    Some(fd.into())
}

/// Whether logind's word for the user's state means nobody is logged in.
/// "lingering" is a user whose services run without a session, "closing"
/// one whose last session is on its way out.
fn nobody_logged_in(state: &str) -> bool {
    matches!(state, "offline" | "lingering" | "closing")
}

/// Whether this user has no session left. False when logind does not say.
fn logged_out(system: &Connection, user: &str) -> bool {
    let Ok(reply) = system.call_method(
        Some(LOGIND),
        user,
        Some("org.freedesktop.DBus.Properties"),
        "Get",
        &(USER, "State"),
    ) else {
        return false;
    };
    let body = reply.body();
    match body.deserialize::<Value<'_>>() {
        Ok(Value::Str(state)) => nobody_logged_in(state.as_str()),
        _ => false,
    }
}

fn lock_or_say(socket: &Path, when: &str) {
    if !lock(socket) {
        eprintln!("vault-session: cannot lock the store {when}");
    }
}

fn watch(system: &Connection, socket: &Path, what: &Watch) -> zbus::Result<()> {
    let rule = MatchRule::builder()
        .msg_type(message::Type::Signal)
        .sender(LOGIND)?
        .path(LOGIND_PATH)?
        .interface(MANAGER)?
        .build();
    let announcements = MessageIterator::for_match_rule(rule, system, None)?;
    // SAFETY: getuid cannot fail.
    let user = format!("{LOGIND_PATH}/user/_{}", unsafe { libc::getuid() });
    let mut held = if what.sleep { delay(system) } else { None };
    if what.sleep && held.is_none() {
        // Without the delay the lock below still happens, but may lose
        // the race against the machine going down.
        eprintln!(
            "vault-session: cannot take a sleep delay lock from logind. The store may not be \
             locked before suspend."
        );
    }
    for announcement in announcements {
        let announcement = announcement?;
        let header = announcement.header();
        match header.member().map(|member| member.as_str()) {
            Some("PrepareForSleep") if what.sleep => {
                let Ok(going_down) = announcement.body().deserialize::<bool>() else {
                    continue;
                };
                if going_down {
                    lock_or_say(socket, "before sleep");
                    // Closing the descriptor tells logind to go ahead.
                    held = None;
                } else {
                    held = delay(system);
                }
            }
            // Anybody's session: whether it was this user's last one is
            // logind's to say.
            Some("SessionRemoved") if what.logout && logged_out(system, &user) => {
                lock_or_say(socket, "after logout");
            }
            _ => {}
        }
    }
    drop(held);
    Ok(())
}

/// Starts watching logind. Without logind there is nothing to watch, and
/// that is said once.
pub fn spawn(socket: PathBuf, what: Watch) {
    let spawned = thread::Builder::new()
        .name("logind-watch".into())
        .spawn(move || {
            let system = match &what.address {
                Some(address) => connection::Builder::address(address.as_str())
                    .and_then(connection::Builder::build),
                None => Connection::system(),
            };
            let outcome = system.and_then(|system| watch(&system, &socket, &what));
            if let Err(err) = outcome {
                eprintln!(
                    "vault-session: cannot watch logind, the store will not be locked on suspend \
                     or logout: {err}"
                );
            }
        });
    if let Err(err) = spawned {
        eprintln!(
            "vault-session: cannot watch logind, the store will not be locked on suspend \
                     or logout: {err}"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    use super::{LOCK_WITHIN, lock, nobody_logged_in};

    #[test]
    fn a_core_that_never_answers_is_not_waited_for() {
        let dir = std::env::temp_dir().join(format!("vault-session-mute-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("core.sock");
        // Takes connections and says nothing, as a socket does whose
        // service is being shut down.
        let _mute = UnixListener::bind(&socket).unwrap();

        let started = Instant::now();
        assert!(!lock(&socket));
        assert!(started.elapsed() < LOCK_WITHIN * 2);

        // And one that is not there at all is not waited for either.
        let started = Instant::now();
        assert!(!lock(&dir.join("nothing")));
        assert!(started.elapsed() < LOCK_WITHIN);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_user_without_a_session_is_logged_out() {
        for state in ["offline", "lingering", "closing"] {
            assert!(nobody_logged_in(state), "{state}");
        }
        for state in ["online", "active", "", "something new"] {
            assert!(!nobody_logged_in(state), "{state}");
        }
    }
}
