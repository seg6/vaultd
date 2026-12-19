//! Probe the daemon once and report the process that sent its greeting.

use super::process::{has_capability, pid_of, reachable, runs_older};
use super::units::system_unit;
use super::{Fix, Report};
use crate::installation::{installed, uid};
use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vaultd_proto::{
    Call, Channel, Hello, Mode, Outcome, PROTOCOL_VERSION, Reply, Request, Response, StoreState,
    frame,
};

/// Says hello to whatever answers on the core's socket. Gives the state
/// and the mode it reports and the process that wrote the answer.
///
/// The kernel notes the writer of each message. What a socket says about
/// its other end is something else: the process that made the listening
/// socket, and for a core that the service manager starts on demand that
/// is the service manager.
fn answer(stream: &UnixStream) -> io::Result<(StoreState, Mode, Option<u32>)> {
    let timeout = Some(Duration::from_secs(10));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let told = frame::tell_senders(stream.as_fd()).is_ok();
    let hello = frame::encode(&Request {
        id: 1,
        call: Call::Hello(Hello {
            version: PROTOCOL_VERSION,
            channel: Channel::Direct,
            client: "vaultctl".into(),
        }),
    })?;
    frame::send(stream.as_fd(), &hello, None)?;
    let other = |what: &str| io::Error::other(what.to_owned());
    let reply = frame::recv_reply(stream.as_fd())?.ok_or_else(|| other("connection closed"))?;
    let writer = reply.sender.as_ref().filter(|_| told).and_then(pid_of);
    let response: Response = frame::decode(&reply.payload)?;
    if response.id != 1 {
        return Err(other("unexpected reply ID for the greeting"));
    }
    match response.outcome {
        Outcome::Ok(Reply::Hello(hello)) if hello.version != PROTOCOL_VERSION => {
            Err(other("incompatible vaultd protocol version"))
        }
        Outcome::Ok(Reply::Hello(hello)) => Ok((hello.state, hello.mode, writer)),
        Outcome::Ok(_) => Err(other("unexpected reply to the greeting")),
        Outcome::Err(body) => Err(io::Error::other(body.msg)),
    }
}

/// The vaultd binary, which is installed next to this program.
fn installed_vaultd() -> Option<PathBuf> {
    installed("vaultd")
}

/// The command that gives the binary its file capabilities.
fn setcap(vaultd: &Path) -> String {
    format!(
        "setcap 'cap_ipc_lock=ep cap_setuid,cap_setgid=ei' {}",
        vaultd.display()
    )
}

/// Whether the binary has its file capabilities. The running vaultd's
/// own link in `/proc` cannot be read when everything is in order.
fn capability(report: &mut Report) {
    let Some(vaultd) = installed_vaultd() else {
        return;
    };
    if has_capability(&vaultd) {
        report.ok(format!("{} has its file capabilities", vaultd.display()));
    } else {
        report.problem_fix(
            format!("{} has no file capabilities", vaultd.display()),
            &format!(
                "Without them, other processes of uid {} can attach a debugger to \
                 vaultd while it starts.",
                uid()
            ),
            Fix::AsRoot(setcap(&vaultd)),
        );
    }
}

/// Checks the running vaultd. Returns whether it is in system mode: that
/// is what vaultd itself reports, or what the disk shows when nothing
/// answers.
pub(super) fn core(report: &mut Report, socket: &Path) -> bool {
    let kept = vaultd_proto::kept_by_system(uid());
    let start = if kept {
        Fix::AsRoot(format!("systemctl enable --now {}", system_unit(uid())))
    } else {
        Fix::Run(
            "systemctl --user reset-failed vaultd.service; \
             systemctl --user enable --now vaultd.socket"
                .to_owned(),
        )
    };
    let answered = UnixStream::connect(socket)
        .map_err(|err| format!("Cannot connect to {}: {err}.", socket.display()))
        .and_then(|stream| {
            answer(&stream).map_err(|err| {
                format!(
                    "The socket {} accepts connections, but: {err}.",
                    socket.display()
                )
            })
        });
    let (state, mode, pid) = match answered {
        Ok(answer) => answer,
        Err(why) => {
            // The user's unit starts vaultd with --require-secure-exec, so
            // a binary without its capability exits at once. Installing a
            // new binary removes the capability.
            match installed_vaultd().filter(|path| !kept && !has_capability(path)) {
                Some(path) => report.problem_fix(
                    format!(
                        "exits at startup: {} has no file capabilities",
                        path.display()
                    ),
                    &format!(
                        "{why} vaultd refuses to start without its file capabilities, \
                         and installing a new binary removes them."
                    ),
                    Fix::Run(format!(
                        "sudo {} && systemctl --user reset-failed vaultd.service && \
                         systemctl --user restart vaultd.socket",
                        setcap(&path)
                    )),
                ),
                None => {
                    report.problem_fix(
                        "not running",
                        &format!("{why} The journal of the unit shows why it stopped."),
                        start,
                    );
                    if !kept {
                        capability(report);
                    }
                }
            }
            return kept;
        }
    };
    let system = mode == Mode::System;
    let who = pid.map_or(String::new(), |pid| format!(" (pid {pid})"));
    match state {
        StoreState::Uninitialised => report.note_fix(
            format!("running{who}, no store yet"),
            "",
            Fix::Run("vaultctl init".to_owned()),
        ),
        StoreState::Locked => report.ok(format!("running{who}, store locked")),
        _ => report.ok(format!("running{who}, store unlocked")),
    }
    if system {
        report.ok(format!("system mode, vaultd runs as vaultd-{}", uid()));
        files(report);
    } else {
        report.ok(format!("user mode, vaultd runs as uid {}", uid()));
    }
    if let (Some(pid), Some(vaultd)) = (pid, installed_vaultd())
        && runs_older(pid, &vaultd)
    {
        report.problem_fix(
            format!("started before {} was installed", vaultd.display()),
            "vaultd keeps running the program it was started from, so an upgrade takes \
             effect only once it is restarted. Until then, programs of the new install \
             may refuse to talk to it. Restarting locks the store.",
            if system {
                Fix::AsRoot(format!("systemctl restart vaultd@{}.service", uid()))
            } else {
                Fix::Run("systemctl --user restart vaultd.service".to_owned())
            },
        );
    }
    check_process(report, pid, system);
    if !system {
        capability(report);
    }
    system
}

fn check_process(report: &mut Report, pid: Option<u32>, system: bool) {
    let Some(pid) = pid else {
        report.note(
            "could not check whether other programs can read vaultd's memory",
            "The kernel did not report which process answered. Linux 6.5 and later do.",
        );
        return;
    };
    let ways = reachable(pid);
    if ways.is_empty() {
        report.ok(format!(
            "memory and debugging closed to other processes of uid {}",
            uid()
        ));
        return;
    }
    let found = format!("Found: {}.", ways.join(", "));
    if system {
        report.problem_fix(
            format!(
                "vaultd memory readable or debuggable by other processes of uid {}",
                uid()
            ),
            &format!(
                "{found} In system mode vaultd runs as the user vaultd-{}, so this \
                 process is not the one the system started.",
                uid()
            ),
            Fix::Run(format!("systemctl status vaultd@{}.service", uid())),
        );
    } else {
        report.problem(
            format!(
                "vaultd memory readable or debuggable by other processes of uid {}",
                uid()
            ),
            &format!(
                "{found} vaultd protects itself when it starts, so this process is \
                 not the vaultd of this installation."
            ),
        );
    }
}

/// The store's files in system mode: no program of the user may read
/// them.
fn files(report: &mut Report) {
    let store = vaultd_proto::system_store_path(uid());
    match fs::read_dir(&store) {
        Ok(_) => report.problem(
            format!(
                "store files in {} readable by uid {}",
                store.display(),
                uid()
            ),
            "The directory must belong to the user vaultd runs as, with mode 0700. \
             `vaultd-system on` sets that up.",
        ),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => report.ok(format!(
            "store files closed to other processes of uid {} ({})",
            uid(),
            store.display()
        )),
        // Kept somewhere else, by a vaultd somebody started by hand.
        Err(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(reply: Option<&[u8]>) -> io::Error {
        let (client, server) = UnixStream::pair().unwrap();
        let reply = reply.map(<[u8]>::to_vec);
        let peer = std::thread::spawn(move || {
            frame::recv(server.as_fd()).unwrap().unwrap();
            if let Some(bytes) = reply {
                frame::send(server.as_fd(), &bytes, None).unwrap();
            }
        });
        let error = answer(&client).unwrap_err();
        peer.join().unwrap();
        error
    }

    #[test]
    fn rejects_disconnected_malformed_and_unrelated_replies() {
        assert!(probe(None).to_string().contains("closed"));
        probe(Some(b"{"));
        let greeting = |id, version| {
            frame::encode(&Response {
                id,
                outcome: Outcome::Ok(Reply::Hello(vaultd_proto::HelloReply {
                    admin: false,
                    version,
                    mode: Mode::User,
                    state: StoreState::Locked,
                    token: String::new(),
                })),
            })
            .unwrap()
        };
        assert!(
            probe(Some(&greeting(2, PROTOCOL_VERSION)))
                .to_string()
                .contains("reply ID")
        );
        assert!(
            probe(Some(&greeting(1, PROTOCOL_VERSION + 1)))
                .to_string()
                .contains("version")
        );
    }
}
