//! Optional interactive PAM conversation. Only the helper knows the ticket
//! and device paths. The front end can select an index, never answer a proof.

use crate::session::{Result, Session};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;
use vaultd_proto::token::{DeviceInfo, KeyChoices, KeyKind};
use vaultd_proto::{Call, Client, Id, Reply};

fn code(device: &DeviceInfo) -> char {
    let yubikey = device.matches("yubikey");
    match device.kind {
        KeyKind::Fingerprint if yubikey => 'b',
        KeyKind::Fingerprint => 'f',
        KeyKind::FaceId => 's',
        KeyKind::TouchId => 't',
        KeyKind::Phone => 'n',
        KeyKind::Hardware if yubikey => 'y',
        _ => 'k',
    }
}

fn cue(choices: &KeyChoices) -> String {
    let selected = choices
        .devices
        .iter()
        .position(|d| Some(&d.path) == choices.selected.as_ref())
        .map_or(0, |index| index + 1);
    let methods: String = choices.devices.iter().map(code).collect();
    format!("vaultd-key-v1 {selected} {methods}")
}

pub(crate) fn authenticate(session: &mut Session) -> Result<()> {
    let channel = UnixDatagram::from(io::stdin().as_fd().try_clone_to_owned()?);
    channel.peer_addr()?;
    channel.set_read_timeout(Some(Duration::from_secs(2)))?;
    channel.set_write_timeout(Some(Duration::from_secs(1)))?;
    let ticket = Id::random();
    session.call(Call::BeginKey(ticket))?;
    let (mut client, _) = Client::connect(&session.socket, "vaultctl-pam-picker")?;
    // This command exits with the result of the authentication call.
    // In particular a stalled conversation must not delay that result.
    std::thread::Builder::new()
        .name("pam-picker".into())
        .spawn(move || {
            let _ = relay(&mut client, ticket, &channel);
        })?;
    session.pam_key_auth(false, false)
}

fn relay(client: &mut Client, ticket: Id, channel: &UnixDatagram) -> Result<()> {
    let mut previous = String::new();
    loop {
        let Reply::KeyChoices(choices) = client.call(Call::ControlKey {
            ticket,
            device: None,
        })?
        else {
            return Ok(());
        };
        if choices.devices.is_empty() {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }

        let message = cue(&choices);
        let multiple = choices.devices.len() > 1;
        if multiple || message != previous {
            channel.send(message.as_bytes())?;
            previous = message;
        }
        if multiple {
            let mut answer = [0; 4];
            let count = channel.recv(&mut answer)?;
            let Some(index) = std::str::from_utf8(&answer[..count])
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
            else {
                return Ok(());
            };
            if let Some(device) = index.checked_sub(1).and_then(|i| choices.devices.get(i))
                && choices.selected.as_ref() != Some(&device.path)
            {
                // ControlKey acknowledges the redirect with the OLD choices.
                // Read the new challenge directly instead of displaying them.
                client.call(Call::ControlKey {
                    ticket,
                    device: Some(device.path.clone()),
                })?;
                std::thread::sleep(Duration::from_millis(15));
                continue;
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_methods_and_the_current_index_reach_the_screen() {
        let kinds = [
            KeyKind::Fingerprint,
            KeyKind::Fingerprint,
            KeyKind::FaceId,
            KeyKind::TouchId,
            KeyKind::Phone,
            KeyKind::Hardware,
            KeyKind::Hardware,
        ];
        let mut choices = KeyChoices {
            devices: kinds
                .into_iter()
                .enumerate()
                .map(|(i, kind)| DeviceInfo {
                    path: format!("/dev/hidraw{i}"),
                    product: if matches!(i, 0 | 5) {
                        "YubiKey FIDO+CCID"
                    } else {
                        "unsafe\nlabel"
                    }
                    .into(),
                    kind,
                })
                .collect(),
            selected: None,
        };
        assert_eq!(cue(&choices), "vaultd-key-v1 0 bfstnyk");
        choices.selected = Some(choices.devices[2].path.clone());
        assert_eq!(cue(&choices), "vaultd-key-v1 3 bfstnyk");
    }
}
