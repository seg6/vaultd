# vaultd

A keyring for the Linux desktop that knows which program is asking.

![git reads its own token; a script and an unpackaged binary get a prompt that a fingerprint on a security key answers, and pkexec gets the same prompt](docs/demo.gif)

vaultd replaces GNOME Keyring, KWallet or oo7. Your programs keep using the
keyring the way they do now. The difference: a program reads what it stored
itself, and for anything else you get a prompt with the program's name and
path. Every read goes into an audit log.

A touch of a security key can answer the prompt instead of the password.
The same prompt can also take over from your desktop's polkit agent, so
`pkexec` and system services ask with it and take the touch too.

## Features

- Secret Service, the secret portal and KWallet. Browsers, git, `gh`, mail
  clients and Flatpak apps work unmodified.
- A prompt when a program asks for a secret it didn't store. Allow it once
  or while the program runs.
- An audit log of every read that shows tampering (`vaultctl audit verify`).
- An SSH agent that signs with your keys without handing them out.
- A desktop notification for sensitive reads, and an alarm when one program
  reads many secrets at once.
- Credential helpers for git and Docker, and `vaultctl run` for secrets in
  environment variables.
- Unlock at login (PAM), lock on sleep and logout.
- Security keys, a touch or a finger, for the store and its prompts.
- A polkit agent with the same prompt, so `pkexec` and system services
  take the key too.
- Import from your current keyring, backups, a plain export.
- System mode: the store runs as its own system user, out of your programs'
  reach.

## Install

Packages for Debian 13, Ubuntu 26.04, Fedora and Arch are on the
[releases page](https://github.com/seg6/vaultd/releases):

```sh
sudo apt install ./vaultd_0.2.0-1_debian13_amd64.deb
sudo dnf install ./vaultd-0.2.0-1.fc45.x86_64.rpm
sudo pacman -U vaultd-0.2.0-1-x86_64.pkg.tar.zst
```

From source (Rust 1.97, PAM and libxkbcommon headers):

```sh
dist/cargo.sh build --release
sudo dist/install.sh
```

You need Linux 6.9, dbus 1.15.8 or dbus-broker 34, and systemd. Debian 12
and Ubuntu 24.04 are too old.

## Set up

```sh
vaultctl setup
vaultctl doctor
```

`setup` imports your current keyring, switches the session over to vaultd
and creates the store. It prints a recovery code once: write it down.
`--dry-run` shows what it would change, `--undo` puts it all back.

Then, as you like:

```sh
vaultctl ssh generate                        # an SSH key that stays in the store
git config --global credential.helper vaultd # git passwords and tokens
sudo vaultd-system on "$USER"                # system mode
```

Unlocking at login, Docker and the rest are in the [guide](docs/guide.md).

To update, install the new package and restart, which locks the store:

```sh
systemctl --user restart vaultd.service vault-session.service
```

## Limits

vaultd stops programs that quietly collect everything in your keyring. It
doesn't wall off programs running as you from each other. Such a program
can still:

- draw a fake prompt and catch your store password
- pass for another program over D-Bus
- act through a program that already has access

System mode takes away the store file, the audit log and the core itself
from your programs, but not the points above. For secrets that matter, an
`ask-always` rule makes vaultd ask on every read.
[docs/security.md](docs/security.md) has the full list.

vaultd is new and hasn't had an outside security audit. Keep a backup.

## Docs

| | |
|---|---|
| [guide](docs/guide.md) | Daily use: prompts, unlocking, SSH, git, Docker, policy |
| [switching](docs/switching.md) | Moving from another keyring, and back |
| [security](docs/security.md) | What holds and what doesn't, mode by mode |
| [backup](docs/backup.md) | Backups, checks, the plain export |
| [compat](docs/compat.md) | Distributions, desktops and programs tested |
| [design](docs/design.md) | Architecture, threat model, protocol |
| [stability](docs/stability.md) | What stays compatible between releases |
| [development](docs/development.md) | Building, tests, layout, trying it without installing |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |

## License

MIT
