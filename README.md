# vaultd

vaultd is a secret store for the Linux desktop. It takes the place of
GNOME Keyring, KWallet or oo7, so your browser, git, mail client and
other programs keep saving their passwords and tokens exactly as they do
now.

What changes is who gets to read them. When a program asks for a secret
that another program saved, vaultd shows a prompt with the name and path
of the program asking, and the secret is only handed over if you allow
it. Every secret that is handed out is recorded in an audit log together
with the program that received it. SSH keys never leave vaultd at all: it
signs for `ssh` the way an agent does, and no program ever sees the key
itself.

These checks stop ordinary programs and opportunistic scripts from
quietly collecting your secrets. They are not a wall against malware
written specifically to get around vaultd, which can, for example, pose
as another program on the session bus. The [security
model](#security-model) lists exactly what holds and what doesn't.

```sh
vaultctl setup                       # take over from the keyring you have now
vaultctl ssh generate --label laptop # an SSH key that never leaves the store
vaultctl audit tail                  # which program read what, and why it was allowed
```

## Features

vaultd serves the freedesktop.org Secret Service API and the secret
portal. Those are what browsers, git, `gh`, mail clients and Flatpak apps
already talk to, so they use vaultd unmodified. vaultd can also answer
programs that talk to KWallet directly.

Each request is attributed to the program that made it. A program reads
what it stored itself without being asked. For anything else you get a
prompt that names the program, and you choose how long the permission
lasts. That stops programs that simply ask the keyring for everything.
It does not keep your programs apart from each other, because a program
that sets out to borrow another program's permission can do so. Where
that matters, a policy rule can make vaultd ask for every read of a
collection, whatever permissions exist.

Every decision goes into the audit log. If a record is changed, or
removed from the middle of the log, `vaultctl audit verify` shows it.

The core is also an SSH agent. It holds Ed25519 keys and signs with
them, and no program is ever given a key.

Around these, vaultd comes with:

- credential helpers for git and Docker, and `vaultctl run`, which
  starts a command with secrets in its environment
- unlocking at login through a PAM module, and locking before sleep and
  at logout
- backups, a consistency check and a plain-text export
- import from any keyring that speaks the Secret Service

Finally there is system mode, the setup with the strongest guarantees.
In it, root runs the core for your store as a separate system user. Your own
programs can then no longer copy the store, stop the core or erase the
log, and a backup, a permission given by path or a policy change needs
root as well as the store password.

## Status

vaultd is early and unreleased. Everything above is implemented and
tested, but it has had no external security audit and little use outside
its tests, so keep a backup of what you put in it.

Hardware keys (FIDO2, TPM) are not supported yet.
[docs/roadmap.md](docs/roadmap.md) lists what is planned.

## Security model

Read this before you rely on vaultd. It covers what vaultd promises and
what a program running as you can still do. [docs/design.md](docs/design.md)
has the full threat model.

vaultd gives you four things:

- attribution: it knows which program asked for a secret
- an audit log of every release
- in system mode, a store that is out of reach of your programs
- SSH keys that are used without being handed out

Permissions are built on attribution, and they do not wall your programs
off from each other.

### What vaultd guarantees

Each of these guarantees has a test named after it in
[crates/vaultd/tests/claims.rs](crates/vaultd/tests/claims.rs).

1. A program that asks for every secret gets nothing without the store
   password.
2. Every release of a secret is attributed to a program and logged before
   the secret leaves the core. If the record cannot be written, the
   secret is not released.
3. Permissions and policy cannot be forged, altered or moved in from
   another store without the store's master key.

### What it does not protect against

By default the core runs as your user, and so do the programs it guards
against. You give consent by typing the store password into a window,
and any program running as you can draw a window that looks the same.
vaultd cannot stop you from typing the password into the wrong one.

The table lists what else a program running as you can do. The last
column is for system mode, where the core runs as a separate system user
(`sudo vaultd-system on "$USER"`).

| A program running as you can | User mode | System mode |
|---|---|---|
| show a window that looks like the prompt | yes | yes |
| start a look-alike in the core's place, or listen where clients look | yes | no |
| take `vault-session`'s name on the message bus | yes | yes |
| pass for another program over the bus or with a sandbox | yes | yes |
| act through a program that has permission | yes | yes |
| use a secret once a program has it | yes | yes |
| put an older copy of the database back, or delete it | yes | no |
| copy the database and guess the password offline | yes | no |
| with the store password, export the store, give a program a permission by path, or change the policy | yes | no |
| with the store password, read secrets or answer a prompt | yes | yes |
| rewrite the audit log in the database | yes | no |
| lock you out with wrong guesses, or dismiss prompts | yes | yes |
| stop the core | yes | no |
| read the core's memory | only if the core lacks its file capability | no |

Some rows need more explanation than fits in a table.

On X11, a program does not even need a fake prompt: it can read the keys
you type into the real one.

A look-alike core is easy to set up in user mode. A program can change
the units and the bus service file in your home directory, or stop
`vault-session` and take its bus name. Programs then hand their secrets
to whatever answers.

Passing for another program depends on how the request arrives. On
vaultd's own socket the kernel ties every request to the process that
wrote it. Over the message bus, which most programs use, the bus names
the process that opened the connection, so a program can open a
connection and then exec an installed program while a child keeps
talking. A Flatpak or Snap app is identified by its sandbox, and any
program can build a sandbox that claims any name; the prompt marks such
names. In both cases the program gets only what the other program was
already allowed, never anything that still needs your password. This is
why anything that arrives over the message bus counts as attribution
only, in both modes.

Acting through a program that has permission takes several forms. A
program can attach to it, start it with different settings, or run as
its extension. For this reason vaultd asks shells, Python and Node every
time. It does not do that for browsers or Electron apps. When a packaged
program has a library from a directory you can write to loaded into it,
as with `LD_PRELOAD`, it loses its identity and is asked every time. Code
put into a running program by other means is not seen. And `vault-session`
on a private bus speaks for any program it is told to.

Putting back an older copy of the database undoes a revocation or a
policy change. Deleting the stored policy brings back the default rules,
which allow nothing without the password.

The store password is what a look-alike of the prompt collects, so it
matters what the password alone allows. In system mode,
`vaultctl export`, `vaultctl import`, `vaultctl grant add` and
`vaultctl policy set` take root as well, so the password alone gives no
copy of the store. In both modes, the password alone reads the secrets
the store holds through a direct connection while the store is unlocked,
and it can answer a prompt in your place. In user mode that answer can
leave a permission that lasts. In system mode the permission lasts until
the store locks, and anything longer is given at the prompt or by root.

Offline guessing runs at the speed Argon2id allows. A program with the
database and `service.key` can also test guesses of an item's
attributes, which reveals nothing about secrets.

The key that chains the audit records is a file you can read. The copy
of the log in the systemd journal is the one such a program cannot
change, and `vaultctl audit verify --with-journal` compares the two.

`vaultctl doctor` tests whether another program can read the core's
memory, and reports the result. A program you do not trust can be run
where it reaches neither the core nor the session bus; the guide has a
[recipe](docs/guide.md#run-a-program-away-from-the-store).

Also out of scope are attacks by root or the kernel, and telling apart
two programs inside one sandbox or one interpreter. A secret released
under a `notify` rule shows a desktop notification, as does a program
that reads many secrets in a short time.

### Secrets that matter

Put them in a collection with an `ask-always` rule. vaultd then asks for
every read, and a borrowed permission releases nothing until you answer
a prompt.

```toml
[[rule]]
object.collection = ["bank"]
action = "ask-always"
```

The cost is a prompt for every read. The guide shows how to
[set it up](docs/guide.md#ask-every-time).

## Requirements

| Component | Minimum |
|---|---|
| Kernel | Linux 6.9. The core identifies callers by pidfd and refuses to start on older kernels. |
| Message bus | dbus 1.15.8 or dbus-broker 34. Older buses cannot say which process a caller is. |
| Service manager | systemd, for the user units and for locking before sleep and at logout. |
| To build | Rust 1.97, and the headers of PAM and libxkbcommon. |

Debian 13, Ubuntu 26.04, Fedora 45 and current Arch meet these. Debian 12
and Ubuntu 24.04 do not, because their bus is too old.

vaultd identifies a program by the package that installed it (pacman,
dpkg, rpm), by its Flatpak or Snap, and otherwise by the digest of its
executable. [docs/compat.md](docs/compat.md) lists the distributions,
desktops and programs vaultd was tested with.

## Install

### From a package

Each [release](https://github.com/seg6/vaultd/releases) has packages for
Debian 13, Ubuntu 26.04, Fedora and Arch, built on each of them, with
their checksums in `SHA256SUMS`:

```sh
sudo apt install ./vaultd_0.1.0-1_debian13_amd64.deb    # Debian, Ubuntu
sudo dnf install ./vaultd-0.1.0-1.fc*.x86_64.rpm        # Fedora
sudo pacman -U vaultd-0.1.0-1-x86_64.pkg.tar.zst        # Arch
```

On Arch the AUR also has `vaultd-git`, the newest commit on `main`.

To build a package yourself, `dist/` has the packaging. Build each package
on the distribution it is for; `dist/package.sh` does it in a container
of that distribution, as the release does.

| Distribution | Files | Build |
|---|---|---|
| Arch, a release | `dist/arch/PKGBUILD` | `makepkg -si` |
| Arch, the newest commit (for the AUR) | `dist/arch/aur/PKGBUILD` | `makepkg -si`, or an AUR helper |
| Arch, your checkout | `dist/arch/git/PKGBUILD` | `makepkg -si` |
| Fedora | `dist/fedora/vaultd.spec` | `rpmbuild -ba` |
| Debian, Ubuntu | `dist/debian/` | link it to `debian/` in the source tree, then `dpkg-buildpackage` |

The last two install `vaultd-git`, which pacman tracks and removes like
any other package. Every Arch package's install hook sets the file
capability on `/usr/bin/vaultd` on every install and upgrade.

### From source

```sh
dist/cargo.sh build --release
sudo dist/install.sh
```

`dist/cargo.sh` runs cargo and keeps the build machine's paths out of the
binaries. `dist/install.sh` takes `DESTDIR`, `PREFIX` and `PAMDIR`, which
the top of the script explains. Ubuntu 26.04 ships Rust as `cargo-1.97`,
and Debian 13 needs rustup. `sudo dist/uninstall.sh`, given the same
variables, removes it again.

Installed this way, without `DESTDIR`, `install.sh` also gives
`/usr/bin/vaultd` its file capability, as a package's install hook does.
The capability makes the kernel start the core closed to debuggers and
to memory reads from your other programs. The user unit passes
`--require-secure-exec`, so the core refuses to start without it.

### Turn it on

Installing enables nothing. As your own user, in the desktop session,
run:

```sh
vaultctl setup
```

`setup` finds the keyring that runs now, if there is one, and lists what
it will change before it asks to go ahead. It imports that keyring,
keeps it from starting again, starts vaultd in its place and points the
Flatpak portal at vaultd. If there is no store yet, it creates one: it
asks for the store password and prints the recovery code once, so write
the code down. `vaultctl setup --dry-run` only shows the list, and
`vaultctl setup --undo` puts back everything setup changed.
[docs/switching.md](docs/switching.md) describes each step, for doing
them by hand.

From here on, programs that use "the keyring" use vaultd.

### Update

Install the new version the way you installed the old one. The store
upgrades itself the first time the new core opens it (see
[Stability](#stability)).

The core and the front end that are running keep the old version until
they are restarted. The packages remind you of this, and
`vaultctl doctor` reports it until it is done. Restarting locks the
store:

```sh
systemctl --user restart vaultd.service vault-session.service
```

In system mode, root restarts the core with
`systemctl restart vaultd@<uid>.service`.

### Optional setup

| To get | Do this |
|---|---|
| Unlock at login | Set the store password to your login password with `vaultctl passwd`. Add the lines from `/usr/share/vaultd/vaultd.example` to your login manager's PAM file, and the `auth` line to your screen locker's. |
| Keys for Flatpak apps that use the portal | Add the line from `/usr/share/vaultd/vaultd-portals.conf` to your portal configuration. The file says where. |
| SSH keys in the store | Run `vaultctl ssh generate`, then point `ssh` at the socket that `vaultctl ssh socket` prints. |
| git passwords in the store | `git config --global credential.helper vaultd` |
| Answers for programs that use KWallet | Copy three files from `/usr/share/vaultd/`. |
| System mode | `sudo vaultd-system on "$USER"`, and `off` to undo it. The store moves to `/var/lib/vaultd/<uid>` unchanged and comes back locked. A store password different from your login password is recommended there. |

[docs/guide.md](docs/guide.md) covers each of these, and
`vaultd-system(8)` covers system mode.

The PAM module cannot fail or delay a login. If anything goes wrong, the
store stays locked and vaultd asks on first use. Once the module is set
up, changing your login password with `passwd` changes the store password
too.

The separate store password recommended for system mode is there because
programs that steal passwords ask for the login password, and with a
separate store password that opens nothing in the store. The cost is
that the store is not unlocked at login, so the first use after login
asks. The guide has the
[steps](docs/guide.md#use-a-separate-store-password). In user mode
nothing changes.

## Try it without installing

This runs a throwaway core in `/tmp` and leaves your session alone.

```sh
cargo build --release
./target/release/vaultd --socket /tmp/vaultd-demo/core.sock \
    --data-dir /tmp/vaultd-demo/data &
alias vaultctl="$PWD/target/release/vaultctl --socket /tmp/vaultd-demo/core.sock"

vaultctl init
echo -n hunter2 | vaultctl item add --label Mail -a service=mail -a user=ada
vaultctl item search -a service=mail
vaultctl item get -a service=mail
vaultctl audit tail
vaultctl whoami
```

`vaultctl` asks for the password on every read. Anyone can run it, so
vaultd never gives it a standing permission.

To see a prompt, build the smallest client that asks for one:

```sh
cargo build --release --example ask
./target/release/examples/ask <item id> /tmp/vaultd-demo/core.sock
```

Without a display, or with `vaultd --no-prompter`, the request waits and
you answer it from a terminal:

```sh
vaultctl consent list
vaultctl consent allow --for session
```

To try the Secret Service front end, give it a message bus of its own so
that it stays away from your real keyring:

```sh
dbus-run-session -- sh -c '
  ./target/release/vault-session --socket /tmp/vaultd-demo/core.sock &
  sleep 1
  echo -n s3cret | secret-tool store --label Demo service demo
  secret-tool lookup service demo'
```

## Documentation

| Document | Read it for |
|---|---|
| [docs/guide.md](docs/guide.md) | Day-to-day use: unlocking, prompts, SSH keys, git, policy, troubleshooting |
| [docs/switching.md](docs/switching.md) | Moving over from another keyring, and going back |
| [docs/backup.md](docs/backup.md) | Backups, the store check, the plain export, file formats |
| [docs/compat.md](docs/compat.md) | Programs, distributions and desktops vaultd was tested with |
| [docs/design.md](docs/design.md) | Architecture, threat model, protocol, design decisions |
| [docs/roadmap.md](docs/roadmap.md) | What is planned, and what has to be true before 1.0 |
| [docs/releasing.md](docs/releasing.md) | Making a release, running the fuzz targets |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability |
| `man/` | `vaultd(1)`, `vaultctl(1)`, `vault-session(1)`, `vault-prompt(1)`, `git-credential-vaultd(1)`, `docker-credential-vaultd(1)`, `pam_vaultd(8)`, `vaultd-system(8)` |

## Stability

This is what stays compatible from one release to the next.

| What | Promise |
|---|---|
| Store format | Every release reads the stores of all earlier releases. When the format changes, the store is upgraded the first time the new release opens it, in one step that happens completely or not at all, after the old file is copied to `store.db.format-N`. A release refuses a store written by a later release and leaves the file alone. |
| Backup format | Every release reads the backups of all earlier releases and refuses one from a later release. |
| Plain export | Versioned. Within a version, fields are added. No field is removed or changes meaning. |
| Secret Service and portal | Standard interfaces. They do not change with vaultd. |
| Core protocol | Not a public interface yet. Use the binaries of one release together. A client and a core of different versions refuse each other at the first message. |

To go back to an older release after a format change, restore the
`store.db.format-N` copy or import a backup.

## Development

```sh
cargo test
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

The tests need Linux 6.9, a mounted `/proc` and a bus that reports
`ProcessFD`. They never touch your session bus, your system bus or your
keyring. A test that needs a program you do not have (sway, OpenSSH, git,
`secret-tool`, Chromium) prints that it was skipped.

| Test | What it covers |
|---|---|
| `crates/vaultd/tests/claims.rs` | One test per guarantee in this README |
| `crates/vaultd/tests/canary.rs` | Runs the real `vaultd`, sends a secret through every kind of request, then searches the audit log, the journal, the core's output and every file it wrote |
| `crates/vaultd/tests/crash.rs` | Kills the core with SIGKILL while it writes, 40 times. `VAULTD_CRASH_ROUNDS=5000` runs more |
| `crates/vaultd/tests/formats.rs` | Opens a store written by every format so far |
| `crates/vaultd/tests/load.rs` | 10,000 items, with one client flooding the core while another is served |
| `crates/vaultd/tests/agent.rs` | The SSH agent against OpenSSH |
| `crates/vaultd/tests/system.rs` | System mode. Needs spare user ids in `/etc/subuid`, or `VAULTD_SYSTEM_TESTS=sudo` |
| `crates/vault-session/tests/` | The front end on a private bus, with `secret-tool`, python-keyring, git and Chromium |
| `crates/vault-prompt/tests/` | The prompt on a headless sway |
| `crates/pam-vaultd/tests/` | The PAM module loaded by the real libpam, without root |
| `tests/system-mode.sh` | The system units and `vaultd-system`. Needs root. CI runs it |

The fuzz targets in `fuzz/` are run separately, as
[docs/releasing.md](docs/releasing.md#fuzzing) describes.

### Layout

| Path | Contents |
|---|---|
| `crates/vaultd-proto` | Wire types, framing and a blocking client |
| `crates/vaultd` | The core daemon |
| `crates/vaultctl` | Command-line client |
| `crates/git-credential-vaultd` | git credential helper |
| `crates/docker-credential-vaultd` | Docker credential helper |
| `crates/vault-prompt` | Consent prompt |
| `crates/vault-session` | Secret Service front end, portal backend, KWallet interface |
| `crates/pam-vaultd` | PAM module |
| `dist/` | Install script, packaging, systemd units, bus and portal files, PAM lines, `vaultd-system` |
| `man/` | Manual pages |
| `fuzz/` | Fuzz targets, a separate workspace |
| `docs/` | The documents listed above |

## License

MIT. See [LICENSE](LICENSE).
