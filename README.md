# vaultd

A secret store for the Linux desktop. It is meant to replace gnome-keyring,
oo7 and KWallet as the Secret Service provider and to add what they leave
out: every release of a secret is attributed to the program that asked, needs
a decision the first time, and is logged.

The store is split in two. The core (`vaultd`) owns storage, keys, policy,
grants and the audit log, and speaks a private protocol on a unix socket. A
session front end (`vault-session`) translates the Secret Service D-Bus API
to that protocol and tells the core which process sent each call. By
default both run as the logged-in user. Root can have the core for a user
run as a system user of that store's own instead (`vaultd-system`), which puts the
store and the core out of reach of that user's programs; nothing else
changes, the store's format and password included.

See [docs/design.md](docs/design.md) for the design, the threat model and
what is and is not claimed.

## Status

Early. The core, the `vaultctl` command line, the consent prompt and the
Secret Service front end work, and programs such as `secret-tool`, git,
`gh`, Chromium and Flatpak apps use the store unmodified
([docs/compat.md](docs/compat.md) has what each one does). A PAM module
opens the store with the login password, and the store locks before the
machine sleeps and at logout. A store can be backed up, restored, checked
and written out in the clear ([docs/backup.md](docs/backup.md)), and what
another keyring holds can be brought over
([docs/switching.md](docs/switching.md)). The system can keep a user's
store in the user's place (system mode, below); that is new and has run
in tests and in a container, not yet on a desktop someone uses. The core
holds SSH keys and signs with them as an agent, without handing them out;
git keeps HTTPS passwords in the store through a helper of its own; and
programs that speak to KWallet directly can be answered too
([docs/guide.md](docs/guide.md)). There are no hardware keys yet. It has not had an external security audit and has
not been through a trial yet: keep a backup of what you put in.

One limit is worth knowing before anything else: consent is given by typing
the store password into a window, and any program running as you can draw a
window that looks the same. vaultd makes a program ask and records the
answer. It cannot stop you from typing the password into the wrong window.

## What it holds to, and what it does not

Three things hold today, and each has a test named after it in
[crates/vaultd/tests/claims.rs](crates/vaultd/tests/claims.rs):

- A program that simply asks for every secret gets nothing without the
  store password.
- Every release of a secret is attributed to a program and logged first: no
  record, no secret.
- Permissions and policy cannot be made up, altered or moved from another
  store without the store's master key.

By default the core runs as you, and so does everything it is meant to
keep out. That puts these out of reach. A program running as you can
still:

- **Show a window that looks like the prompt** and take the password you
  type into it. On X11 it can also read the keys you type into the real
  one.
- **Stand in for vaultd.** It can change the units and the message bus file
  in your home directory so a look-alike starts in vaultd's place, or stop
  `vault-session` and take its name on the bus; programs then hand their
  secrets to whatever answers.
- **Pass for another program where something other than the kernel says
  who it is.** On vaultd's own socket every request is tied to the process
  that wrote it. Over the message bus, which is how nearly every program
  reaches its secrets, the bus names the process that opened the
  connection: a program can open one and then become an installed program,
  while a child of it goes on talking. A Flatpak or Snap program is who its
  sandbox says it is, and any program can build a sandbox that says
  anything; the prompt says so when it shows such a name. Either way the
  program gets what that other program was already allowed, and nothing
  that still needs your password.
- **Act through a program that has permission**: attach to it, preload a
  library into it, start it with other settings, or be an extension of it.
  Programs that run whatever they are handed (shells, Python, Node) are
  asked every time for this reason; a browser or an Electron program is
  not. `vault-session` is such a program too: a copy of it started with a
  library of someone's own, or on a message bus of someone's own, speaks
  for whichever program it is told to.
- **Use a secret once it is out.** What a program was given is in that
  program's memory and wherever it writes it.
- **Put an older copy of the database back**, which undoes a revocation or
  a change of policy, or delete it. Deleting the stored policy alone brings
  back the default rules, which allow nothing without the password.
- **Copy the database** and guess at the password elsewhere, at the speed
  Argon2id allows. With the database and `service.key` it can also test
  guesses of an item's attributes; that tells it nothing about secrets.
- **Rewrite the log in the database.** The key that chains the records is a
  file you can read. The copy in the journal is the one such a program
  cannot change.
- **Keep you out** by guessing wrong until the password is throttled, or
  get in your way by dismissing the questions vaultd asks you.
- **Read the core's memory if the core was started without its file
  capability.** `vaultctl doctor` tries this and says so.

Also outside what it does: anything against root or the kernel; telling
apart two programs inside one sandbox or one interpreter; a hardware key
(there is none yet); a notice on the desktop when a secret is released
(the record is marked, nothing pops up yet).

Some of these go away when root has the system keep your store
(`sudo vaultd-system on "$USER"`, under Installing). The core for your
store then runs as a system user, and its files and its socket are not
yours to touch:

| A program running as you can | Core as you | Core as a system user |
|---|---|---|
| show a window that looks like the prompt | yes | yes |
| start a look-alike in the core's place, or listen where clients look | yes | no |
| take `vault-session`'s name on the bus | yes | yes |
| pass for another program over the bus or with a sandbox | yes | yes |
| act through a program that has permission | yes | yes |
| use a secret once it is out | yes | yes |
| put an older copy of the database back, or delete it | yes | no |
| copy the database and guess at the password elsewhere | yes | no |
| rewrite the log in the database | yes | no |
| keep you out with wrong guesses, dismiss questions | yes | yes |
| stop the core | yes | no |
| read the core's memory | if it was started without its file capability | no |

What that leaves is the first rows: the password typed into the wrong
window still opens everything, and a program is still told apart only as
well as the bus and the sandboxes tell it apart. Section 12 of
[docs/design.md](docs/design.md) has the reasoning, and what a core that
was itself broken into could reach.

## Trying it

```sh
cargo build --release
./target/release/vaultd --socket /tmp/vaultd-demo/core.sock --data-dir /tmp/vaultd-demo/data &
alias vaultctl="$PWD/target/release/vaultctl --socket /tmp/vaultd-demo/core.sock"

vaultctl init                                  # sets the password, prints the recovery code
echo -n hunter2 | vaultctl item add --label Mail -a service=mail -a user=ada
vaultctl item search -a service=mail           # asks for the password to show labels
vaultctl item get -a service=mail              # asks for the password, prints the secret
vaultctl audit tail                            # who read what, and how it was allowed
vaultctl whoami                                # how the core classifies the caller
```

`vaultctl` asks for the password on every read. That is deliberate: anything
can run it, so it is never given a standing grant. A program that talks to
the core itself reads back what it stored without asking.

Any other program has to ask. `ask` is the smallest client that does:

```sh
cargo build --release --example ask
./target/release/examples/ask <item id> /tmp/vaultd-demo/core.sock
```

A prompt opens, naming the program and the item, and offers how long the
access should last. Without a display, or with `vaultd --no-prompter`, the
request waits instead and is answered from a terminal:

```sh
vaultctl consent list
vaultctl consent allow --for session    # or: vaultctl consent deny
```

To let ordinary programs use it, run the front end. It takes
`org.freedesktop.secrets`, so the keyring you have must not be running on
that bus; a bus of its own keeps the experiment away from your session:

```sh
dbus-run-session -- sh -c '
  ./target/release/vault-session --socket /tmp/vaultd-demo/core.sock &
  sleep 1
  echo -n s3cret | secret-tool store --label Demo service demo
  secret-tool lookup service demo'
```

`secret-tool` is asked for the password when it reads, like `vaultctl`. A
program with a file of its own, such as `git-credential-libsecret` or a
browser, reads back what it stored without a question, and is asked once
when it wants something another program stored.

## What it needs

- Linux 6.9 or later. The core tells one process from the next by its
  pidfd, which older kernels cannot do, and refuses to start on them.
- A session bus that says which process a caller is: dbus 1.15.8 or later,
  or dbus-broker 34 or later.
- systemd for the user units and for locking before sleep and at logout.

Debian 13 clears this; Debian 12 and Ubuntu 24.04 do not, their bus is too
old. Programs are told apart by the package that installed them where the
package manager is pacman, dpkg or rpm with its database in SQLite (Fedora
and its relatives), by their Flatpak or snap, and otherwise by the digest of
their executable. [docs/compat.md](docs/compat.md) has what was run where:
so far the Arch family, Fedora 45, Debian 13 and Ubuntu 26.04.

## Installing

From a package, where there is one for your distribution: `dist/arch` has a
PKGBUILD, `dist/fedora` a spec file and `dist/debian` the Debian packaging
(link it to `debian` in the source directory and run `dpkg-buildpackage`).
They are built on the distribution they are for.

By hand, with Rust 1.97 or newer and the headers of PAM and libxkbcommon
installed (Ubuntu 26.04 has Rust as `cargo-1.97`; Debian 13 needs rustup):

```sh
dist/cargo.sh build --release                     # cargo, with this machine's paths kept out of the result
sudo dist/install.sh                              # see the top of the script for other prefixes
sudo setcap 'cap_ipc_lock=ep cap_setuid,cap_setgid=ei' /usr/bin/vaultd
```

Either way nothing is turned on yet for anybody. As your own user:

```sh
vaultctl doctor        # says what is still to do, now and whenever something seems off
```

If another keyring is installed, [docs/switching.md](docs/switching.md)
is the way over: it brings across what the old one holds before it is
turned off. On a system that has none:

```sh
install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service -t ~/.local/share/dbus-1/services
systemctl --user enable --now vaultd.socket vault-session.service
vaultctl init          # sets the store password and prints the recovery code once
```

From then on programs that keep their secrets in "the keyring" keep them
in vaultd. [docs/guide.md](docs/guide.md) goes on from here: unlocking at
login, what the prompt asks and when, backups, policy and what particular
programs do.

To have the system keep your store, at any time afterwards:

```sh
sudo vaultd-system on "$USER"      # and `off` to take it back
```

The store moves to `/var/lib/vaultd/<uid>` as it is and comes back locked;
unlock it as before. `vaultd-system(8)` and the guide say more.

What the pieces are for:

- `vault-session` takes `org.freedesktop.secrets`, so no other keyring may
  be set up to answer for that name. It runs from the start of your session
  because it is also what locks the store before the machine sleeps and
  when you log out.
- The file that tells the message bus whom to start for that name goes into
  your own directory, where it is used instead of the one another keyring
  may have installed for the system under the same file name.
- The file capability is what makes the kernel start the core non-dumpable,
  so other programs of the same user cannot attach to it or read its
  memory. The unit passes `--require-secure-exec`, and the core refuses to
  start without it. The core starts the `vault-prompt` that sits next to it
  and no other. The capability's second half gives nothing to a user who
  starts the core; it is what lets the system's unit start it for system
  mode.
- For Flatpak apps that get their key through the portal, the line in
  `/usr/share/vaultd/vaultd-portals.conf` goes into your portal
  configuration; the file says where.
- To have logging in open the store, give it the password you log in with
  (`vaultctl passwd`) and add the lines in `/usr/share/vaultd/vaultd.example`
  to the PAM file of your login manager, and the `auth` line to the one of
  your screen locker. The module cannot fail or hold up a login: whatever
  goes wrong, the store stays locked and asks on first use. Changing your
  login password with `passwd` then changes the store's with it.

## Backups

```sh
vaultctl export backup.vaultd            # encrypted under the store password
vaultctl import backup.vaultd            # adds what the store does not have
vaultctl export --plain everything.json  # every secret in the clear, as JSON
vaultctl check                           # reads everything back
```

A backup restores into a new store item for item, with the permissions
programs had, and can be imported into a store that has moved on since. The
plain export is the way out to another keyring.
[docs/backup.md](docs/backup.md) has the details and both file formats.

## Moving over from another keyring

```sh
vaultctl import --from-secret-service
```

reads everything the keyring that is running holds (GNOME Keyring, KWallet,
KeePassXC, anything that answers the Secret Service) and adds it to the
store. It is run while the old keyring is still the one programs talk to,
before vaultd takes its place. Nothing in the old keyring is changed, and
running it again adds only what is new. Programs ask once for what they
kept in the old keyring; `vaultctl grant add --exe PROGRAM --item ID` lets
one in beforehand. [docs/switching.md](docs/switching.md) goes through the
switch for each desktop, and the way back.

## What stays the same

**The store.** The store has a format number. Every release reads the
stores of every release before it: when the format changes, the store is
brought up to date the first time the new version opens it, in one step
that happens completely or not at all, after the old file has been copied
to `store.db.format-N` next to it. A release never opens a store written by
a later one. It says so and leaves the file alone, so going back to an
older version means going back to that copy or importing a backup. The
tests keep a store written by each format and open it with everything in
it.

**Backups.** The same holds for backup files: every release reads the
backups of every release before it and refuses one from a later release.
The plain export has a version too; within a version, fields are added and
none is removed or changes its meaning.

**Other programs.** Programs use vaultd through the Secret Service API and
the secret portal, which are standards and do not change with vaultd.

**The core's own protocol** is not a public interface yet. The core,
`vaultctl`, `vault-prompt`, `vault-session` and `pam_vaultd.so` of one
release belong together, and a client and a core that speak different
versions refuse each other with the first message instead of guessing.

## Layout

| Path | Contents |
|---|---|
| `crates/vaultd-proto` | wire types, framing and a blocking client |
| `crates/vaultd` | the core daemon |
| `crates/vaultctl` | command line client |
| `crates/git-credential-vaultd` | git's credential helper |
| `crates/vault-prompt` | the prompt that asks for consent |
| `crates/vault-session` | the Secret Service front end and the portal backend |
| `crates/pam-vaultd` | the PAM module that opens the store at login |
| `dist/install.sh` | installs a release build and the files below |
| `dist/arch`, `dist/fedora`, `dist/debian` | packaging |
| `dist/systemd` | user units for the core's socket and the front end, and the system's units for a core that keeps a user's store |
| `dist/vaultd-system` | the command that turns system mode on and off for a user |
| `dist/cargo.sh` | cargo for a build that gets installed, without the build machine's paths in it |
| `dist/dbus` | bus activation for the front end, and for KWallet's names |
| `dist/portal` | the portal backend's description and the setting that selects it |
| `dist/pam` | the lines for PAM service files |
| `man` | manual pages |
| `tests/system-mode.sh` | system mode on an installed machine, as root: on, tried, off |
| `fuzz` | fuzz targets, a workspace of their own |
| `docs/design.md` | design, threat model and decisions |
| `docs/compat.md` | what real programs do with vaultd |
| `docs/backup.md` | backups, the check, the plain export and their formats |
| `docs/guide.md` | using vaultd day to day |
| `docs/switching.md` | moving over from another keyring, and going back |
| `docs/releasing.md` | how a release is made |

## Tests

```sh
cargo test
```

The tests serve a core from the test process and drive it over its socket,
both through the client library and through the `vaultctl` binary. Consent
is tested with a prompter that follows a script, and once with the real one
where there is no display. The front end is tested on a message bus of its
own, started with `dbus-daemon`, by a client in the test and by
`secret-tool`, python-keyring and `git-credential-libsecret` where they are
installed. They expect Linux 6.9 or later, a mounted `/proc` and a bus
that reports `ProcessFD` (dbus 1.15.8 or dbus-broker 34).
The PAM module is loaded by the real libpam (one that has
`pam_start_confdir`) from a service file in a temporary directory, with a
module from this repository standing in for the one that asks for the
password, so it needs no root and no file in `/etc`. logind is played by the
test. No test opens a window or touches the session or system bus.

System mode needs three users, so its tests
(`crates/vaultd/tests/system.rs`) run in a user namespace where the machine
gives out spare ids (`/etc/subuid`), or with `VAULTD_SYSTEM_TESTS=sudo`.
Elsewhere they say that they were not run. What the units and
`vaultd-system` do is tried by `tests/system-mode.sh`, which wants root and
a machine to change: CI runs it.

Reading another keyring is tested against a second vaultd on a bus of its
own and against a stand-in keyring in the tests that can be locked, refuse
an item and offer plain sessions only. GNOME Keyring, oo7 and KWallet are
not started by any test.

Two tests are about what is on disk. One opens a store written by each
format there has been (`crates/vaultd/tests/fixtures`) and expects
everything in it. The other starts the core as a process of its own, keeps
it busy, kills it with SIGKILL at a random moment and looks at what it
left, forty times; more with

```sh
VAULTD_CRASH_ROUNDS=5000 cargo test -p vaultd --test crash
```

Three more are about what vaultd says of itself. `claims.rs` has a test
named after each thing the README says holds. `canary.rs` runs the real
`vaultd`, takes a secret through every kind of request and then looks for
it in the audit log, the journal, the core's output and every file it
wrote. `load.rs` fills a store with 10,000 items and has one process open
connections, send rubbish and ask questions without end while another is
served.

The fuzz targets in `fuzz/` are not part of `cargo test`;
[docs/releasing.md](docs/releasing.md) says how they are run.
