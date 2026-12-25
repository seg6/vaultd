# Changelog

All user-visible changes to vaultd are listed here, newest first. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The README says what stays compatible between releases under
[docs/stability.md](docs/stability.md).

## 0.5.0 - 2026-12-25

Choose which security key to use when several are connected. Vault Desktop
and the polkit prompt let you switch devices while waiting for a touch.

### Upgrading from 0.4

- Upgrade the daemon, clients and PAM module together and restart the
  services. The new key selection calls require the updated daemon.
- Unlock once to refresh device information for older enrollments if
  the login picker cannot identify a key.

### Added

- List connected keys with `vaultctl key devices`. Use `--device` to
  select a key and `--approve-with` to authorize enrollment with another.
- PAM clients can offer a key picker and verify a key without unlocking
  the store. A successful verification updates the preferred key.

## 0.4.0 - 2026-12-20

Vault Desktop lets you create passwords, API tokens and secure notes, then
connect them to an application's actual lookup. Vaultd now tracks which
application owns a private key, even when two programs use the same label.

### Upgrading from 0.3

- Upgrade the daemon, session service and clients together. Protocol 8
  requires matching binaries. Close Vault Desktop before upgrading.
  Restarting the daemon locks the vault.
- In user mode, run `systemctl --user restart vaultd.service vault-session.service`.
  In system mode, run `sudo systemctl restart "vaultd@$(id -u).service"`
  and then `systemctl --user restart vault-session.service`. Run
  `vaultctl doctor` to check the installation.
- The first open upgrades the store to format 3 and keeps a copy of the
  previous database. Older releases cannot open the upgraded store.
  Backups now use contents format 2 to preserve ownership.
- Before launching apps that depend on existing private keys, review
  keys with `vaultctl item list --all` and `vaultctl app item ITEM`.
  Assign a key only if you know the original executable, using
  `vaultctl item assign ITEM --exe PATH`. In system mode, use
  `sudo vaultctl --owner "$USER" item assign ITEM --exe PATH`.
- Update scripts that parse human-readable output. Use `--json` on
  supported reads. Recovery codes require a terminal or a separate
  `--recovery-fd`. Use `vaultctl item reveal` to display a secret on
  the terminal. Unlocking an open vault is silent.

### Added

- Vault Desktop and `vaultctl` group applications, show permission sources
  and preview access without reading the secret. Portal activity records
  both the broker and the client ID it reports.
- Chromium Safe Storage keys are scoped to their owners through Secret
  Service and recognized KWallet folder and key pairs.
- Desktop sessions lock after inactivity, screen lock or suspend. Settings
  control the idle timeout and verification for sensitive actions. A
  connected security key is preferred for sign-in and approvals.
- The CLI supports personal credentials, lookup connections, reviewed key
  assignment and filtered audit history.

### Fixed

- Corrected KWallet folder deletion, rollback of failed lookup changes,
  integrity checks, setup undo and portal edits during import.
- System-mode switching keeps the source store until activation succeeds.
  Inventory reads are paged and helper updates check for concurrent edits.

## 0.3.0 - 2026-12-11

Closes the gaps a review of 0.2.0 found. The store's format is now 2.
A store of format 1 is brought up the first time this version opens it,
after a copy is kept as `store.db.format-1`, and 0.2.0 and older refuse
it from then on.

### Added

- `vaultctl recovery rotate` replaces the recovery code with a new one.
  The old code stops unlocking the store.

### Changed

- A permission for an item no longer holds once another program has put
  its own secret into the item. The item is then that program's: it may
  read it, and every permission given before, at a prompt or with
  `vaultctl grant add`, asks again for that item. A program could leave
  an item where another would store its secret, such as a token, and
  read the secret afterwards with the permission it got for creating the
  item; replacing the item only asked the user about a change. A program
  that writes its own item again changes nothing for the others.
- A packaged program started with `LD_PRELOAD` or `LD_AUDIT` naming
  something that is not a file of the system, such as a library held
  only in memory (`/proc/self/fd/N`), is asked every time, like one with
  a library from your home loaded. `vaultctl whoami` shows the flag
  `preload`. [docs/security.md](docs/security.md) says how far this
  goes: the library can erase the setting once it runs.
- The cipher, the hashes and the password hashing overwrite their
  working memory when they are done with it.
- A refusal that repeats is recorded five times in a minute and counted
  after that, so a program that asks in a loop does not fill the audit
  log. The fifth record says so, and the next one says how many came.
- The polkit prompt always shows polkit's message and the action's id,
  also beside a `pkexec` command, and shows a command only for
  `pkexec`'s own action.
- The polkit prompt no longer scrolls a long command. One of more than
  ten lines keeps its first lines and its last three, and says how many
  characters it leaves out between them.

### Fixed

- The polkit prompt named a program after the desktop entry of an
  installed application with the same file name, so a file in the
  user's home called `firefox` asked as Firefox, icon included. Only a
  program whose file is root's is looked up now.
- Text in a polkit request could break lines or reorder what was shown
  around it. It is cleaned as the text of a consent prompt is.
- A permission given at a prompt could be written without its record in
  the audit log when the log could not be written, such as on a full
  disk. Both are one change now.
- `vault-session` waited without end for a core that had stopped
  answering, and every program asking the keyring for something hung
  with it. A request now fails after two minutes and the next one
  connects again.
- `vaultctl setup --undo` stopped at the first change it could not
  reverse and never got past it, such as a unit whose file was gone
  with the package. It now reverses everything it can, counts what is
  already gone as done, and names what is left.
- `vaultctl setup` wrote down a change after making it, so one that was
  interrupted or failed part way left changes undo did not know of. It
  writes them down first.
- The packages say on removal that `vaultctl setup --undo` is to be run
  first.
- `vault-polkit-agent` went on running, answering nothing, after polkit
  was restarted. It registers again.
- `vault-polkit-agent` could miss a request being taken back while its
  prompt was starting, and showed prompts for several requests on top
  of each other. They now take turns.
- System mode: a process that wrote its requests and then became another
  program was answered as that program. The core noted which program a
  connection belongs to from a thread that cannot see the owner's
  programs, so it noted nothing, before and after. It now looks the way
  it looks at the caller, as the owner. User mode was not affected.
- `vaultd-system off` removed a store it had not moved when it could
  not look into it as the core's user, as on a machine whose user
  database lost that user. It now stops where it cannot tell whether a
  store is there, and root looks once more before anything is removed.
- `vaultd-system on` and `off` read the copy back and compare it with
  what was copied, file by file, before the original is removed. A copy
  cut short by a read error passed for a whole one.
- `vaultd-system status` lists a store whose owner is gone from the user
  database instead of stopping at it.

## 0.2.0 - 2026-12-11

Security keys, for the store and its prompts, and a polkit agent that
asks with the same prompt. The store's format has not changed. In system
mode, run `sudo vaultd-system on "$USER"` once more after upgrading so
that the core can reach a key.

### Added

- Security keys (FIDO2, with `hmac-secret`), such as a YubiKey. A key
  that was added unlocks the store on its own: `vaultctl key add`,
  `vaultctl unlock --key`.
- `vaultctl key consent on`: prompts and everything else that took the
  password take a touch of a key instead, and the password only unlocks
  the store. The prompt opens waiting for the key, and the touch is the
  answer: there is no button to choose first. A key's PIN is asked for
  when it wants one.
- The policy level `touch`, for rules that want a key for some items.
- `vault-token`, the helper the core talks to keys through. It needs
  libfido2.
- `vault-polkit-agent`, a polkit authentication agent that asks with
  vault-prompt. Where PAM waits for a security key or a finger, the
  prompt shows the fingerprint; otherwise it asks for the password.
  For `pkexec` it shows the whole command, which polkit's own message
  cuts short past 80 characters.
  `systemctl --user enable --now vault-polkit-agent`, after stopping the
  desktop's own agent.

### Changed

- The prompt chooses how long an answer holds from a short menu instead
  of a row of four buttons, and is narrower. A caution about the program
  is one short line instead of a box.

### Fixed

- The prompt follows the desktop's light or dark setting. It was always
  dark: it asked the settings portal only after it had made itself
  undumpable, and the portal refuses a process whose `/proc` entry it
  cannot read.

## 0.1.0 - 2026-12-06

The first release.

### Added

- `vaultd`, the core. It keeps the store, attributes every request to
  the program that made it, and records every release of a secret.
- Consent with the store password when a program asks for a secret it
  did not store.
- Grants, which let a program keep access without being asked again.
- A policy, written as TOML.
- The policy action `ask-always`. Under it vaultd asks for every use of
  an item, and no standing grant counts.
- A packaged program that has a library from a directory the user can
  write to loaded into it, as with `LD_PRELOAD`, loses its identity and
  is asked every time.
- An audit log of every decision. A record that was changed or taken out
  of the middle shows in `vaultctl audit verify`, and one cut from the
  end shows with `--with-journal`, which compares the log with the
  journal's numbered copy.
- `vault-session`, the freedesktop.org Secret Service front end. Existing
  programs use the store unmodified.
- Desktop notifications for records a rule marks with `notify`, and an
  alarm, in the audit log and on the desktop, when one program reads
  10 or more different secrets within a minute.
- The desktop portal for the keys of sandboxed programs, in
  `vault-session`.
- `vault-prompt`, the consent prompt.
- `vaultctl`, the command line.
- Encrypted backups with `vaultctl export` and `vaultctl import`.
- `vaultctl check`, which reads the whole store back and reports errors.
- `vaultctl import --from-secret-service`, which brings over what
  another keyring holds.
- `vaultctl doctor`, which inspects the install and reports problems,
  among them a Yama `ptrace_scope` that lets any program read another's
  memory, and, in user mode, that login hands the password to a core
  running as the user.
- `pam_vaultd.so`, which unlocks the store with the login password.
- System mode. `vaultd-system on USER`, run as root, has a core that
  runs as a system user keep that user's store, out of reach of the
  user's programs. `vaultd-system off USER` moves the store back.
- In system mode `vaultctl export`, `vaultctl import`, `vaultctl grant
  add` and `vaultctl policy set` take root as well as the store
  password. The core answers root on `/run/vaultd/<uid>.admin.sock`.
- `vaultctl --owner USER`, for root to act on the store the system keeps
  for a user.
- A connection to the core belongs to one program. The core ends it when
  its process runs another executable. The core protocol is version 2.
- SSH keys. The core holds Ed25519 keys and works as an SSH agent. It
  signs for the programs you allow and gives the key to none.
- `vaultctl ssh generate` to make a key in the store, and `vaultctl ssh
  add` to hand over an existing key.
- `git-credential-vaultd`, which keeps git's passwords for HTTPS remotes
  in the store. Set it up with `git config --global credential.helper
  vaultd`.
- `docker-credential-vaultd`, which keeps Docker's registry logins in the
  store. Set `"credsStore": "vaultd"` in `~/.docker/config.json`.
- `vaultctl run`, which starts a command with secrets in its
  environment, from `-e` or a `.env` file whose `vault:` values name
  items, or with a secret on its standard input.
- `vault-session --kwallet`, which answers programs that talk to KWallet
  directly.
- Package detection on openSUSE. vaultd identifies programs installed
  from packages through rpm's `ndb` database.
- Store format 1 and backup format 1.
- `vaultctl setup`, which makes vaultd the session's keyring: it imports
  the keyring that runs now, keeps it from starting again, starts vaultd
  in its place and points the Flatpak portal at vaultd. It asks first,
  and `vaultctl setup --undo` puts back what it changed.
- `vaultctl doctor` reports a core or front end that was started before
  the installed version, which keeps running until it is restarted.
- When a program and the running core speak different versions of the
  protocol, the error says to restart the core.
- After an upgrade, the Arch, Fedora and Debian packages say how to
  restart a vaultd that is still running the old version.
- `dist/install.sh` sets the file capability itself when it installs
  straight onto the system, and `dist/uninstall.sh` removes what it put
  in place.
- `dist/arch/aur/PKGBUILD`, which builds the newest commit and is meant
  for the AUR.
