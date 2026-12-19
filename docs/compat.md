# Compatibility

This page is a record of the programs, distributions and desktops that
vaultd was tested with, and of what you can expect from each. Every
result here comes from running the unmodified program against vaultd;
nothing is taken from a program's documentation alone. If a program,
version or setup is not listed under a heading on this page, it was not
tested, and [Not tested](#not-tested) collects the gaps that are known.

## General behaviour

Every program that uses the Secret Service is held to the same rules, so
before the program-by-program results, here is what all of them see.

- A program reads the items it stored itself without a prompt, for as
  long as it stays the same program. That means the same package, the
  same Flatpak app, or, for a binary that is not part of any package, the
  same file.
- An item that another program stored still turns up in a search, but it
  is shown as locked. In the default collection its label and attributes
  read as empty until the user gives access. Calling `Unlock` on it
  returns a prompt, which names the program, asks for the store password
  and offers a choice of how long the grant lasts.
- While the store is locked, every collection is shown as locked.
  Unlocking a collection or an item opens the whole store with one
  prompt.
- When a program changes an item that it may not write, the call does
  not fail. This covers `CreateItem` with replace, `SetSecret` and
  setting a property. Instead the call waits while vaultd asks the user,
  and returns once the user has decided.
- vault-session refuses three calls over the bus with `NotSupported`:
  deleting a collection, moving an alias and renaming a collection. Use
  `vaultctl collection` for these.

## Programs

Unless a distribution is named, the results in this section come from
Arch (CachyOS) with dbus-daemon 1.16.4 and sway.

| Program | Version | Reaches the store through | Result | What to expect |
|---|---|---|---|---|
| secret-tool | libsecret 0.21.8 | Secret Service | Works | A prompt on every `lookup` |
| python-keyring | 25.7.0, secretstorage 3.5.0 | Secret Service | Works | A prompt in every new process. Deleting an older entry fails |
| git-credential-libsecret | git 2.56.1 | Secret Service | Works | No prompt |
| gh | 2.106.0, go-keyring | Secret Service | Reading works | `gh auth login` not tested |
| Chromium, Google Chrome | 158 | Secret Service | Works | Cancelling the unlock prompt at start-up loses cookies |
| Flatpak app with access to `org.freedesktop.secrets` | Flatpak 1.18.6 | Secret Service through Flatpak's proxy | Works | No prompt for the app's items |
| Flatpak app without that access | xdg-desktop-portal 1.22.1 | Secret portal | Works | Needs a portal setting. libsecret in current runtimes does not use the portal |
| Snap app, strictly confined | snapd 2.77.1 | Secret Service | Works | Known by its snap. See [Ubuntu 26.04](#ubuntu-2604) |
| python-keyring, KWallet backend | 25.7.0 | KWallet interface (`vault-session --kwallet`) | Works | |
| Chromium with `--password-store=kwallet6` | 158 | KWallet interface (`vault-session --kwallet`) | Works | No prompt |
| OpenSSH | 10.6 | The core's SSH agent | Works | Ed25519 keys only. RSA keys are refused |
| git commit signing with an SSH key | git 2.56.1 | The core's SSH agent | Works | One prompt, then none |
| git over HTTPS | git 2.56.1 | git-credential-vaultd | Works | Not tested against a real forge |
| Docker registry logins | Docker 29.10.1 | docker-credential-vaultd | Works | Tested against a local registry, not a public one |

### secret-tool

`store`, `lookup`, `search` and `clear` all work over an encrypted
session.

Because any program can drive secret-tool, a grant to secret-tool would
in effect be a grant to whoever runs it. vaultd therefore keeps no grant
for it from one run to the next, which has these effects:

- Every `lookup` of a stored item prompts, and the prompt offers only
  "once" and "while it runs".
- If you cancel the prompt, secret-tool exits with status 1 at once.
- `search` lists locked items without their secrets. It prompts only
  when you pass `--unlock`.
- `clear` deletes only items that the current run may already use. An
  item stored by an earlier run therefore stays where it is, and there is
  neither a prompt nor an error, because libsecret never asks to unlock
  before it deletes. Remove such an item with `vaultctl item rm`.

Test: `secret_tool_stores_and_reads`.

### python-keyring

Storing an entry and reading it back within one process needs no prompt.

Python is an interpreter, so a grant lasts only for the process it was
given to. Later runs
behave like this:

- A later run that reads the entry prompts.
- A later run that overwrites the entry prompts with "wants to change a
  secret", and the call waits for the answer.
- `keyring.delete_password` on an entry stored by an earlier run fails
  with a locked error and shows no prompt, because secretstorage checks
  the lock before it asks to delete. Remove such an entry with vaultctl:

```sh
vaultctl item rm
```

Test: `python_keyring_stores_and_reads`.

On Plasma, python-keyring picks KWallet's interface over the Secret
Service. [Debian 13](#debian-13) has what happens there.

### git-credential-libsecret

`store`, `get` and storing again over an existing entry all work without
a prompt, each in a separate process. This is because the core
identifies the helper as part of the `git` package, so one run can read
what an earlier run stored.

Test: `git_credential_libsecret_stores_and_reads`.

### gh

In the test, another program had stored a token under gh's attributes,
and `gh auth token` found it. It prompted once ("github-cli wants to read
a secret") and printed the token in the same run. With the grant set to
"until locked", the next run did not prompt.

`gh auth login` was not tested, because it only stores a token that
GitHub has accepted. A token that gh stores belongs to the `github-cli`
package, and gh reads it back without a prompt, as any program reads the
items it created.

One detail of go-keyring, the library gh uses, shaped vault-session:
go-keyring takes the first signal it receives after it starts a prompt to
be the prompt's result. vault-session therefore sends `Completed` before
it tells the client that the item's lock state has changed.

Test: `another_programs_item_is_locked_until_the_user_agrees`.

### Chromium and Google Chrome

**Application ownership in this tree.** Vaultd scopes the v1 and v2
libsecret Safe Storage schemas to the caller. Separate identifiable
executables can use the same attributes. Shared generic Electron runtimes
lack a persistent identity. On KWallet, vaultd reserves the exact pairs
`Chromium Keys` / `Chromium Safe Storage`, `Chrome Keys` / `Chrome Safe Storage`
and `Brave Keys` / `Brave Safe Storage`. The process identity determines
ownership. Changing the display label cannot give another app access.
Tests cover distinct executables, matching attributes and locked discovery
on both routes. Other folder and key conventions need separate review.
The browser observations below describe earlier live compatibility tests.

On first start, both browsers create their "Safe Storage" key in the
store, and on every later start they read it without a prompt. They
write cookies in the `v11` format, which is encrypted with that key, and
still send them after a restart.

Both were started with this flag:

```sh
chromium --password-store=gnome-libsecret
```

On sway, Chromium also picked the Secret Service without the flag.

If the store is locked when the browser starts, the browser waits while
the unlock prompt is up, and its window stays on "Loading". Once you
answer, the browser carries on with its cookies intact.

**If you cancel that prompt, the browser carries on without its key and
destroys what it cannot decrypt.** It falls back to a built-in key
(`v10`), and in the test this happened to the cookies:

- A cookie for a page that was then visited was not sent, and the
  browser overwrote it in the old format.
- A cookie for a page that was not visited was deleted from the profile.

Chromium does this whenever its key provider fails, with any keyring,
and vaultd cannot change it. To avoid it, unlock the store at login so
that it is already open when a browser starts.

After a cancelled prompt, the cool-down makes the browser's next request
fail at once, so restarting the browser within that time ends the same
way.

### Flatpak apps with access to the Secret Service

An app that has `--talk-name=org.freedesktop.secrets` works. This was
tested with `app.ilo.browser` on Flatpak 1.18.6 and the runtime
`org.freedesktop.Platform` 25.08.

libsecret inside the sandbox stored a password and read it back. On the
bus the caller is Flatpak's proxy, and the core works out the app from
the proxy's sandbox, so the item belongs to `flatpak app.ilo.browser`. A
second run read it without a prompt.

### Flatpak apps through the portal

When the portal loses permission to read an existing assigned key, vaultd
returns an error and preserves the key. An unidentifiable caller cannot
create another one. See [application ownership](guide.md#check-application-ownership).

A sandboxed program that calls
`org.freedesktop.portal.Secret.RetrieveSecret` gets 64 bytes, and the
same 64 bytes on every run. This was tested with xdg-desktop-portal
1.22.1.

For this to work, set vaultd as the backend for the Secret portal in
`~/.config/xdg-desktop-portal/portals.conf`:

```ini
[preferred]
org.freedesktop.impl.portal.Secret=vaultd
```

and install `dist/portal/vaultd.portal` in
`/usr/share/xdg-desktop-portal/portals`.

What to expect:

- The key is stored as an item that belongs to
  `/usr/lib/xdg-desktop-portal` and is labelled with the app's id. The
  audit log shows the portal reading it.
- If the store is locked, the request waits behind a single unlock
  prompt, however many programs are waiting. Test:
  `the_portal_waits_while_the_store_is_locked`.
- A program that calls the backend directly gets a separate key, never
  the key the portal holds. Test:
  `a_sandboxed_programs_key_is_kept_for_the_portal`.
- A program outside a sandbox is turned down ("the portal only provides
  keys to Flatpak and snap apps, which have an app id").

The client in these tests was the `secret` example from this repository,
which makes the same call libsecret makes. A program on
`org.gnome.Platform` 49 that calls the portal directly also got its 64
bytes, and the same bytes again on a second run.

libsecret itself does not use the portal on these runtimes. For a program
without access to `org.freedesktop.secrets`, the builds in
`org.freedesktop.Platform` 25.08 and `org.gnome.Platform` 49 (libsecret
0.21.8) behave like this:

- `secret_password_store_sync` and `secret_password_lookup_sync` fail
  with `org.freedesktop.DBus.Error.ServiceUnknown`.
- No request reaches the portal.
- `SECRET_BACKEND=file` is answered with `Backend extension "file" ...
  not found`.

So on these runtimes an app that uses libsecret needs the
`--talk-name=org.freedesktop.secrets` permission, whichever keyring you
use.

### Programs that use KWallet's interface

An entry needs both `server` and `user` and either the QtKeychain schema
or no schema. This applies to folder listing, exact searches, renaming
and removal. A connected personal credential can answer a read without
becoming a member of the folder.

Folder removal is best effort. It skips inaccessible or changed entries
and returns false if any discovered entry remains or exceeds the batch
limit. Successful deletions stay in effect. Other applications' private
keys are outside the caller's folder view.

To serve these programs, start the front end with `--kwallet`:

```sh
vault-session --kwallet
```

- python-keyring 25.7.0's KWallet backend sets, reads and deletes a
  password. A second process that reads the entry is asked first. The
  backend opens a locked store.
- Chromium 158, started with `--password-store=kwallet6`, stores its key
  in the folder `Chromium Keys` without a prompt, and a second start
  reads the same key.

A missing password returns the usual empty string. If the store cannot
complete the lookup or record the read in the audit log, `readPassword`
returns a D-Bus error. Treat that as a failed read and retry later.

No KDE program was tested against this interface, and the interface was
not tested in a Plasma session.

### OpenSSH against the core's agent

With OpenSSH 10.6, all of these go through the core's agent socket:

- `ssh-add -l`
- `ssh-add` of an Ed25519 key, with and without a passphrase
- `ssh` into an `sshd`
- `ssh-keygen -Y sign` and `ssh-keygen -Y verify`

The agent refuses an RSA key offered with `ssh-add`. When the store is
locked, the agent asks for it to be opened and then answers.

git 2.56.1 signed two commits with a key made in the store. The first
signature was allowed from a terminal and the second needed no prompt.
`git log --show-signature` reported both as good.

Tests: `crates/vaultd/tests/agent.rs`.

### git-credential-vaultd

This was tested with git 2.56.1 against a local web server that asks for
a password:

1. git asks for the password once, and the helper stores it.
2. Later runs read it back without a prompt.
3. When the server refuses the password, the helper erases it and keeps
   the new one in its place.

Any other program that asks the core for the item is told that it needs
consent. The helper was not tested against a real forge.

Tests: `crates/git-credential-vaultd/tests/git.rs`.

### docker-credential-vaultd

The tests run the helper the way Docker runs it, with the protocol's
input and output, against a core: a login is stored, read, listed,
replaced and erased, a registry with nothing stored is reported in the
words Docker looks for, and an item another program stored under the
same attributes is not handed out.

It was also tested with Docker 29.10.1 against a local registry that
asks for a password. `docker login` stored the login in the store and
left only an empty entry for the registry in `config.json`, the helper's
`list` and `get` gave it back, and `docker logout` erased it. Podman and
Skopeo were not tested.

Tests: `crates/docker-credential-vaultd/tests/docker.rs`.

## Distributions and desktops

Each of the four distributions was tested in a QEMU virtual machine, with
a package built for that distribution.

| Distribution | Kernel | Desktop | Login manager | Existing keyring | Security module | Result |
|---|---|---|---|---|---|---|
| Arch (CachyOS) | 7.3.7, 6.18.66 | sway (swayfx 0.6.1) | console, ly 1.4.1 | none | none | Works |
| Fedora 45 | 7.2.11 | GNOME 51.1 | console, GDM 51.1.1 | oo7 0.7.3 | SELinux, enforcing | Works |
| Debian 13.8 | 6.12.118 | KDE Plasma 6.3.6, Wayland and X11 | console, SDDM 0.21 | KWallet (`kwalletd6`, Frameworks 6.13) | AppArmor | Works |
| Ubuntu 26.04.1 | 7.0.0-43 | labwc 0.9.3 | console, greetd 0.10.3 | GNOME Keyring 50.0 | AppArmor | Works |

Debian 12 is not supported by these binaries, because they need glibc
2.39. Each package is built on the distribution it is for.

These results held on all four:

- The package installs the files, sets `cap_ipc_lock` on
  `/usr/bin/vaultd` and enables nothing. The package manager's own check
  finds no file altered.
- Removing the package leaves the store's files as they were. Removal
  was not tested on Ubuntu.
- With the PAM lines in `/etc/pam.d/login`, a console login opens the
  store and logging out locks it. The lines are in
  `/usr/share/vaultd/vaultd.example`.
- Another process of the same user cannot read the core's memory, even
  with `kernel.yama.ptrace_scope` set to 0. `gdb -p`, `/proc/<pid>/mem`
  and `process_vm_readv` are all refused, while the same three can read
  a `sleep` of the same user.
- With the `password` line in `/etc/pam.d/passwd`, changing the login
  password with `passwd` also changes the store password.

### Arch

Tested on CachyOS with pacman 7.1.0, systemd 262.2, pam 1.7.3, ly 1.4.1,
swayfx 0.6.1, swaylock 1.8.6, xdg-desktop-portal 1.22.1 and Flatpak
1.18.6, in QEMU 11.1.4, on Linux 7.3.7 and on 6.18.66.

Package:

- `pacman -U` installs the files and sets the capability. `pacman -Qkk`
  finds none of the 55 entries altered.
- `pacman -R` removes the files and leaves `~/.local/share/vaultd` as it
  was. After installing again, the store opens with everything in it.
- PAM lines that name the module while it is not installed make no
  difference to a login.

Install check:

- On a fresh install, `vaultctl doctor` names four problems.
- After `vaultctl setup`, as the
  [README](../README.md#set-up) describes, it names none.
- Once the lines for PAM and the portal are added, it reports only "ok".

Memory protection, with the core started by its socket unit:

- `gdb -p` from another process of the same user is refused (`ptrace:
  Operation not permitted`).
- `/proc/<pid>/mem`, `maps`, `environ` and `fd` cannot be opened.
- `process_vm_readv` fails with `EPERM`.
- All of this still holds with `kernel.yama.ptrace_scope` set to 0, a
  setting under which a `sleep` of the same user can be opened and
  attached to.
- Without the capability on the file, the core does not start (`not
  started in secure-execution mode`), and `vaultctl doctor` reports both
  that and the missing capability.

Login:

- With the three lines in `/etc/pam.d/login`, a console login opens the
  store about a second after the session opens, without a prompt.
  Logging out locks it two seconds after the session closes.
- When the login password differs from the store password, the login
  still goes through, the store stays locked, and the failed attempt is
  in the log.
- A login without a password (`agetty --autologin`) goes through and
  leaves the store alone.
- With the lines in `/etc/pam.d/ly` and the `auth` line in
  `/etc/pam.d/swaylock`, a login through ly into sway opens the store in
  the same way, and typing the password into swaylock opens it again
  after it was locked.
- On CachyOS both of those files include `login`, so the lines in
  `/etc/pam.d/login` alone are enough for ly and swaylock as well.
- With the lines in both `login` and `ly`, the module runs twice for one
  login. The login still goes through, and the log has one unlock.

`passwd` and the recovery code:

- When the user runs `passwd`, the store password changes to the new
  login password. The old password is then refused and the new one
  opens the store.
- A password set by root leaves the store password as it was.
- `vaultctl unlock --recovery` opens the store with the code that
  `vaultctl init` printed.
- `vaultctl passwd --recovery` sets a new password, which then opens the
  store.

Sleep: on `systemctl suspend`, logind announces the sleep, the front end
locks the store, and only then does systemd go on to suspend. The two log
lines are 11 ms apart. The virtual machine's kernel refused to sleep, so
a completed sleep and wake-up was not tested on Arch.

Grants and package updates: a test program installed from a separate
package read an item that secret-tool had stored. vaultd showed one
prompt and named the program by its package. Once it was allowed with
"Always", the program was not asked again in any of these cases:

- later in the same session
- after the core and the front end restarted
- after `pacman -U` replaced it with a second version with a different
  file

Portal: a program in a Flatpak sandbox on `org.gnome.Platform` 49 that
calls `org.freedesktop.portal.Secret.RetrieveSecret` got 64 bytes through
the installed xdg-desktop-portal and vault-session, and the same bytes on
a second run.

Logs and core dumps were checked after storing and reading a secret and
entering one wrong and one right password:

- The journal has six lines from the core about these steps. None of
  them contains the secret or either password.
- The store's files hold neither the secret nor the passwords in the
  clear.
- Sending `SIGABRT` to the core leaves no core file, while a `sleep` of
  the same user leaves one.

### Fedora 45

Tested on `Fedora-Cloud-Base-Generic-45-1.4` with SELinux enforcing and
these versions from Fedora's repositories: Linux 7.2.11, systemd 262,
dbus-broker 37, rpm 6.1.0, pam 1.7.2, glibc 2.44, libsecret 0.21.8.2,
GNOME Shell 51.1, GDM 51.1.1, oo7 0.7.3, Orca 51.2, xdg-desktop-portal
1.22.1, rust 1.100.

Package:

```sh
rpmbuild -ba dist/fedora/vaultd.spec
```

- The package builds from the source archive, and the spec's tests pass.
- Installed with `dnf`, it has 32 files and `cap_ipc_lock=ep` on
  `/usr/bin/vaultd`. Nothing is enabled, and `rpm -V` finds nothing
  altered.
- `rpm -U` on its own refuses the package because it has no signature.
  This is rpm 6's default for any package.
- `dnf remove` removes the files and leaves the store's files as they
  were, byte for byte.

Test suite: 215 tests passed and none failed, run as an ordinary user
with cargo 1.100.

Install check: on a console login, `vaultctl doctor` names four problems
before the README's install steps and none after them.

Memory protection: Fedora sets `ptrace_scope` to 0. Even so, `gdb -p`,
`/proc/<pid>/mem` and `process_vm_readv` are refused against the core
from another process of the same user, while all three can read a
`sleep`.

SELinux: across every test in this section, the SELinux audit log has no
denial that names vaultd, its PAM module or its helper.

Programs:

- Fedora builds libsecret with GnuTLS, which writes its public key with
  a zero byte in front whenever the top bit is set. vault-session
  accepts these keys, and `secret-tool store` succeeded 60 times out of
  60.
- python-keyring and `git-credential-libsecret` store and read.
- The core identifies `git-credential-libsecret` as part of a package,
  which shows that the lookup in rpm's database works on an installed
  Fedora.

Login:

- Console: with the three lines at the end of `/etc/pam.d/login`, a
  login opens the store and logging out locks it.
- GDM: its PAM file is `/usr/lib/pam.d/gdm-password`, which a package
  update overwrites. Copy it to `/etc/pam.d/gdm-password` and add the
  three lines at the end. A login through GDM then opens the store about
  half a second after the session opens.
- GNOME's lock screen: typing the password opens the store again after
  it was locked.

`passwd`: with the `password` line at the end of `/etc/pam.d/passwd`,
changing the login password changes the store password. The old
password is then refused and the new one opens the store. Fedora's stack
runs `pam_pwquality` and `pam_unix` in a substack before that line.

Sleep: `systemctl suspend` performs a real suspend (`PM: suspend entry
(deep)`). The front end locked the store 0.3 s before the kernel went
down, and the store was still locked when the machine woke ten seconds
later. The lock screen after a sleep was not tested, because the virtual
graphics card did not bring the display back; the lock screen without a
sleep was tested.

Grants and package updates: a test program from an rpm, allowed with
"until revoked" from a terminal, was not asked again after the core
restarted, nor after `dnf upgrade` replaced it with a version with a
different file.

Moving over from oo7:

- In a GNOME session, `oo7-daemon` owns `org.freedesktop.secrets`. PAM
  starts `gnome-keyring-daemon` beside it, and the bus service file for
  the name is still gnome-keyring's.
- `vaultctl import --from-secret-service` read three items that
  secret-tool, python-keyring and git's helper had stored (`Read 3 items
  in 1 collection from oo7-daemon`).
- After the steps in [switching.md](switching.md) for oo7, for the bus
  and for gnome-keyring, vault-session had the name at once, and again
  after logging out and in through GDM. `vaultctl doctor` reported only
  the note about the portal.

Going back to oo7, with one more item stored after the switch:

1. `vaultctl export --plain`.
2. The steps in [switching.md](switching.md) backwards.
3. Log out and in. `oo7-daemon` has the name again and does not have the
   new item.
4. Run the recipe in [backup.md](backup.md#put-a-plain-export-into-another-keyring) as written.
   `oo7-daemon` then has the new item.

The prompt on GNOME:

- The prompt comes up in the middle of the screen in front of a focused
  terminal. It has the keyboard without a click, takes the password as
  typed, and Escape dismisses it.
- The prompt is a window without a frame, with a drawn edge and round
  corners. It looks the same on every desktop.
- A prompt that opens while the overview is showing does not get the
  keyboard when you leave the overview, so you have to click it. GNOME
  shows the overview right after a login.

Orca:

- The prompt is in the accessibility tree as a dialog named "Allow
  access to the vault". The tree has every line of text, the choices as
  radio buttons, the field as password text and the two buttons.
- The password field carries the request as its description. When the
  prompt opens, Orca says: "Vault password password text. rigreader
  wants to read a secret. /usr/bin/rigreader. Rig test item".
- Tab and Shift+Tab move through the buttons and the choices, and Orca
  reads each one with its state.
- Orca does not speak the characters typed into the field.

Portal: with GNOME's `portals.conf` copied and its line for secrets
changed to `vaultd`, the desktop portal hands requests to vault-session.
Only a program outside a sandbox was tested on Fedora, and the portal
turned it down as intended. No Flatpak runtime was installed.

### Debian 13

Tested on `debian-13-generic-amd64` with AppArmor enabled and these
versions from Debian's repositories: Debian 13.8, Linux 6.12.118,
dbus-daemon 1.16.2, glibc 2.41, Plasma 6.3.6 with KWin on Wayland and on
X11, KDE Frameworks 6.13 (`kwalletd6`), SDDM 0.21.

Package:

```sh
dpkg-buildpackage -us -uc -b
```

- Link `dist/debian` as `debian` first. Debian's own Rust is too old, so
  the build used Rust 1.100 from rustup. The tests the build runs pass.
- Installed with `apt-get install ./vaultd_0.1.0-1_amd64.deb`, it has 55
  files. The package's script sets `cap_ipc_lock=ep`, nothing is
  enabled, and `dpkg --verify` finds nothing altered.
- The package depends on `libc6 (>= 2.39)`, `libgcc-s1`, `libpam0g`,
  `libcap2-bin` and `dbus-user-session`.
- `apt-get remove` and `purge` remove the files and leave the store's
  files as they were, byte for byte.

Install check: on a console login, `vaultctl doctor` names four problems
before the README's install steps and none after them.

Kernel: Debian 13's kernel has no `PIDFD_GET_INFO`, so every result in
this section exercises the core's path for kernels from 6.9 to 6.12.

Memory protection: Debian sets `ptrace_scope` to 0. Even so, `gdb -p`,
`/proc/<pid>/mem` and `process_vm_readv` are refused against the core,
while all three can read a `sleep` of the same user.

AppArmor: the kernel log has no AppArmor denial that names vaultd.

Programs:

- `secret-tool store` succeeded 40 times out of 40.
- python-keyring stores and reads.
- The core identifies a test program from a `.deb` as part of its
  package, which shows that the lookup in dpkg's database works on an
  installed Debian.

Grants and package updates: that same test program, allowed with "until
revoked" from a terminal, was not asked again after the core restarted,
nor after `dpkg -i` replaced it with a version with a different file.

Login. Debian's PAM files are made up of `@include common-...` lines.

- Console: with the three lines at the end of `/etc/pam.d/login`, a
  login opens the store, and logging out locks it 0.3 s after the
  session closes.
- SDDM: in `/etc/pam.d/sddm`, put the `auth` and `session` lines after
  the `pam_kwallet5.so` lines of the same kind, and the `password` line
  at the end. A login through SDDM into Plasma then opens the store
  within the same second.
- Plasma's lock screen asks PAM for a service named `kde`. Debian has no
  file of that name, so PAM falls back to `other`. Create
  `/etc/pam.d/kde` with the four includes of `other` and the `auth` line
  after the first of them. Typing the password at the lock screen then
  opens the store again.

`passwd`: `/etc/pam.d/passwd` is a single line,
`@include common-password`. With the `password` line after it, changing the login
password changes the store password.

Moving over from KWallet:

- In a Plasma session, `kwalletd6 --pam-login` owns
  `org.freedesktop.secrets`.
- `vaultctl import --from-secret-service` read three items, two stored
  by secret-tool and one by python-keyring (`Read 3 items in 1
  collection from kwalletd6`).
- On Plasma, python-keyring picks KWallet's interface over the Secret
  Service. KWallet shows such an entry as an item named after its folder
  and key (`rigpy/deb`) with no attributes, and the import brings it
  over in that form.
- After setting `apiEnabled false` and adding the service file for the
  bus, vault-session cannot take the name in the running session, and it
  reports the owner: `org.freedesktop.secrets is provided by kwalletd6
  (pid 1133). Stop it and run this again.`
- After logging out and in through SDDM, vault-session has the name.
  `kwalletd6` runs beside it without the name, and `vaultctl doctor`
  reports only the note about the portal.
- Programs that use KWallet's interface stay with KWallet. An entry that
  python-keyring stored after the switch went into KWallet, not into
  vaultd. `vault-session --kwallet` was not tested on Plasma.

Going back to KWallet, with one more item stored after the switch:

1. `vaultctl export --plain`.
2. The steps in [switching.md](switching.md) backwards, with `apiEnabled
   true`.
3. Log out and in. `kwalletd6` has the name again, with its three items.
4. Run the recipe in [backup.md](backup.md#put-a-plain-export-into-another-keyring). `kwalletd6` then
   has the new item.

The recipe stops at the item without attributes, with secret-tool's
refusal that [backup.md](backup.md) describes. That item had never left
KWallet in the first place.

The prompt on Plasma:

- On Wayland the prompt comes up in the middle of the screen in front of
  a focused Konsole, without a frame and with round corners. It has the
  keyboard without a click and takes the password as typed.
- In Plasma's X11 session (`kwin_x11`) it behaves the same way but has
  square corners. An X11 window can only be see-through when a
  compositor is running, and the prompt does not rely on one.
- The task bar shows the prompt with a stand-in icon.

Containers and Debian 12:

- In the `debian:trixie-slim` container image, 60 of the core's 61 unit
  tests pass. The remaining test expects a parent process other than
  PID 1, which a container does not provide.
- Debian 12's packages list files under `/bin`, which is a link into
  `/usr`. The test
  `dpkg_names_the_owning_package_under_either_name_of_a_merged_directory`
  covers this.
- The binaries built on Debian 13 do not start on Debian 12, because
  they need glibc 2.39.

### Ubuntu 26.04

Tested on `resolute-server-cloudimg-amd64` with AppArmor enabled and
these versions from Ubuntu's repositories: Ubuntu 26.04.1, Linux
7.0.0-43, systemd 259.9, dbus-daemon 1.16.2, glibc 2.43, snapd 2.77.1,
gnome-keyring 50.0, libsecret 0.21.7, greetd 0.10.3, labwc 0.9.3, foot
1.25.

Package: Ubuntu's default `cargo` is 1.93, but the prompt's toolkit
needs 1.95 and one of its dependencies needs 1.96, so the build stops
and says so. Ubuntu also ships `cargo-1.97` and `rustc-1.97`, and the
package builds with those:

```sh
PATH=/usr/lib/rust-1.97/bin:$PATH dpkg-buildpackage -us -uc -b
```

- The package builds from Ubuntu's packages alone.
- Installed with `apt-get install`, it has 55 files and the capability
  set. Nothing is enabled, and `dpkg --verify` finds nothing altered.
- The package depends on `libc6 (>= 2.43)`.

Test suite: 216 tests passed and none failed, run as an ordinary user
with cargo 1.97.

Linked binaries: on Ubuntu, `/usr/bin/sleep` is a link to Ubuntu's build
of the Rust coreutils. The core names the file that a process actually
runs, which is the link's target, and `vaultctl grant add --exe` follows
a link to the same file.

Memory protection: Ubuntu sets `ptrace_scope` to 1, which stops any
process from reading another process that is not its child. With it set
to 0, `gdb -p`, `/proc/<pid>/mem` and `process_vm_readv` are still
refused against the core, while all three can read a `sleep`.

AppArmor: the AppArmor denials in the kernel log name `who` and
`fusermount3`, and nothing of vaultd's.

Moving over from GNOME Keyring:

- For the test, `pam_gnome_keyring.so` was put into the console login's
  PAM file the way GDM's file has it. After a login,
  `gnome-keyring-daemon` 50 owns `org.freedesktop.secrets` with its
  login keyring open.
- `vaultctl import --from-secret-service` read two items, one stored by
  secret-tool and one by python-keyring (`Read 2 items in 1 collection
  from gnome-keyring-daemon`).
- After the steps in [switching.md](switching.md) for GNOME Keyring and
  for the bus, vault-session had the name at once, and `vaultctl doctor`
  went from seven problems to none.
- At the next login `pam_gnome_keyring.so` starts a daemon again, as
  [switching.md](switching.md) says it will. That daemon never had the
  name and was gone within two minutes.

Going back to GNOME Keyring, with one more item stored after the switch
and one item stored by a snap:

1. `vaultctl export --plain`.
2. The steps in [switching.md](switching.md) backwards.
3. Log out and in. `gnome-keyring-daemon` has the name again, with its
   two items.
4. Run the recipe in [backup.md](backup.md#put-a-plain-export-into-another-keyring) as written.
   `gnome-keyring-daemon` then has the other two items.

Login:

- Console: with the three lines at the end of `/etc/pam.d/login`, a
  login opens the store and logging out locks it.
- greetd: its PAM file consists of `@include login` and two lines for
  other keyrings, so the lines in `login` cover it too. A login through
  greetd into labwc opened the store within the same second.

`passwd`: `/etc/pam.d/passwd` is `@include common-password`. With the
`password` line after it, changing the login password changes the store
password.

Snap: tested with a strictly confined test snap on the `core26` base,
with the `password-manager-service` interface connected. The snap held
the Secret Service client from this repository's examples.

- snapd runs the app in `snap.rigsnap.rigsnap-<uuid>.scope`, and the
  core identifies it from that name as the sandboxed app `rigsnap`,
  running `/snap/rigsnap/x1/bin/rigsnap`.
- The snap stored an item and read it back from another process without
  a prompt.
- For an item that secret-tool had stored, the snap had to ask. Once it
  was allowed with "until revoked" from a terminal, it was not asked
  again.
- `vaultctl grant list` shows both grants under the program `rigsnap`.

The prompt on labwc, in the session greetd started and with labwc having
told the service manager where its display is:

- The prompt comes up in the middle of the screen in front of a focused
  foot, without a frame and with round corners. It has the keyboard
  without a click and takes the password as typed.
- When the snap asked, the prompt named it "Sandboxed app rigsnap" and
  said the name was the sandbox's word for itself. The prompt has been
  reworded since: it now names the app id, `rigsnap`, and says the id is
  the sandbox's own claim and is not verified.
- The machine had DejaVu as its only font. The title, and the line of
  facts under the path, break where they read well.

## The prompt

The prompt comes in two forms. Where the compositor supports the
layer-shell protocol, the prompt is an overlay that keeps the keyboard;
everywhere else it is a window. To get the window everywhere, pass
`--window` to vault-prompt or set `VAULT_PROMPT_WINDOW` in the core's
environment.

| Desktop | Form tested | Result |
|---|---|---|
| sway (swayfx 0.6.1, sway 1.12) | overlay | Works |
| sway (swayfx 0.6.1) | window, Wayland and Xwayland | Works. A later window can take the keyboard |
| labwc 0.9.3 | window | Works. Overlay not tested |
| KDE Plasma 6.3.6, Wayland | window | Works. Overlay not tested |
| KDE Plasma 6.3.6, X11 | window | Works, square corners |
| GNOME 51.1 | window | Works. A prompt under the overview needs a click |
| Bare X server (Xvfb 21.1.26) | window | Works |

Every result for the window predates the overlay. On GNOME and on X11
the prompt is still a window, and it was not tested again there. labwc
and Plasma on Wayland do have the layer-shell protocol, but the overlay
was not tested on them.

### Window on sway

Tested in the sway session that ly started on Arch.

- The prompt comes up floating in the middle of the screen, with the
  keyboard in its password field. It takes the password as typed, and
  the waiting program gets its secret.
- Escape dismisses the prompt, and the program is told at once.
- Shift+Tab reaches the choice of how long the grant lasts, and the
  space bar sets it.
- With `WAYLAND_DISPLAY` removed from the service manager's environment,
  the prompt comes up through Xwayland. It is placed and focused the
  same way and takes the password.

### Overlay on sway

Tested on swayfx 0.6.1 (sway 1.12) without a screen, with keys from
`wtype`, a pointer from the virtual-pointer protocol and `wl-copy` for
the clipboard. Most of what follows is also covered by tests that start
a separate sway: `crates/vault-prompt/tests/overlay.rs` and
`overlay_core.rs`.

- A window that opens after the prompt does not get what you type, and
  the password still reaches the prompt. With `vault-prompt --window`,
  the same steps send the keys to the new window instead. See [Known
  problems](#known-problems).
- These inputs work: letters outside ASCII, Ctrl+U, Enter, Tab and
  Shift+Tab between the controls, space on a button, Escape, a click on
  a button, and Ctrl+V and Shift+Insert from the clipboard.
- The real core starts the prompt, gets its answer through it and
  unlocks.
- The core removes a prompt that nobody answers when its time is up.
- After an answer, after a timeout, and after the prompt's process is
  killed, the next window has the keyboard again.
- At 1.5 and 2 times scale the prompt is as sharp as at 1.
- With llvmpipe the prompt draws and answers in the same way.
- Over AT-SPI the overlay has the same tree as the window: a dialog with
  its name, the labels, the choices as radio buttons, the password field
  focused, and the two buttons.
- If EGL cannot be used, or the output is too small to hold the prompt,
  the prompt gives up on the overlay before anything is shown. The
  window comes up in its place, and a line on standard error says why.

The overlay was not tested on labwc, Hyprland, niri or KDE Plasma, which
have the same protocol. Also untested are a dead key (`wtype` types
finished characters), Orca speaking, and a touch screen.

### X11

- On a bare X server (Xvfb 21.1.26, with no window manager and no
  Wayland) the prompt comes up in the middle of the screen at its
  natural size, and it looks the same as on Wayland.
- Through Xwayland under sway, the prompt is placed and focused like the
  Wayland one and takes the password as typed.
- With an X11 window manager, the prompt was tested in Plasma's X11
  session on Debian 13. See [Debian 13](#debian-13).

## Kernels

Kernels from 6.9 to 6.12 have no `PIDFD_GET_INFO`, and the core has a
separate path for them.

| Kernel | Tested on |
|---|---|
| 6.12.118 | Debian 13 |
| 6.18.66 | Arch |
| 7.0.0-43 | Ubuntu 26.04 |
| 7.2.11 | Fedora 45 |
| 7.3.7 | Arch |

The test `a_kernel_without_the_info_call_gives_the_same_answers` forces
the older path on newer kernels and compares the two paths for the
test's own process, for a child, and for a process that has exited.

## Package databases

To find out which package owns a program's file, the core looks it up in
the system's package database. These databases were tested:

| Database | Tested against |
|---|---|
| pacman | Installed CachyOS, pacman 7.1.0 |
| dpkg | Installed Debian 13. Debian 12's merged `/bin` in a test |
| rpm, SQLite | Installed Fedora 45 (rpm 6.1). A database rpm 6.0.1 wrote for two test packages (`crates/vaultd/tests/fixtures/pkgdb`). The same file with its headers cut short |
| rpm, `ndb` | Databases written by rpm 6.0.1. Not an installed openSUSE |

openSUSE's rpm keeps the `ndb` database in place of SQLite. The `ndb` tests read:

- five test packages, one of them with more than a thousand files and
  one installed and then removed again
- three packages of about 18,000 files each. All 54,294 paths came out
  exactly as `rpm -ql` lists them.

## Sandboxes

| Sandbox | Tested with | Result |
|---|---|---|
| Flatpak, Secret Service access | Flatpak 1.18.6, `org.freedesktop.Platform` 25.08 | The core knows the app by its Flatpak id |
| Flatpak, portal | xdg-desktop-portal 1.22.1, `org.gnome.Platform` 49 | The app gets the same 64 bytes on every run |
| Snap, strict | snapd 2.77.1, `core26`, Ubuntu 26.04 | The core knows the app by its snap |
| Snap from the store, classic snap | | Not tested |
| AppImage | | Not tested. See [Known problems](#known-problems) |

The core reads a snap's name from the systemd unit that snapd runs it
in. The unit names come from snapd's source (`sandbox/cgroup`), and the
test `a_snap_is_known_by_the_unit_snapd_runs_it_in` checks them along
with names that only look like them.

## Moving over from another keyring

[switching.md](switching.md) has the steps for moving over. This section
records what was verified.

| Keyring | Version | Tested on | Items read | Switch and return |
|---|---|---|---|---|
| oo7 | 0.7.3 | Fedora 45 | 3 of 3 | Both tested |
| KWallet (`kwalletd6`) | Frameworks 6.13 | Debian 13 | 3 of 3 | Both tested, with `apiEnabled` |
| GNOME Keyring | 50.0 | Ubuntu 26.04 | 2 of 2 | Both tested |
| A second vaultd under another bus name | | Arch | 11 of 11 | See below |
| KeePassXC | | | | Not tested |

KWallet's other setting, for `ksecretd`, was not tested.

### Import with browser profiles

This test used a second vaultd as the old keyring, with its front end
running under another bus name. The importer talks to it over the bus
like any other keyring, but it refuses to read from vaultd's own front
end.

The old keyring held eleven items: the passwords of python-keyring, git
and gh, the keys of Chromium and Chrome, and the keys of three sandboxed
programs. Two browser profiles had been created while it was in use,
each with a cookie in the `v11` format.

The import ran into a new store while the old keyring was still running:

```sh
vaultctl import --from-secret-service --allow-known
```

- The old keyring asked its user once for all eleven items before it
  handed them to vaultctl. All eleven came over with their labels and
  attributes.
- Chromium and Chrome got a grant for their keys, and
  `/usr/lib/xdg-desktop-portal` got a grant for the three keys of
  sandboxed programs. Each grant names the package that owns the file.
- A second run added nothing.

Then the old keyring was stopped and vault-session started on the same
bus:

- Chromium and Chrome, started with their old profiles, sent the cookie
  they had been given under the old keyring. Neither showed a prompt.
- The audit log shows each browser reading its key through its grant.
- The audit log shows the portal (xdg-desktop-portal 1.22.1) reading the
  key of the sandboxed program it was asked for.

### Import from a keyring on a separate bus

This works as [switching.md](switching.md) describes. The old keyring
ran under `dbus-run-session`, while vault-session kept the name on the
session bus, and the import ran from outside:

```sh
vaultctl import --from-secret-service --bus ADDRESS
```

It read the same eleven items and added none.

### Which service file the bus uses

With dbus-daemon 1.16.4 and a file for `org.freedesktop.secrets` in both
the user's and the system's directory, the bus starts the program named
in the user's file. The bus step in [switching.md](switching.md) relies
on this.

According to its source, dbus-broker reads the same directories in the
same order, but dbus-broker was not tested for this.

## Not tested

| What | Why or what is known |
|---|---|
| Discord 1.0.172, 1Password 8.12.48 | They only use the keyring after sign-in to a real account |
| nm-applet 1.36.0 | |
| VS Code, Element, a mail client | |
| KDE's own programs against `vault-session --kwallet` | |
| `gh auth login` | Reading a token with `gh auth token` works |
| git-credential-vaultd against a real forge | |
| docker-credential-vaultd with a public registry, Podman or Skopeo | Docker was tested against a local registry |
| openSUSE | Nothing was installed there. Its package database format is read. See [Package databases](#package-databases) |
| Hyprland, niri and compositors other than sway and labwc | |
| Xfce and X11 desktops other than Plasma's | |
| A snap from the store, a classic snap | The one snap tested was made for the test |
| AppImages | Expected to prompt on every run. See [Known problems](#known-problems) |
| Import from KeePassXC | GNOME Keyring, oo7 and KWallet were each read |
| KWallet's `ksecretd` setting | |
| The lock screen after a real sleep | Fedora slept and woke with the store locked, but the virtual display did not come back |
| A completed sleep on Arch | The virtual machine's kernel refused to sleep. The store locks before the suspend starts |
| The overlay prompt on labwc, Hyprland, niri and KDE Plasma | Tested on sway only |
| The overlay prompt with a dead key, with Orca speaking, with a touch screen | |
| A sandboxed program through the portal on Fedora | Tested on Arch |
| dbus-broker's choice between the user's and the system's service file | Its source reads them in the same order as dbus-daemon |

## Known problems

- Where the prompt is a window, a window that opens after it, such as a
  browser starting up, takes the focus and with it the keyboard. Click
  the prompt before you type. This applies on GNOME, on X11 and whenever
  `VAULT_PROMPT_WINDOW` is set. On sway the prompt is an overlay and
  keeps the keyboard. On GNOME, only the shell's own prompter could do
  better.
- A prompt that opens under GNOME's overview has to be clicked. GNOME
  shows the overview right after a login, and a prompt that opens while
  the overview is up does not have the keyboard once you leave it. A
  prompt that opens on the desktop or in front of another window has the
  keyboard.
- Task bars show the prompt with a stand-in icon, because the prompt has
  no desktop file and no icon.
- Chromium and Chrome destroy cookies when the unlock prompt at start-up
  is cancelled. See [Chromium and Google
  Chrome](#chromium-and-google-chrome).
- `keyring.delete_password` in python-keyring fails on an entry stored
  by an earlier run. See [python-keyring](#python-keyring).
- libsecret in the Flatpak runtimes `org.freedesktop.Platform` 25.08 and
  `org.gnome.Platform` 49 does not use the Secret portal. See [Flatpak
  apps through the portal](#flatpak-apps-through-the-portal).
- AppImages prompt on every run. An AppImage runs from a FUSE mount that
  its own runtime serves, and the core does not trust a file served by
  the program it describes. This was not tested with a real AppImage; it
  follows from how the core classifies such a file, which a test covers.
- Programs that run on a shared interpreter prompt on every run. To the
  core, Python scripts and Electron apps that use the system's Electron
  are the interpreter, and the core trusts an interpreter only for the
  life of one process. Programs that ship their own binary are not
  affected.
