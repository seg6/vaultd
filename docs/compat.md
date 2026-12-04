# Compatibility

This page lists the programs, distributions and desktops vaultd was tested
with, and what to expect from each. Every result comes from running the
unmodified program against vaultd. Nothing is taken from a program's
documentation alone. Anything not listed under a heading here was not
tested. See [Not tested](#not-tested).

## General behaviour

Every program that uses the Secret Service sees the same rules.

- A program reads the items it stored without a prompt. This holds while
  it is the same program: the same package, the same Flatpak app, or the
  same file for a binary outside any package.
- An item stored by another program is found by a search and shown as
  locked. In the default collection its label and attributes read as
  empty until the user gives access. `Unlock` returns a prompt. The
  prompt names the program, asks for the store password and offers how
  long the grant lasts.
- A locked store shows every collection as locked. Unlocking a
  collection or an item opens the store with one prompt.
- Changing an item the program may not write does not fail. This covers
  `CreateItem` with replace, `SetSecret` and setting a property. The
  call waits while vaultd asks the user, and returns after the user
  decides.
- vault-session refuses three calls over the bus with `NotSupported`:
  deleting a collection, moving an alias and renaming a collection. Use
  `vaultctl collection` for these.

## Programs

The results in this section come from Arch (CachyOS) with dbus-daemon
1.16.4 and sway, unless a distribution is named.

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

### secret-tool

`store`, `lookup`, `search` and `clear` work over an encrypted session.

Any program can drive secret-tool, so vaultd keeps no grant for it from
one run to the next.

- Every `lookup` of a stored item prompts. The prompt offers "once" and
  "while it runs" only.
- Cancelling the prompt makes secret-tool exit with status 1 at once.
- `search` lists locked items without their secrets. It prompts only
  with `--unlock`.
- `clear` deletes only items the run may already use, so an item stored
  by an earlier run stays, with no prompt and no error. libsecret never
  asks to unlock before it deletes. Remove such an item with
  `vaultctl item rm`.

Test: `secret_tool_stores_and_reads`.

### python-keyring

Storing and reading in one process needs no prompt.

Python is an interpreter, so a grant lasts for that process only.

- A later run that reads the entry prompts.
- A later run that overwrites the entry prompts with "wants to change a
  secret". The call waits for the answer.
- `keyring.delete_password` on an entry stored by an earlier run fails
  with a locked error and no prompt. secretstorage checks the lock
  before it asks to delete. Remove such an entry with vaultctl:

```sh
vaultctl item rm
```

Test: `python_keyring_stores_and_reads`.

On Plasma, python-keyring picks KWallet's interface and not the Secret
Service. See [Debian 13](#debian-13).

### git-credential-libsecret

`store`, `get` and storing again over an existing entry work with no
prompt, each in a separate process. The core identifies the helper as
the `git` package, so one run reads what an earlier run stored.

Test: `git_credential_libsecret_stores_and_reads`.

### gh

`gh auth token` found a token that another program had stored under
gh's attributes. It prompted once ("github-cli wants to read a secret")
and printed the token in the same run. With the grant set to "until
locked", the next run did not prompt.

`gh auth login` was not tested. It only stores a token GitHub has
accepted. A token gh stores belongs to the `github-cli` package, and gh
reads it back without a prompt like any creator's item.

go-keyring takes the first signal it receives after starting a prompt as
the prompt's result. vault-session therefore sends `Completed` before it
tells the client that the item's lock state changed.

Test: `another_programs_item_is_locked_until_the_user_agrees`.

### Chromium and Google Chrome

Both browsers create their "Safe Storage" key in the store on first
start. They read it on every later start without a prompt. They write
cookies in the `v11` format, which is encrypted with that key, and still
send them after a restart.

Both were started with this flag:

```sh
chromium --password-store=gnome-libsecret
```

Chromium on sway also picked the Secret Service without the flag.

If the store is locked when the browser starts, the browser waits while
the unlock prompt is up. The window stays on "Loading". After you
answer, the browser carries on with its cookies intact.

**If you cancel that prompt, the browser carries on without its key and
destroys what it cannot decrypt.** It falls back to a built-in key
(`v10`). In the test:

- A cookie for a page that was then visited was not sent, and the
  browser overwrote it in the old format.
- A cookie for a page that was not visited was deleted from the profile.

Chromium does this whenever its key provider fails, with any keyring.
vaultd cannot change it. Unlock the store at login so that it is open
when a browser starts.

After a cancelled prompt, the cool-down makes the browser's next request
fail at once. A restart within that time ends the same way.

### Flatpak apps with access to the Secret Service

An app that has `--talk-name=org.freedesktop.secrets` works. Tested with
`app.ilo.browser` on Flatpak 1.18.6 and the runtime
`org.freedesktop.Platform` 25.08.

libsecret inside the sandbox stored and read a password. The bus sees
Flatpak's proxy, and the core reads the app from the proxy's sandbox.
The item belongs to `flatpak app.ilo.browser`. A second run read it
without a prompt.

### Flatpak apps through the portal

A sandboxed program that calls
`org.freedesktop.portal.Secret.RetrieveSecret` gets 64 bytes, the same
on every run. Tested with xdg-desktop-portal 1.22.1.

Set vaultd as the backend for the Secret portal in
`~/.config/xdg-desktop-portal/portals.conf`:

```ini
[preferred]
org.freedesktop.impl.portal.Secret=vaultd
```

Install `dist/portal/vaultd.portal` in
`/usr/share/xdg-desktop-portal/portals`.

What to expect:

- The key is an item that belongs to `/usr/lib/xdg-desktop-portal`,
  labelled with the app's id. The audit log shows the portal reading it.
- With the store locked, the request waits behind one unlock prompt,
  however many programs are waiting. Test:
  `the_portal_waits_while_the_store_is_locked`.
- A program that calls the backend directly gets a separate key and
  never the key the portal holds. Test:
  `a_sandboxed_programs_key_is_kept_for_the_portal`.
- The portal turns down a program outside a sandbox ("the portal
  only provides keys to sandboxed programs with an app ID").

The client in these tests was the `secret` example from this repository,
which makes the call libsecret makes. A program on `org.gnome.Platform`
49 that calls the portal directly also got its 64 bytes, the same on a
second run.

libsecret does not use the portal on these runtimes. The builds in
`org.freedesktop.Platform` 25.08 and `org.gnome.Platform` 49 (libsecret
0.21.8) behave like this for a program without access to
`org.freedesktop.secrets`:

- `secret_password_store_sync` and `secret_password_lookup_sync` fail
  with `org.freedesktop.DBus.Error.ServiceUnknown`.
- No request reaches the portal.
- `SECRET_BACKEND=file` is answered with `Backend extension "file" ...
  not found`.

On these runtimes an app that uses libsecret needs the
`--talk-name=org.freedesktop.secrets` permission, with any keyring.

### Programs that use KWallet's interface

Start the front end with `--kwallet` to serve these programs:

```sh
vault-session --kwallet
```

- python-keyring 25.7.0's KWallet backend sets, reads and deletes a
  password. A second process that reads the entry is asked. The backend
  opens a locked store.
- Chromium 158, started with `--password-store=kwallet6`, stores its key
  in the folder `Chromium Keys` without a prompt. A second start reads
  the same key.

No KDE program was tested against this interface, and it was not tested
in a Plasma session.

### OpenSSH against the core's agent

These go through the core's agent socket with OpenSSH 10.6:

- `ssh-add -l`
- `ssh-add` of an Ed25519 key, with and without a passphrase
- `ssh` into an `sshd`
- `ssh-keygen -Y sign` and `ssh-keygen -Y verify`

The agent refuses an RSA key offered with `ssh-add`. With the store
locked, the agent asks for the store to be opened and then answers.

git 2.56.1 signed two commits with a key made in the store. The first
was allowed from a terminal. The second needed no prompt. `git log
--show-signature` reported both as good.

Tests: `crates/vaultd/tests/agent.rs`.

### git-credential-vaultd

Tested with git 2.56.1 against a local web server that asks for a
password:

1. git asks for the password once and the helper stores it.
2. Later runs read it back with no prompt.
3. When the server refuses the password, the helper erases it and keeps
   the new one in its place.

Another program that asks the core for the item is told it needs
consent. The helper was not tested against a real forge.

Tests: `crates/git-credential-vaultd/tests/git.rs`.

## Distributions and desktops

All four distributions were tested in QEMU virtual machines with a
package built for that distribution.

| Distribution | Kernel | Desktop | Login manager | Existing keyring | Security module | Result |
|---|---|---|---|---|---|---|
| Arch (CachyOS) | 7.3.7, 6.18.66 | sway (swayfx 0.6.1) | console, ly 1.4.1 | none | none | Works |
| Fedora 45 | 7.2.11 | GNOME 51.1 | console, GDM 51.1.1 | oo7 0.7.3 | SELinux, enforcing | Works |
| Debian 13.8 | 6.12.118 | KDE Plasma 6.3.6, Wayland and X11 | console, SDDM 0.21 | KWallet (`kwalletd6`, Frameworks 6.13) | AppArmor | Works |
| Ubuntu 26.04.1 | 7.0.0-43 | labwc 0.9.3 | console, greetd 0.10.3 | GNOME Keyring 50.0 | AppArmor | Works |

Debian 12 is not supported by these binaries. They need glibc 2.39.
Packages are built on the distribution they are for.

Results common to all four:

- The package installs the files, sets `cap_ipc_lock` on
  `/usr/bin/vaultd` and enables nothing. The package manager's check
  finds no file altered.
- Removing the package leaves the store's files as they were. Removal
  was not tested on Ubuntu.
- A console login with the PAM lines in `/etc/pam.d/login` opens the
  store, and logging out locks it. The lines are in
  `/usr/share/vaultd/vaultd.example`.
- Another process of the same user cannot read the core's memory, also
  with `kernel.yama.ptrace_scope` set to 0. `gdb -p`, `/proc/<pid>/mem`
  and `process_vm_readv` are refused, where the same three can read a
  `sleep` of the same user.
- With the `password` line in `/etc/pam.d/passwd`, changing the login
  password with `passwd` changes the store password.

### Arch

Tested on CachyOS with pacman 7.1.0, systemd 262.2, pam 1.7.3, ly 1.4.1,
swayfx 0.6.1, swaylock 1.8.6, xdg-desktop-portal 1.22.1 and Flatpak
1.18.6, in QEMU 11.1.4, on Linux 7.3.7 and on 6.18.66.

Package:

- `pacman -U` installs the files and sets the capability. `pacman -Qkk`
  finds none of the 55 entries altered.
- `pacman -R` removes the files and leaves `~/.local/share/vaultd` as it
  was. After installing again the store opens with everything in it.
- PAM lines that name the module while it is not installed change
  nothing about a login.

Install check:

- On a fresh install `vaultctl doctor` names four problems.
- After the three commands under "Turn it on" in the
  [README](../README.md) it names none.
- After the lines for PAM and the portal are added it reports only "ok".

Memory protection, with the core started by its socket unit:

- `gdb -p` from another process of the same user is refused (`ptrace:
  Operation not permitted`).
- `/proc/<pid>/mem`, `maps`, `environ` and `fd` cannot be opened.
- `process_vm_readv` fails with `EPERM`.
- The same holds with `kernel.yama.ptrace_scope` set to 0, where a
  `sleep` of the same user can be opened and attached to.
- Without the capability on the file the core does not start (`not
  started in secure-execution mode`). `vaultctl doctor` reports both
  that and the missing capability.

Login:

- With the three lines in `/etc/pam.d/login`, a console login opens the
  store about a second after the session opens, with no prompt. Logging
  out locks it two seconds after the session closes.
- With a login password that differs from the store password, the login
  goes through, the store stays locked and the failed attempt is in the
  log.
- A login without a password (`agetty --autologin`) goes through and
  does not touch the store.
- With the lines in `/etc/pam.d/ly` and the `auth` line in
  `/etc/pam.d/swaylock`, a login through ly into sway opens the store
  the same way. Typing the password into swaylock opens it again after
  it was locked.
- On CachyOS both files include `login`, so the lines in
  `/etc/pam.d/login` alone do the same for ly and swaylock.
- With the lines in both `login` and `ly`, the module runs twice for one
  login. The login goes through and the log has one unlock.

`passwd` and the recovery code:

- `passwd` run by the user changes the store password with the login
  password. The old one is refused and the new one opens the store.
- A password set by root leaves the store password as it was.
- `vaultctl unlock --recovery` opens the store with the code that
  `vaultctl init` printed.
- `vaultctl passwd --recovery` sets a new password, which then opens the
  store.

Sleep: on `systemctl suspend`, logind announces the sleep, the front end
locks the store, and systemd then goes on to suspend. The two log lines
are 11 ms apart. The virtual machine's kernel refused to sleep, so a
completed sleep and wake-up was not tested on Arch.

Grants and package updates: a test program installed from a separate
package read an item that secret-tool had stored. vaultd showed one
prompt and named the program by its package. Allowed with "Always", the
program was not asked again in these cases:

- later in the same session
- after the core and the front end restarted
- after `pacman -U` replaced it with a second version with a different
  file

Portal: a program in a Flatpak sandbox on `org.gnome.Platform` 49 that
calls `org.freedesktop.portal.Secret.RetrieveSecret` got 64 bytes
through the installed xdg-desktop-portal and vault-session, the same on
a second run.

Logs and core dumps, after storing and reading a secret and entering a
wrong and a right password:

- The journal has six lines from the core about them. It has neither the
  secret nor either password.
- The store's files hold neither in the clear.
- `SIGABRT` to the core leaves no core file, where a `sleep` of the same
  user leaves one.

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

- The package builds from the source archive and the spec's tests pass.
- Installed with `dnf`, it has 32 files and `cap_ipc_lock=ep` on
  `/usr/bin/vaultd`. Nothing is enabled. `rpm -V` finds nothing altered.
- `rpm -U` alone refuses the package because it has no signature. That
  is rpm 6's default for any package.
- `dnf remove` removes the files and leaves the store's files as they
  were, byte for byte.

Test suite: 215 tests passed and none failed, run as an ordinary user
with cargo 1.100.

Install check: on a console login, `vaultctl doctor` names four problems
before the README's install steps and none after.

Memory protection: Fedora sets `ptrace_scope` to 0. `gdb -p`,
`/proc/<pid>/mem` and `process_vm_readv` are refused against the core
from another process of the same user. All three can read a `sleep`.

SELinux: the SELinux audit log has no denial that names vaultd, its PAM
module or its helper, across every test in this section.

Programs:

- Fedora builds libsecret with GnuTLS, which writes its public key with
  a zero byte in front whenever the top bit is set. vault-session
  accepts these keys. `secret-tool store` succeeded 60 times of 60.
- python-keyring and `git-credential-libsecret` store and read.
- The core identifies `git-credential-libsecret` as part of a package,
  so the lookup in rpm's database works on an installed Fedora.

Login:

- Console: with the three lines at the end of `/etc/pam.d/login`, a
  login opens the store and logging out locks it.
- GDM: its file is `/usr/lib/pam.d/gdm-password`, which a package
  update overwrites. Copy it to `/etc/pam.d/gdm-password` and add the
  three lines at the end. A login through GDM then opens the store about
  half a second after the session opens.
- GNOME's lock screen: typing the password opens the store again after
  it was locked.

`passwd`: with the `password` line at the end of `/etc/pam.d/passwd`,
changing the login password changes the store password. The old one is
refused and the new one opens the store. Fedora's stack has
`pam_pwquality` and `pam_unix` in a substack before the line.

Sleep: `systemctl suspend` performs a real suspend (`PM: suspend entry
(deep)`). The front end locked the store 0.3 s before the kernel went
down. The store was locked when the machine woke ten seconds later. The
lock screen after a sleep was not tested, because the virtual graphics
card did not bring the display back. The lock screen without a sleep
was tested.

Grants and package updates: a test program from an rpm, allowed with
"until revoked" from a terminal, was not asked again after the core
restarted or after `dnf upgrade` replaced it with a version with a
different file.

Moving over from oo7:

- In a GNOME session `oo7-daemon` owns `org.freedesktop.secrets`. PAM
  starts `gnome-keyring-daemon` beside it. The bus service file for the
  name is still gnome-keyring's.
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

Prompt on GNOME:

- The prompt comes up in the middle of the screen in front of a focused
  terminal. It has the keyboard without a click and takes the password
  as typed. Escape dismisses it.
- The prompt is a window without a frame, with a drawn edge and round
  corners. This is the same on every desktop.
- A prompt that opens while the overview is showing does not get the
  keyboard when you leave the overview. Click it. GNOME shows the
  overview right after a login.

Orca:

- The prompt is in the accessibility tree as a dialog named "Allow
  access to the vault". The tree has every line of text, the choices as
  radio buttons, the field as password text and the two buttons.
- The password field carries the request as its description. When the
  prompt opens, Orca says: "Vault password password text. rigreader
  wants to read a secret. /usr/bin/rigreader. Rig test item".
- Tab and Shift+Tab go through the buttons and the choices. Orca reads
  each with its state.
- Orca does not speak characters typed into the field.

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

- Link `dist/debian` as `debian` first. Debian's Rust is too old. The
  build used Rust 1.100 from rustup. The tests the build runs pass.
- Installed with `apt-get install ./vaultd_0.1.0-1_amd64.deb`, it has 55
  files. The package's script sets `cap_ipc_lock=ep`. Nothing is
  enabled. `dpkg --verify` finds nothing altered.
- The package depends on `libc6 (>= 2.39)`, `libgcc-s1`, `libpam0g`,
  `libcap2-bin` and `dbus-user-session`.
- `apt-get remove` and `purge` remove the files and leave the store's
  files as they were, byte for byte.

Install check: on a console login, `vaultctl doctor` names four problems
before the README's install steps and none after.

Kernel: Debian 13's kernel has no `PIDFD_GET_INFO`. Every result in this
section uses the core's path for kernels from 6.9 to 6.12.

Memory protection: Debian sets `ptrace_scope` to 0. `gdb -p`,
`/proc/<pid>/mem` and `process_vm_readv` are refused against the core.
All three can read a `sleep` of the same user.

AppArmor: the kernel log has no AppArmor denial that names vaultd.

Programs:

- `secret-tool store` succeeded 40 times of 40.
- python-keyring stores and reads.
- The core identifies a test program from a `.deb` as part of its
  package, so the lookup in dpkg's database works on an installed
  Debian.

Grants and package updates: that program, allowed with "until revoked"
from a terminal, was not asked again after the core restarted or after
`dpkg -i` replaced it with a version with a different file.

Login. Debian's PAM files are made of `@include common-...` lines.

- Console: with the three lines at the end of `/etc/pam.d/login`, a
  login opens the store. Logging out locks it 0.3 s after the session
  closes.
- SDDM: in `/etc/pam.d/sddm`, put the `auth` and `session` lines after
  the `pam_kwallet5.so` lines of the same kind, and the `password` line
  at the end. A login through SDDM into Plasma opens the store within
  the same second.
- Plasma's lock screen asks PAM for a service named `kde`. Debian has no
  file of that name, and PAM falls back to `other`. Create
  `/etc/pam.d/kde` with the four includes of `other` and the `auth` line
  after the first. Typing the password at the lock screen then opens the
  store again.

`passwd`: `/etc/pam.d/passwd` is one line, `@include common-password`.
With the `password` line after it, changing the login password changes
the store password.

Moving over from KWallet:

- In a Plasma session `kwalletd6 --pam-login` owns
  `org.freedesktop.secrets`.
- `vaultctl import --from-secret-service` read three items, two stored
  by secret-tool and one by python-keyring (`Read 3 items in 1
  collection from kwalletd6`).
- python-keyring picks KWallet's interface on Plasma and not the Secret
  Service. KWallet shows such an entry as an item named after its folder
  and key (`rigpy/deb`) with no attributes. The import brings it over in
  that form.
- After `apiEnabled false` and the service file for the bus,
  vault-session cannot take the name in the running session. It reports
  the owner: `another program provides org.freedesktop.secrets
  (/usr/bin/kwalletd6, pid 1133). Stop it and run this again.`
- After logging out and in through SDDM, vault-session has the name.
  `kwalletd6` runs beside it without the name. `vaultctl doctor` reports
  only the note about the portal.
- Programs that use KWallet's interface stay with KWallet. An entry
  python-keyring stored after the switch was in KWallet and not in
  vaultd. `vault-session --kwallet` was not tested on Plasma.

Going back to KWallet, with one more item stored after the switch:

1. `vaultctl export --plain`.
2. The steps in [switching.md](switching.md) backwards, with `apiEnabled
   true`.
3. Log out and in. `kwalletd6` has the name again with its three items.
4. Run the recipe in [backup.md](backup.md#put-a-plain-export-into-another-keyring). `kwalletd6` then
   has the new item.

The recipe stops at the item without attributes with secret-tool's
refusal, as [backup.md](backup.md) describes. That item had never left
KWallet.

Prompt on Plasma:

- On Wayland the prompt comes up in the middle of the screen in front of
  a focused Konsole, without a frame and with round corners. It has the
  keyboard without a click and takes the password as typed.
- In Plasma's X11 session (`kwin_x11`) it behaves the same and has
  square corners. An X11 window is only see-through when a compositor is
  running, and the prompt does not rely on one.
- The task bar shows the prompt with a stand-in icon.

Containers and Debian 12:

- In the `debian:trixie-slim` container image, 60 of the core's 61 unit
  tests pass. The remaining test expects a parent process other than
  PID 1, which a container does not provide.
- Debian 12's packages list files under `/bin`, which is a link into
  `/usr`. The test
  `dpkg_names_the_owning_package_under_either_name_of_a_merged_directory`
  covers this.
- The binaries built on Debian 13 do not start on Debian 12. They need
  glibc 2.39.

### Ubuntu 26.04

Tested on `resolute-server-cloudimg-amd64` with AppArmor enabled and
these versions from Ubuntu's repositories: Ubuntu 26.04.1, Linux
7.0.0-43, systemd 259.9, dbus-daemon 1.16.2, glibc 2.43, snapd 2.77.1,
gnome-keyring 50.0, libsecret 0.21.7, greetd 0.10.3, labwc 0.9.3, foot
1.25.

Package: Ubuntu's default `cargo` is 1.93. The prompt's toolkit needs
1.95 and one of its dependencies needs 1.96, so the build stops and
reports it. Ubuntu also ships `cargo-1.97` and `rustc-1.97`. Build with
those:

```sh
PATH=/usr/lib/rust-1.97/bin:$PATH dpkg-buildpackage -us -uc -b
```

- The package builds from Ubuntu's packages alone.
- Installed with `apt-get install`, it has 55 files and the capability
  set. Nothing is enabled. `dpkg --verify` finds nothing altered.
- The package depends on `libc6 (>= 2.43)`.

Test suite: 216 tests passed and none failed, run as an ordinary user
with cargo 1.97.

Linked binaries: `/usr/bin/sleep` on Ubuntu is a link to Ubuntu's build
of the Rust coreutils. The core names the file a process runs, which is
the link's target. `vaultctl grant add --exe` follows a link to the same
file.

Memory protection: Ubuntu sets `ptrace_scope` to 1, which stops any
process from reading another that is not its child. With it set to 0,
`gdb -p`, `/proc/<pid>/mem` and `process_vm_readv` are still refused
against the core. All three can read a `sleep`.

AppArmor: the kernel log's AppArmor denials name `who` and `fusermount3`
and nothing of vaultd's.

Moving over from GNOME Keyring:

- The test put `pam_gnome_keyring.so` in the console login's PAM file
  the way GDM's file has it. After a login, `gnome-keyring-daemon` 50
  owns `org.freedesktop.secrets` with its login keyring open.
- `vaultctl import --from-secret-service` read two items, one stored by
  secret-tool and one by python-keyring (`Read 2 items in 1 collection
  from gnome-keyring-daemon`).
- After the steps in [switching.md](switching.md) for GNOME Keyring and
  for the bus, vault-session had the name at once. `vaultctl doctor`
  went from seven problems to none.
- At the next login `pam_gnome_keyring.so` starts a daemon again, as
  [switching.md](switching.md) says. That daemon never had the name and
  was gone within two minutes.

Going back to GNOME Keyring, with one more item stored after the switch
and one item stored by a snap:

1. `vaultctl export --plain`.
2. The steps in [switching.md](switching.md) backwards.
3. Log out and in. `gnome-keyring-daemon` has the name again with its
   two items.
4. Run the recipe in [backup.md](backup.md#put-a-plain-export-into-another-keyring) as written.
   `gnome-keyring-daemon` then has the other two items.

Login:

- Console: with the three lines at the end of `/etc/pam.d/login`, a
  login opens the store and logging out locks it.
- greetd: its PAM file is `@include login` and two lines for other
  keyrings, so the lines in `login` cover it. A login through greetd
  into labwc opened the store in the same second.

`passwd`: `/etc/pam.d/passwd` is `@include common-password`. With the
`password` line after it, changing the login password changes the store
password.

Snap: tested with a strictly confined test snap on the `core26` base,
with the `password-manager-service` interface connected. It held the
Secret Service client from this repository's examples.

- snapd runs the app in `snap.rigsnap.rigsnap-<uuid>.scope`. The core
  identifies it from that name as `/snap/rigsnap/x1/bin/rigsnap
  (sandboxed app rigsnap)`.
- The snap stored an item and read it back from another process without
  a prompt.
- For an item secret-tool had stored, the snap had to ask. Allowed with
  "until revoked" from a terminal, it was not asked again.
- `vaultctl grant list` shows both grants under `snap rigsnap`.

Prompt on labwc, in the session greetd started, with labwc having told
the service manager where its display is:

- The prompt comes up in the middle of the screen in front of a focused
  foot, without a frame and with round corners. It has the keyboard
  without a click and takes the password as typed.
- Asked by the snap, the prompt says "Sandboxed app rigsnap" and that
  the sandbox's name is the sandbox's word for itself.
- The machine had DejaVu as its only font. The title and the line of
  facts under the path break where they read well.

## The prompt

The prompt has two forms. Where the compositor has the layer-shell
protocol, the prompt is an overlay that keeps the keyboard. Elsewhere it
is a window. To get the window everywhere, pass `--window` to
vault-prompt or set `VAULT_PROMPT_WINDOW` in the core's environment.

| Desktop | Form tested | Result |
|---|---|---|
| sway (swayfx 0.6.1, sway 1.12) | overlay | Works |
| sway (swayfx 0.6.1) | window, Wayland and Xwayland | Works. A later window can take the keyboard |
| labwc 0.9.3 | window | Works. Overlay not tested |
| KDE Plasma 6.3.6, Wayland | window | Works. Overlay not tested |
| KDE Plasma 6.3.6, X11 | window | Works, square corners |
| GNOME 51.1 | window | Works. A prompt under the overview needs a click |
| Bare X server (Xvfb 21.1.26) | window | Works |

Every window result predates the overlay. On GNOME and X11 the prompt
is still a window, and it was not tested again there. labwc and Plasma
on Wayland have the layer-shell protocol, and the overlay was not tested
on them.

### Window on sway

Tested in the sway session that ly started on Arch.

- The prompt comes up floating in the middle of the screen with the
  keyboard in its password field. It takes the password as typed and the
  waiting program gets its secret.
- Escape dismisses the prompt and the program is told at once.
- Shift+Tab reaches the choice of how long the grant lasts, and the
  space bar sets it.
- With `WAYLAND_DISPLAY` removed from the service manager's environment,
  the prompt comes up through Xwayland. It is placed and focused the
  same way and takes the password.

### Overlay on sway

Tested on swayfx 0.6.1 (sway 1.12) without a screen, with keys from
`wtype`, a pointer from the virtual-pointer protocol and `wl-copy` for
the clipboard. Most of this is covered by tests that start a separate
sway: `crates/vault-prompt/tests/overlay.rs` and `overlay_core.rs`.

- A window that opens after the prompt does not get what is typed. The
  password still reaches the prompt. With `vault-prompt --window` the
  same steps send the keys to the new window. See [Known
  problems](#known-problems).
- These inputs work: letters outside ASCII, Ctrl+U, Enter, Tab and
  Shift+Tab between the controls, space on a button, Escape, a click on
  a button, and Ctrl+V and Shift+Insert from the clipboard.
- The real core starts the prompt, gets its answer through it and
  unlocks.
- The core removes a prompt nobody answers when its time is up.
- After an answer, after a timeout and after the prompt's process is
  killed, the next window has the keyboard again.
- At 1.5 and at 2 times scale the prompt is as sharp as at 1.
- With llvmpipe the prompt draws and answers the same.
- Over AT-SPI the overlay has the same tree as the window: a dialog with
  its name, the labels, the choices as radio buttons, the password field
  focused and the two buttons.
- With EGL unusable, or on an output too small to hold the prompt, the
  prompt gives up the overlay before anything is shown. The window comes
  up in its place, and a line on standard error says why.

Not tested with the overlay: labwc, Hyprland, niri and KDE Plasma, which
have the same protocol. Also not tested: a dead key (`wtype` types
finished characters), Orca speaking, and a touch screen.

### X11

- On a bare X server (Xvfb 21.1.26, no window manager, no Wayland) the
  prompt comes up in the middle of the screen at its natural size. It
  looks as it does on Wayland.
- Through Xwayland under sway the prompt is placed and focused like the
  Wayland one and takes the password as typed.
- With an X11 window manager, the prompt was tested in Plasma's X11
  session on Debian 13. See [Debian 13](#debian-13).

## Kernels

The core has a separate path for kernels from 6.9 to 6.12, which have no
`PIDFD_GET_INFO`.

| Kernel | Tested on |
|---|---|
| 6.12.118 | Debian 13 |
| 6.18.66 | Arch |
| 7.0.0-43 | Ubuntu 26.04 |
| 7.2.11 | Fedora 45 |
| 7.3.7 | Arch |

The test `a_kernel_without_the_info_call_gives_the_same_answers` forces
the older path on newer kernels. It compares both paths for the test's
process, for a child, and for a process that has exited.

## Package databases

The core looks up which package owns a program's file.

| Database | Tested against |
|---|---|
| pacman | Installed CachyOS, pacman 7.1.0 |
| dpkg | Installed Debian 13. Debian 12's merged `/bin` in a test |
| rpm, SQLite | Installed Fedora 45 (rpm 6.1). A database rpm 6.0.1 wrote for two test packages (`crates/vaultd/tests/fixtures/pkgdb`). The same file with its headers cut short |
| rpm, `ndb` | Databases written by rpm 6.0.1. Not an installed openSUSE |

openSUSE's rpm keeps the `ndb` database in place of SQLite. The `ndb`
tests read:

- five test packages, one with more than a thousand files and one
  installed and removed again
- three packages of about 18,000 files each. All 54,294 paths came out
  as `rpm -ql` has them.

## Sandboxes

| Sandbox | Tested with | Result |
|---|---|---|
| Flatpak, Secret Service access | Flatpak 1.18.6, `org.freedesktop.Platform` 25.08 | The core knows the app by its Flatpak id |
| Flatpak, portal | xdg-desktop-portal 1.22.1, `org.gnome.Platform` 49 | The app gets the same 64 bytes on every run |
| Snap, strict | snapd 2.77.1, `core26`, Ubuntu 26.04 | The core knows the app by its snap |
| Snap from the store, classic snap | | Not tested |
| AppImage | | Not tested. See [Known problems](#known-problems) |

The core reads a snap's name from the unit snapd runs it in. The unit
names come from snapd's source (`sandbox/cgroup`). The test
`a_snap_is_known_by_the_unit_snapd_runs_it_in` goes through them and
through names that only look like them.

## Moving over from another keyring

[switching.md](switching.md) has the steps. This section lists what was
verified.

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
under another name. The importer talks to it over the bus like any other
keyring. The importer refuses to read from vaultd's own front end.

The old keyring held eleven items: the passwords of python-keyring, git
and gh, the keys of Chromium and Chrome, and the keys of three sandboxed
programs. Two browser profiles had been made under it, each with a
cookie in the `v11` format.

The import ran into a new store with the old keyring still running:

```sh
vaultctl import --from-secret-service --allow-known
```

- The old keyring asked its user once for all eleven items before it
  gave them to vaultctl. All eleven came over with their labels and
  attributes.
- Chromium and Chrome got a grant for their keys.
  `/usr/lib/xdg-desktop-portal` got a grant for the three keys of
  sandboxed programs. Each grant names the package that owns the file.
- A second run added nothing.

After the old keyring stopped and vault-session started on the same bus:

- Chromium and Chrome, started with their old profiles, sent the cookie
  they had been given under the old keyring. Neither showed a prompt.
- The audit log has each browser reading its key through its grant.
- The audit log has the portal (xdg-desktop-portal 1.22.1) reading the
  key of the sandboxed program it was asked for.

### Import from a keyring on a separate bus

This works as [switching.md](switching.md) describes. The old keyring
ran under `dbus-run-session` while vault-session kept the name on the
session bus. The import ran from outside:

```sh
vaultctl import --from-secret-service --bus ADDRESS
```

It read the same eleven items and added none.

### Which service file the bus uses

With dbus-daemon 1.16.4 and a file for `org.freedesktop.secrets` in both
the user's and the system's directory, the bus starts the program named
in the user's file. The bus step in [switching.md](switching.md) relies
on this.

dbus-broker reads the same directories in the same order according to
its source. dbus-broker was not tested for this.

## Not tested

| What | Why or what is known |
|---|---|
| Discord 1.0.172, 1Password 8.12.48 | They only use the keyring after sign-in to a real account |
| nm-applet 1.36.0 | |
| VS Code, Element, a mail client | |
| KDE's own programs against `vault-session --kwallet` | |
| `gh auth login` | Reading a token with `gh auth token` works |
| git-credential-vaultd against a real forge | |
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

- Where the prompt is a window, a later window can take the keyboard. A
  window that opens after the prompt, such as a browser starting up,
  gets the focus. Click the prompt before typing. This applies on
  GNOME, on X11 and with `VAULT_PROMPT_WINDOW` set. On sway the prompt
  is an overlay and keeps the keyboard. On GNOME only the shell's
  prompter could do better.
- A prompt that opens under GNOME's overview has to be clicked. GNOME
  shows the overview right after a login. A prompt that opens while it
  is up does not have the keyboard after you leave the overview. A
  prompt that opens on the desktop or in front of another window has
  the keyboard.
- Task bars show the prompt with a stand-in icon. The prompt has no
  desktop file and no icon.
- Chromium and Chrome destroy cookies when the unlock prompt at start-up
  is cancelled. See [Chromium and Google
  Chrome](#chromium-and-google-chrome).
- `keyring.delete_password` in python-keyring fails on an entry stored
  by an earlier run. See [python-keyring](#python-keyring).
- libsecret in the Flatpak runtimes `org.freedesktop.Platform` 25.08 and
  `org.gnome.Platform` 49 does not use the Secret portal. See [Flatpak
  apps through the portal](#flatpak-apps-through-the-portal).
- AppImages prompt on every run. They run from a FUSE mount that the
  AppImage's runtime serves, and the core does not trust a file served
  by the program it describes. This was not tested with an AppImage. It
  follows from how the core classifies such a file, which a test covers.
- Programs that run on a shared interpreter prompt on every run. To the
  core, Python scripts and Electron apps that use the system Electron
  are the interpreter, and the core trusts an interpreter only for the
  life of one process. Programs that ship a binary are not affected.
