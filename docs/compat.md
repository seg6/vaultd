# Programs and vaultd

What unmodified programs do when vaultd is the Secret Service provider. Each
entry says what was run and what was seen. Nothing here is taken from a
program's documentation alone.

Everything below was run on Arch (CachyOS) against the release binaries, on
a session bus of its own (dbus 1.16.4) with a headless sway for the prompt.
Other distributions and desktops are stage F of the [plan](plan.md).

## What a program meets

- An item the program stored itself is unlocked for it, with no question,
  for as long as the program is the same program: the same package, the same
  Flatpak app, or the same file for a binary outside any package.
- Anybody else's item is found by a search, shown as locked, and in the
  default collection its label and attributes read as empty until access is
  given. `Unlock` returns a prompt. The prompt names the program, asks for
  the store password and offers how long the access lasts.
- A locked store shows every collection as locked. Unlocking a collection or
  an item opens the store with the same one prompt.
- Changing an item the program may not write (`CreateItem` with replace,
  `SetSecret`, setting a property) does not fail. The call waits while the
  user is asked and is answered once they have decided.
- Deleting a collection, moving an alias and renaming a collection are
  refused over the bus with `NotSupported`. They are done with
  `vaultctl collection`.

## Programs

### secret-tool (libsecret 0.21.8)

Works. `store`, `lookup`, `search` and `clear` over an encrypted session.

It is a tool anything can drive, so it holds no access from one run to the
next: every `lookup` of a stored item prompts, and the prompt offers "once"
and "while it runs" only. Cancelling the prompt makes it exit with status 1
at once. `search` lists locked items without their secrets and does not
prompt unless `--unlock` is given.

Test: `secret_tool_stores_and_reads`.

### python-keyring 25.7.0 (secretstorage 3.5.0)

Works, with prompts on every run.

Storing and reading in one process needs no prompt. Python is an interpreter,
so the access it gets lasts for that process and no longer: a later run that
reads the entry prompts, and one that overwrites it prompts with "wants to
change a secret" while the call waits.

`keyring.delete_password` on an entry stored by an earlier run fails with a
locked error and no prompt, because secretstorage checks the lock itself
before it asks to delete. Remove such an entry with `vaultctl item rm`.

Test: `python_keyring_stores_and_reads`.

### git-credential-libsecret (git 2.56.1)

Works with no prompt. `store`, `get` and storing again over an existing
entry, each in a process of its own. It is identified as the `git` package,
so what one run stored the next one reads.

Test: `git_credential_libsecret_stores_and_reads`.

### gh 2.106.0 (go-keyring)

Reading works. `gh auth token` found a token stored under gh's attributes by
another program, prompted once ("github-cli wants to read a secret") and
printed the token in the same run. With access given "until locked" the next
run did not prompt.

Not run: `gh auth login`, which only stores a token GitHub has accepted. A
token gh stores itself belongs to the `github-cli` package and is read back
without a prompt, like any creator's item.

go-keyring takes the first signal it receives after starting a prompt as the
prompt's result. vault-session therefore sends `Completed` before it tells
the client that the item's lock state changed (test
`another_programs_item_is_locked_until_the_user_agrees`).

### Chromium 158 and Google Chrome 158

Work, with one behaviour of theirs to know about.

Each creates its "Safe Storage" key in the vault on first start and reads it
on every later start without a prompt. Cookies are written in the `v11`
format, which is the one encrypted with that key, and are still sent after a
restart. Started with `--password-store=gnome-libsecret`; Chromium on sway
also picked the Secret Service without the flag.

With the store locked at start-up the browser waits (the window stays on
"Loading") while the unlock prompt is up. Answered, it carries on and the
cookies are intact.

**If that prompt is cancelled, the browser carries on without its key and
destroys what it cannot decrypt.** It falls back to a built-in key (`v10`).
In the run that measured this, a cookie for a page that was then visited was
not sent and was overwritten in the old format, and a cookie for a page that
was not visited was deleted from the profile. This is what Chromium does
when its key provider fails, whoever the provider is. vaultd cannot change
it. What it can do is not be locked when a browser starts, which is what
unlocking at login is for.

After a cancelled prompt the cool-down makes the browser's next request fail
at once, so a restart within that time ends the same way.

### A Flatpak app that may talk to the Secret Service

Works. `app.ilo.browser` (Flatpak 1.18.6, runtime `org.freedesktop.Platform`
25.08) has `--talk-name=org.freedesktop.secrets`. libsecret inside the
sandbox stored and read a password. The bus sees Flatpak's proxy, and the
core reads the app from the proxy's sandbox: the item belongs to
`flatpak app.ilo.browser`, and a second run read it without a prompt.

### A Flatpak app through the portal

Works. With vaultd set as the backend for the Secret portal,
xdg-desktop-portal 1.22.1 passed a sandboxed program's
`org.freedesktop.portal.Secret.RetrieveSecret` on to vault-session and the
program got 64 bytes, the same on every run. The key is an item that belongs
to `/usr/lib/xdg-desktop-portal`, labelled with the app's id, and the audit
log shows the portal reading it.

Setting needed, in `~/.config/xdg-desktop-portal/portals.conf`:

```ini
[preferred]
org.freedesktop.impl.portal.Secret=vaultd
```

and `dist/portal/vaultd.portal` installed in
`/usr/share/xdg-desktop-portal/portals`.

With the store locked the request waits behind one unlock prompt, however
many programs are waiting (test `the_portal_waits_while_the_store_is_locked`).
A program that calls the backend directly gets a key of its own and never the
one the portal holds (test
`a_sandboxed_programs_key_is_kept_for_the_portal`).

The client inside the sandbox was the `secret` example from this repository,
making the call libsecret makes. libsecret itself could not be used for
this. The builds in `org.freedesktop.Platform` 25.08 and in
`org.gnome.Platform` 49 (libsecret 0.21.8) do not go to the portal: a
program on either runtime that may not talk to `org.freedesktop.secrets`
gets `org.freedesktop.DBus.Error.ServiceUnknown` from
`secret_password_store_sync` and `secret_password_lookup_sync`, no request
reaches the portal, and `SECRET_BACKEND=file` is answered with `Backend
extension "file" ... not found`. On these runtimes an app that uses
libsecret needs the permission of the section above, whichever keyring is
installed. A program on the GNOME runtime that asks the portal itself got
its 64 bytes, the same on a second run (see "An install from the package"
below).

## Moving over from another keyring

### A keyring with real programs' items in it, and two browser profiles

Works. The keyring that was read held what the programs above had put
there: python-keyring's, git's and gh's passwords, the keys of Chromium and
Chrome, and the keys of three sandboxed programs, eleven items. Two browser
profiles had been made under it, each with a cookie in the `v11` format,
which is the one encrypted with the browser's key.

`vaultctl import --from-secret-service --allow-known` into a new store, with
that keyring still running:

- The keyring asked its own user once, for all eleven items, before it gave
  them to `vaultctl`. Answered, all eleven came over with their labels and
  attributes.
- Chromium and Chrome were given a permission for their keys, and
  `/usr/lib/xdg-desktop-portal` for the three keys of sandboxed programs,
  each as the package that owns the file.
- A second run added nothing.

Then the old keyring was stopped and vault-session started on the same bus.
Chromium and Chrome, started with their old profiles, sent the cookie they
had been given under the old keyring and showed no prompt. The audit log has
each browser reading its key through its permission, and the portal
(xdg-desktop-portal 1.22.1) reading the key of the sandboxed program it was
asked for.

The keyring that was read was a second vaultd whose front end ran under
another name, because no other keyring is installed on this machine: the
importer talks to it over the bus like to any other and refuses one that
is vaultd's own. Against GNOME Keyring, oo7 and KWallet themselves the
import has not been run.

### An old keyring read later, on a bus of its own

Works, as [switching.md](switching.md) describes it: the same old keyring
started under `dbus-run-session`, and `vaultctl import --from-secret-service
--bus ADDRESS` from outside, while vault-session kept the name on the
session's own bus. It read the same eleven items and added none.

### Which file the message bus goes by

With dbus-daemon 1.16.4 on a bus of its own, and a file for
`org.freedesktop.secrets` in both the user's and the system's directory,
the bus started the program named in the user's. That is what the guide's
step for the bus relies on. dbus-broker reads the same directories in the
same order according to its source; it was not run for this.

## Other distributions, kernels and desktops

Each section says what it was run on. What has not been run is listed
under "Not run".

### An install from the package (Arch family, in a virtual machine)

Everything that needs root was run in a virtual machine made from the
development machine itself: its kernel and its filesystem, shared
read-only, with a disk image laid over it for whatever is written, no
network, and the real home directories covered. That makes it CachyOS as
installed here (pacman 7.1.0, systemd 262.2, pam 1.7.3, ly 1.4.1, swayfx
0.6.1, swaylock 1.8.6, xdg-desktop-portal 1.22.1, Flatpak 1.18.6, QEMU
11.1.4), with a user made for the test. It was run on Linux 7.3.7 and
again on 6.18.66. Keys were pressed through the machine's keyboard and the
screen was read from screenshots.

**The package.** `pacman -U` puts in the files, sets `cap_ipc_lock` on
`/usr/bin/vaultd` and enables nothing, and `pacman -Qkk` finds none of
the 55 entries altered. `pacman -R` takes the files away and leaves
`~/.local/share/vaultd` as it was; after installing again the store opens
with everything in it. PAM lines that name the module while it is not
installed change nothing about a login.

**The README, followed as written.** `vaultctl doctor` named four problems
on the fresh install. After the three commands of "Installing" it named
none, and after the lines for PAM and the portal were added it had only
"ok" to say.

**Closed to other programs.** With the core started by its socket unit,
from another process of the same user: `gdb -p` is refused
(`ptrace: Operation not permitted`), `/proc/<pid>/mem`, `maps`, `environ`
and `fd` cannot be opened, and `process_vm_readv` fails with `EPERM`. The
same with `kernel.yama.ptrace_scope` set to 0, where a `sleep` of the same
user could be opened and attached to. With the capability taken off the
file the core does not start (`not started in secure-execution mode`), and
`doctor` reports both that and the missing capability.

**Logging in.** With the three lines in `/etc/pam.d/login`: a login on the
console opens the store about a second after the session is opened, with
nothing asked, and logging out locks it two seconds after the session
closes. With a login password that is not the store's, the login goes
through, the store stays locked and the failed attempt is in the log. A
login without a password (`agetty --autologin`) goes through and the
store is not touched. With the lines in `/etc/pam.d/ly` and the `auth`
line in `/etc/pam.d/swaylock`, as the guide says: logging in through ly
into sway opens the store the same way, and typing the password into
swaylock opens it again after it was locked. On this system both files
include `login`, so the lines in `/etc/pam.d/login` alone did the same for
ly and for swaylock. With the lines in `login` and in `ly` at once the
module runs twice for one login: the login went through and the log has
one unlock.

**Sleep.** `systemctl suspend` made logind announce the sleep, the front
end locked the store, and only then did systemd go on to suspend (11 ms
between the two lines in the log). The virtual machine's kernel then
refused to sleep, so a real sleep and wake-up has still not been seen.

**`passwd` and the recovery code.** With the `password` line in
`/etc/pam.d/passwd`, `passwd` run by the user changed the store's password
with the login's: the old one is refused and the new one opens it. A
password set by root leaves the store's as it was. `vaultctl unlock
--recovery` opened the store with the code `init` had printed, and
`vaultctl passwd --recovery` set a new password that then opened it.

**The prompt in a real session.** In the sway session that ly started, on
the machine's own display: the prompt comes up floating in the middle with
the keyboard in its password field, takes the password as typed and the
waiting program gets its secret. Escape dismisses it and the program is
told at once. The choice of how long is reached with Shift+Tab and set
with the space bar. With `WAYLAND_DISPLAY` taken out of the service
manager's environment the prompt came up through Xwayland instead, was
placed and focused the same and took the password.

**A standing permission and a package update.** A program made for the
test, installed from a package of its own, read an item that `secret-tool`
had stored: one prompt, naming it by its package. Allowed with "Always",
it was not asked again in the same session, after the core and the front
end were restarted, or after `pacman -U` replaced it with a second version
whose file differs.

**The portal.** A program in a Flatpak sandbox on `org.gnome.Platform` 49
that calls `org.freedesktop.portal.Secret.RetrieveSecret` got 64 bytes
through the installed xdg-desktop-portal and vault-session, the same on a
second run.

**A canary.** A secret stored and read in that session, a wrong password
and the right one: the journal of the machine has six lines from the core
about them and neither the secret nor either password anywhere, and the
files of the store hold neither in the clear. `SIGABRT` to the core left
no core file where a `sleep` of the same user left one.

What this found: `doctor` had been trying the service manager's process
and not the core's, because the socket names whoever made it; it now goes
by who answers. What it did not cover: any other distribution or login
manager, SELinux and AppArmor, and a sleep that happens.

### Fedora 45 (GNOME 51, GDM, oo7, SELinux)

A virtual machine from Fedora's cloud image (`Fedora-Cloud-Base-Generic-45-1.4`),
with network, SELinux enforcing as it comes, and GNOME, GDM, Orca and the
rest installed from Fedora's repositories: Linux 7.2.11, systemd 262,
dbus-broker 37, rpm 6.1.0, pam 1.7.2, glibc 2.44, libsecret 0.21.8.2,
GNOME Shell 51.1, GDM 51.1.1, oo7 0.7.3, Orca 51.2, xdg-desktop-portal
1.22.1, rust 1.100.

**The package.** `rpmbuild -ba dist/fedora/vaultd.spec` builds it there
from the source archive, with the spec's tests passing. Installed with
`dnf`: 32 files, `cap_ipc_lock=ep` on `/usr/bin/vaultd`, nothing enabled,
`rpm -V` finds nothing altered. `rpm -U` by itself refuses the package for
having no signature, which is rpm 6's default for any package.

**The whole test suite** was run there as an ordinary user with cargo
1.100: 215 passed, none failed. That cargo keeps what it builds in other
places than 1.99 does, which is what the first run of CI tripped over in
two test helpers.

**The README, followed as written** on a console login: `doctor` names
four problems before and none after.

**Closed to other programs.** With `ptrace_scope` 0, as Fedora has it:
`gdb -p`, `/proc/<pid>/mem` and `process_vm_readv` are refused against the
core from another process of the same user, where a `sleep` could be read
all three ways. Through everything below, the audit log has no denial
that names vaultd, its module or its helper.

**libsecret built with GnuTLS.** Fedora's is, and it writes its public key
with a zero byte in front whenever the top bit is set. vault-session
refused those as too long: 23 of 40 runs of `secret-tool store` went
through. With that fixed, 60 of 60. python-keyring and
`git-credential-libsecret` store and read; the latter is told apart as
belonging to a package, so the lookup in rpm's database works against an
installed Fedora.

**Logging in.** Console: the three lines at the end of `/etc/pam.d/login`.
A login opens the store, logging out locks it. GDM: its file is
`/usr/lib/pam.d/gdm-password`, which is not for editing; copied to
`/etc/pam.d/gdm-password` with the three lines at the end, a login
through GDM opens the store about half a second after the session
opens, and typing the password at GNOME's lock screen opens it again
after it was locked.

**`passwd`.** With the `password` line at the end of `/etc/pam.d/passwd`,
changing the login password changes the store's: the old one is refused
and the new one opens it. Fedora's stack has `pam_pwquality` and
`pam_unix` in a substack before it.

**Sleep.** `systemctl suspend` there is a real one (`PM: suspend entry
(deep)`): the store was locked 0.3 s before the kernel went down, and was
locked when the machine was woken ten seconds later. The machine's
display did not come back after the wake-up, which is the virtual
graphics card's doing, so the lock screen after a sleep was not typed
into; the lock screen without a sleep was.

**A standing permission and a package update.** A program from an rpm
made for the purpose, allowed with "until revoked" from a terminal, was
not asked again after the core restarted, nor after `dnf upgrade`
replaced it with a version whose file differs.

**Moving over from oo7.** Fedora 45's keyring is oo7: `oo7-daemon` has
`org.freedesktop.secrets` in a GNOME session, with `gnome-keyring-daemon`
started by PAM beside it, and the file that tells the bus whom to start
is still gnome-keyring's. With three items in it that `secret-tool`,
python-keyring and git's helper had stored, `vaultctl import
--from-secret-service` read all three (`Read 3 items in 1 collection from
oo7-daemon`). After the guide's steps for oo7, for the bus and for
gnome-keyring, `vault-session` had the name at once and again after
logging out and in through GDM, and `doctor` had nothing left to say
but the note about the portal. What the run found in the guide: its
first step ran `vaultctl init` before anything had started the core.

**Going back to oo7.** With one more item stored since the switch:
`vaultctl export --plain`, the guide's steps backwards, logging out and
in. `oo7-daemon` has the name again, does not have the new item, and has
it after the recipe at the end of [backup.md](backup.md) is run as
written.

**The prompt on GNOME.** It comes up in the middle of the screen in front
of a focused terminal, has the keyboard without a click, takes the
password as typed, and Escape dismisses it. GNOME's compositor draws no
title bars, and the toolkit's stand-in for one was a grey strip with
three boxes: the prompt now asks the compositor whether it frames
windows and, where it does not, is a window without a frame that rounds
its own corners. One case does not get the keyboard: a prompt that opens
while the overview is showing, as it is right after logging in, stays
without it when the overview is left, until it is clicked.

**Orca.** With Orca running, the prompt is in the accessibility tree as a
dialog named "Allow access to the vault" with every line of text, the
choices as radio buttons, the field as password text and the two
buttons. When it opened, Orca said "Vault password, password text" and
no more, since it reads what has the focus. The field now carries the
request as its description, and Orca says: "Vault password password
text. rigreader wants to read a secret. /usr/bin/rigreader. Rig test
item". Tab and Shift+Tab go through the buttons and the choices, each
read with its state. Characters typed into the field are not spoken.

**The portal.** With GNOME's `portals.conf` copied and its line for
secrets changed to `vaultd`, the desktop portal hands requests to
vault-session. A program outside a sandbox that asks is turned down
("the portal keeps keys for sandboxed programs, which have a name"),
which is all that was tried here: a Flatpak runtime was not installed in
this machine. The sandboxed case is under "An install from the package"
above.

### Debian 13 (its userland, on this machine's kernel)

The core's unit tests, built here, were run inside the `debian:trixie-slim`
image as an ordinary user with no network. 60 of 61 pass; the one that
does not expects the test to have a parent process other than PID 1, which
a container does not give it. Among those that pass, the lookup in the
system's own package database, which there is dpkg's: the shell,
`/usr/bin/dash`, belongs to `dash`. Packages that list a file under `/bin`
where that is a link into `/usr`, as Debian 12's do, are covered by the
test `dpkg_names_the_owning_package_under_either_name_of_a_merged_directory`.

The same binaries do not start on Debian 12: they need glibc 2.39. Packages
are built on the distribution they are for.

### Kernels from 6.9 to 6.12

Not run on such a kernel. The way the core goes there (no
`PIDFD_GET_INFO`) is forced in the test
`a_kernel_without_the_info_call_gives_the_same_answers`, which compares
it with the way it goes here for this process and a child, and for a
process that has exited.

### rpm

The lookup was run against a database that rpm 6.0.1 wrote for two
packages made for the purpose (`crates/vaultd/tests/fixtures/pkgdb`), and
against the same file with its headers cut short. Not run against the
database of an installed Fedora.

### Snap

Not run: snapd is not installed here. The names snapd gives its units are
taken from its source (`sandbox/cgroup`), and the test
`a_snap_is_known_by_the_unit_snapd_runs_it_in` goes through them and
through names that only look like them.

### X11

The prompt was shown on a bare X server (Xvfb 21.1.26, no window manager, no
Wayland): it comes up in the middle of the screen at its own size and looks
as it does on Wayland. Through Xwayland under sway it is placed and
focused like the Wayland one and takes the password as typed (see "An
install from the package" above). A session whose window manager is an
X11 one has not been tried.

## Not run

| Program | Why |
|---|---|
| Discord 1.0.172, 1Password 8.12.48 | Installed, but they only touch the keyring once signed in to a real account, and no real secret goes into the store before stage D. |
| nm-applet 1.36.0 | It would register as the secret agent of the NetworkManager that is running this machine. |
| VS Code, Element, a mail client | Not installed here. |
| A Snap app | snapd is not installed here. |
| Debian 13, Fedora, Ubuntu and openSUSE as installed systems; GNOME, KDE Plasma, a second wlroots compositor, an X11 desktop; GDM, SDDM and greetd | They need virtual machines, whose images and packages have to be downloaded, and root inside them. The one machine that was run is a copy of this system. |
| SELinux and AppArmor | Neither is active on this machine. |
| Import from GNOME Keyring, oo7, KWallet, KeePassXC | None of them is installed here. The importer was run against a second vaultd and against a stand-in keyring in the tests. |
| A real suspend and wake-up | The virtual machine's kernel refuses to sleep, and this machine has no vaultd installed. |
| Orca | Not installed here. |

## Known rough edges

- **The prompt can lose keyboard focus on sway.** A window that opens after
  the prompt (a browser starting up) takes focus from it. The prompt stays on
  top as a floating window but has to be clicked before typing. An ordinary
  Wayland window cannot take focus back; this needs layer-shell on wlroots
  and KDE, and the shell's own prompter on GNOME.
- **AppImages prompt on every run.** They run from a FUSE mount their own
  runtime serves, and what a program serves cannot vouch for itself. Not
  run here; it follows from how the core classifies such a file, which a
  test covers.
- **Programs that run on a shared interpreter prompt on every run.** Python
  scripts, and Electron apps that use the system Electron, are the
  interpreter to the core, and an interpreter is only trusted for the life of
  one process. Programs that ship their own binary are not affected.
