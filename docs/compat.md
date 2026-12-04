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

### OpenSSH 10.6 against the core's agent

`ssh-add -l`, `ssh-add` of an Ed25519 key with and without a passphrase,
`ssh` into an `sshd` started for the test, and `ssh-keygen -Y sign` and
`verify` all go through the core's agent socket (tests in
`crates/vaultd/tests/agent.rs`). git 2.56.1 signed two commits with a key
made in the store, the first after being allowed from a terminal and the
second without a question, and `git log --show-signature` called both
good. An RSA key offered with `ssh-add` is refused. A locked store asks
to be opened and then answers.

### git-credential-vaultd (git 2.56.1)

git against a web server of the test's own that wants a password
(`crates/git-credential-vaultd/tests/git.rs`): asked once, stored, read
back with nobody asked, erased when the server refuses it, and the new
one kept in its place. Another program that asks the core for the item is
told it needs consent. Not run against a real forge.

### Programs that speak to KWallet (`vault-session --kwallet`)

python-keyring 25.7.0's KWallet backend sets, reads and deletes a
password, is asked through a second process, and opens a locked store.
Chromium 158, started with `--password-store=kwallet6`, stores its key in
the folder `Chromium Keys` without a prompt and starts a second time with
the same one. No program of KDE's own was run: none is installed here,
and the machines that had Plasma are gone.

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
having no signature, which is rpm 6's default for any package. `dnf
remove` takes the files away and leaves the store's as they were, byte
for byte.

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
three boxes: the prompt is now a window without a frame on every
desktop, with its own edge and round corners. One case does not get the keyboard: a prompt that opens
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

### Debian 13 (KDE Plasma 6.3, SDDM, KWallet, AppArmor)

A virtual machine from Debian's cloud image (`debian-13-generic-amd64`),
with network, AppArmor enabled as it comes, and KDE Plasma and SDDM from
Debian's repositories: Debian 13.8, Linux 6.12.118, dbus-daemon 1.16.2,
glibc 2.41, Plasma 6.3.6 with KWin on Wayland and on X11, KDE Frameworks
6.13 (`kwalletd6`), SDDM 0.21.

**The package.** `dpkg-buildpackage -us -uc -b` builds it there, with
`dist/debian` linked as `debian` and Rust 1.100 from rustup, Debian's own
being too old; the tests the build runs pass. Installed with `apt-get
install ./vaultd_0.1.0-1_amd64.deb`: 55 files, `cap_ipc_lock=ep` set by the
package's script, nothing enabled, `dpkg --verify` finds nothing altered.
It asks for `libc6 (>= 2.39)`, `libgcc-s1`, `libpam0g`, `libcap2-bin` and
`dbus-user-session`. `apt-get remove` and `purge` take the files away and
leave the store's as they were, byte for byte.

**The README, followed as written** on a console login: `doctor` names
four problems before and none after.

**A kernel without `PIDFD_GET_INFO`.** Debian 13's is one. Everything in
this section went the way the core goes on kernels from 6.9 to 6.12.

**Closed to other programs.** With `ptrace_scope` 0, as Debian has it:
`gdb -p`, `/proc/<pid>/mem` and `process_vm_readv` are refused against the
core, where a `sleep` of the same user could be read all three ways. The
kernel log has no AppArmor denial that names vaultd.

**Programs.** `secret-tool store` went through 40 times of 40;
python-keyring stores and reads. A program from a `.deb` made for the
purpose is told apart as belonging to its package, so the lookup in dpkg's
database works against an installed Debian.

**A standing permission and a package update.** That program, allowed
with "until revoked" from a terminal, was not asked again after the core
restarted, nor after `dpkg -i` replaced it with a version whose file
differs.

**Logging in.** Debian's PAM files are made of `@include common-…` lines.
Console: the three lines at the end of `/etc/pam.d/login`; a login opens
the store and logging out locks it 0.3 s after the session closes. SDDM:
the `auth` and `session` lines after the `pam_kwallet5.so` lines of the
same kind in `/etc/pam.d/sddm`, the `password` line at its end; a login
through SDDM into Plasma opens the store within the same second. The lock
screen: Plasma's asks PAM for a service named `kde`, Debian has no file of
that name, and PAM falls back to `other`. With an `/etc/pam.d/kde` that
has the four includes of `other` and the `auth` line after the first,
typing the password at the lock screen opens the store again.

**`passwd`.** `/etc/pam.d/passwd` is one line, `@include common-password`.
With the `password` line after it, changing the login password changes
the store's.

**Moving over from KWallet.** In a Plasma session `kwalletd6 --pam-login`
has `org.freedesktop.secrets`. With two items `secret-tool` had stored in
it and one python-keyring had, `vaultctl import --from-secret-service`
read all three (`Read 3 items in 1 collection from kwalletd6`).
python-keyring picks KWallet's own interface on Plasma, not the Secret
Service, and KWallet shows such an entry as an item named after its
folder and key (`rigpy/deb`) with no attributes; it came over like that.
After `apiEnabled false` and the file for the bus, `vault-session` could
not take the name in the running session and said who had it (`another
service owns org.freedesktop.secrets (/usr/bin/kwalletd6, process 1133);
stop it first`). After logging out and in through SDDM it has the name,
`kwalletd6` runs beside it without it, and `doctor` has nothing left to
say but the note about the portal. Programs that use KWallet's own
interface stay with KWallet: what python-keyring stored after the switch
was in KWallet and not in vaultd.

**Going back to KWallet.** With one more item stored since the switch:
`vaultctl export --plain`, the guide's steps backwards with `apiEnabled
true`, logging out and in. `kwalletd6` has the name again with its own
three items, and has the new one after the recipe at the end of
[backup.md](backup.md). The recipe stops at the item without attributes
with `secret-tool`'s refusal, as that page says it will; that one had
never left KWallet.

**The prompt on Plasma.** On Wayland it comes up in the middle of the
screen in front of a focused Konsole, without a frame and with round
corners, has the keyboard without a click and takes the password as
typed. In Plasma's X11 session (`kwin_x11`) the same, with square corners:
an X11 window is only see-through when a compositor is running, which the
prompt does not count on. The task bar shows it with a stand-in icon.

The core's unit tests were also run inside the `debian:trixie-slim` image
on the development machine: 60 of 61 pass, and the one that does not
expects a parent process other than PID 1, which a container does not
give it. Packages that list a file under `/bin` where that is a link into
`/usr`, as Debian 12's do, are covered by the test
`dpkg_names_the_owning_package_under_either_name_of_a_merged_directory`.
The same binaries do not start on Debian 12: they need glibc 2.39.
Packages are built on the distribution they are for.

### Ubuntu 26.04 (GNOME Keyring 50, greetd, labwc, Snap, AppArmor)

A virtual machine from Ubuntu's cloud image (`resolute-server-cloudimg-amd64`),
with network and AppArmor as it comes, and the rest from Ubuntu's
repositories: Ubuntu 26.04.1, Linux 7.0.0-43, systemd 259.9, dbus-daemon
1.16.2, glibc 2.43, snapd 2.77.1, gnome-keyring 50.0, libsecret 0.21.7,
greetd 0.10.3, labwc 0.9.3, foot 1.25.

**The package.** Ubuntu's `cargo` is 1.93, and the prompt's toolkit wants
1.95 and one of its dependencies 1.96; the build stops and says so.
Ubuntu also has `cargo-1.97` and `rustc-1.97`, and with
`PATH=/usr/lib/rust-1.97/bin:$PATH` `dpkg-buildpackage -us -uc -b` builds
the package from Ubuntu's own packages alone. Installed with `apt-get
install`: 55 files, the capability set, nothing enabled, `dpkg --verify`
finds nothing altered; it asks for `libc6 (>= 2.43)`.

**The whole test suite** was run there as an ordinary user with cargo
1.97: 216 passed, none failed. `/usr/bin/sleep` is a link there, to
Ubuntu's build of the Rust coreutils, and three tests that expected the
core to name `/usr/bin/sleep` were wrong about that; the first of them
stopped the package build. The core names the file a process runs, and
`vaultctl grant add --exe` follows a link to the same file.

**Closed to other programs.** `ptrace_scope` is 1 there, which keeps a
process from reading another that is not its child, the core or not. Set
to 0, `gdb -p`, `/proc/<pid>/mem` and `process_vm_readv` are still refused
against the core and all three read a `sleep`. The kernel log's AppArmor
denials name `who` and `fusermount3` and nothing of vaultd's.

**Moving over from GNOME Keyring.** With `pam_gnome_keyring.so` in the
console login's file the way GDM's has it, `gnome-keyring-daemon` 50 has
`org.freedesktop.secrets` after a login, with its login keyring open.
With an item from `secret-tool` and one from python-keyring in it,
`vaultctl import --from-secret-service` read both (`Read 2 items in 1
collection from gnome-keyring-daemon`). After the guide's steps for
GNOME Keyring and for the bus, `vault-session` had the name at once and
`doctor` went from seven problems to none. At the next login
`pam_gnome_keyring.so` started a daemon of its own again, as the guide
says it will: it never had the name, and it was gone within two minutes.

**Logging in.** The three lines at the end of `/etc/pam.d/login`: a
console login opens the store, logging out locks it. greetd's file is
`@include login` and two lines for other keyrings, so the lines in
`login` did for it too: logging in through greetd into labwc opened the
store in the same second.

**`passwd`.** `/etc/pam.d/passwd` is `@include common-password`; with the
`password` line after it, changing the login password changes the
store's.

**A Snap app.** A strictly confined snap made for the purpose, on the
`core26` base with the `password-manager-service` interface connected,
holding the Secret Service client from this repository's examples. snapd
runs it in `snap.rigsnap.rigsnap-<uuid>.scope`, and the core takes it for
what that says: `/snap/rigsnap/x1/bin/rigsnap (sandboxed app rigsnap)`.
It stored an item and read it back from another process without a
question. For an item `secret-tool` had stored it had to ask; allowed
with "until revoked" from a terminal it was not asked again, and
`vaultctl grant list` has both permissions under `snap rigsnap`.

**The prompt on labwc.** In the labwc session that greetd started,
labwc having told the service manager where its display is: the prompt
comes up in the middle of the screen in front of a focused foot, without
a frame and with round corners, has the keyboard without a click and
takes the password as typed. Asked by the snap, it says "Sandboxed app
rigsnap" and that a sandbox's name is the sandbox's own word. With
DejaVu, the only font that machine has, the line of facts under the path
was too long for one line and wrapped with one word left over; the title
and that line are now broken where they read well.

**Going back to GNOME Keyring.** With one more item stored since the
switch and the one the snap stored: `vaultctl export --plain`, the guide's
steps backwards, logging out and in. `gnome-keyring-daemon` has the name
again with its own two items, and has the other two after the recipe at
the end of [backup.md](backup.md) is run as written.

### The prompt as an overlay (sway)

Since 4 December 2026 the prompt is an overlay with the keyboard to itself
where the compositor has the layer-shell protocol. Run on swayfx 0.6.1
(sway 1.12) without a screen, on the development machine, with keys from
`wtype`, a pointer from the virtual-pointer protocol and `wl-copy` for
the clipboard. Most of it is a test now
(`crates/vault-prompt/tests/overlay.rs`, `overlay_core.rs`), which starts
a sway of its own:

- A window that opens after the prompt does not get what is typed: the
  password still reaches the prompt. The same steps with
  `vault-prompt --window` end the other way round, which is the case
  under "Known rough edges" as it was.
- Typing with letters outside ASCII, Ctrl+U, Enter, Tab and Shift+Tab
  between the controls, space on a button, Escape; a click on a button;
  Ctrl+V and Shift+Insert from the clipboard.
- The real core starts the prompt, is answered through it and unlocks.
  A prompt nobody answers is taken away when the core's time is up.
  After either, and after the prompt's process was killed, the next
  window has the keyboard again.
- At one and a half and at two times the size the prompt is as sharp as
  at one. With llvmpipe it draws and answers the same.
- Over AT-SPI the overlay has the tree the window has: a dialog with its
  name, the labels, the choices as radio buttons, the password field
  focused, the two buttons.
- With EGL made unusable, and on an output too small to hold the prompt,
  the overlay is given up before anything is shown and the window comes
  up in its place, with a line on standard error saying why.

Not run: labwc, Hyprland, niri and KDE Plasma, which have the same
protocol (the machines they were in are gone); a dead key, since
`wtype` types finished characters; Orca speaking; a touch screen; GNOME
and X11 since the change, where the prompt is the window it was.

### Kernels from 6.9 to 6.12

Debian 13 has 6.12, and the Debian section above ran on it. The way the
core goes there (no `PIDFD_GET_INFO`) is also forced on newer kernels in
the test `a_kernel_without_the_info_call_gives_the_same_answers`, which
compares it with the way it goes here for this process and a child, and
for a process that has exited.

### rpm

The lookup was run against a database that rpm 6.0.1 wrote for two
packages made for the purpose (`crates/vaultd/tests/fixtures/pkgdb`),
against the same file with its headers cut short, and against the
database of an installed Fedora 45, which rpm 6.1 keeps (see above).

The `ndb` database, which openSUSE's rpm keeps instead of SQLite, was
read as rpm 6.0.1 on this machine writes it: five packages made for the
purpose, one of them with more than a thousand files and one installed
and removed again, and three packages of about 18,000 files each whose
54,294 paths all came out as `rpm -ql` has them. A database from an
installed openSUSE was not read.

### Snap

Run on Ubuntu 26.04 with snapd 2.77.1 (see above): a strictly confined
snap is known by its snap. The names snapd gives its units were first
taken from its source (`sandbox/cgroup`), and the test
`a_snap_is_known_by_the_unit_snapd_runs_it_in` goes through them and
through names that only look like them. A snap from the store, and a
classic one, were not run.

### X11

The prompt was shown on a bare X server (Xvfb 21.1.26, no window manager, no
Wayland): it comes up in the middle of the screen at its own size and looks
as it does on Wayland. Through Xwayland under sway it is placed and
focused like the Wayland one and takes the password as typed (see "An
install from the package" above). With an X11 window manager it was
shown in Plasma's X11 session on Debian 13 (see above).

## Not run

| What | Why |
|---|---|
| Discord 1.0.172, 1Password 8.12.48 | Installed, but they only touch the keyring once signed in to a real account, and no real secret goes into the store before stage D. |
| nm-applet 1.36.0 | It would register as the secret agent of the NetworkManager that is running this machine. |
| VS Code, Element, a mail client | Not installed here. |
| openSUSE (its package database is read, see "rpm"; nothing was installed there); Hyprland, niri and other compositors than sway and labwc; Xfce and other X11 desktops than Plasma's | Not tried. The four distributions above are the ones that were. |
| A snap from the store, a classic snap | The one snap that was run was made for the purpose. |
| Import from KeePassXC | Not installed in any of the machines. GNOME Keyring, oo7 and KWallet were each read for real. |
| The lock screen after a real sleep | The one machine that really slept (Fedora) did not get its display back, which is the virtual graphics card's doing. The store was locked before the sleep and after the wake-up. |
| The overlay prompt on labwc, Hyprland, niri and KDE Plasma | Built after the machines were deleted. Run on sway only. |
| Fuzzing for the hours the plan asks | Stopped on the development machine; the totals so far are in the plan. |

## Known rough edges

- **Where the prompt is a window, a later window can take the keyboard.**
  A window that opens after the prompt (a browser starting up) is given
  the focus, and the prompt has to be clicked before typing. Seen on sway,
  where the prompt has since become an overlay that keeps the keyboard
  (see "The prompt as an overlay"). It remains wherever the prompt is
  still a window: on GNOME, on X11, and with `VAULT_PROMPT_WINDOW` set.
  On GNOME only the shell's own prompter could do better.
- **A prompt that opens under GNOME's overview has to be clicked.** The
  overview is what GNOME shows right after a login. A prompt that opens
  while it is up does not have the keyboard once it is left. One that
  opens on the desktop, or in front of another window, has it.
- **Task bars show the prompt with a stand-in icon.** It has no desktop
  file and no icon of its own.
- **AppImages prompt on every run.** They run from a FUSE mount their own
  runtime serves, and what a program serves cannot vouch for itself. Not
  run here; it follows from how the core classifies such a file, which a
  test covers.
- **Programs that run on a shared interpreter prompt on every run.** Python
  scripts, and Electron apps that use the system Electron, are the
  interpreter to the core, and an interpreter is only trusted for the life of
  one process. Programs that ship their own binary are not affected.
