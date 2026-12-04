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
making the call libsecret makes. libsecret itself could not be used for this:
the build in `org.freedesktop.Platform` 25.08 has no file backend, so on that
runtime libsecret never uses the portal and an app needs the permission
above. Apps on the GNOME runtime have not been tried.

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

What could be run without another machine. The machines themselves, one
per distribution and desktop, have not been run; they are listed under
"Not run".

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
as it does on Wayland. Typing into it and how window managers place and
focus it were not tried.

## Not run

| Program | Why |
|---|---|
| Discord 1.0.172, 1Password 8.12.48 | Installed, but they only touch the keyring once signed in to a real account, and no real secret goes into the store before stage D. |
| nm-applet 1.36.0 | It would register as the secret agent of the NetworkManager that is running this machine. |
| VS Code, Element, a mail client | Not installed here. |
| A Snap app | snapd is not installed here. |
| Debian 13, Fedora, Ubuntu and openSUSE as installed systems; GNOME, KDE Plasma, a second wlroots compositor, an X11 desktop | They need virtual machines, whose images have to be downloaded, and root inside them. |
| SELinux and AppArmor | Neither is active on this machine. |
| Import from GNOME Keyring, oo7, KWallet, KeePassXC | None of them is installed here. The importer was run against a second vaultd and against a stand-in keyring in the tests. |
| Apps on `org.gnome.Platform` using libsecret's portal backend | The runtime is not installed here. |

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
