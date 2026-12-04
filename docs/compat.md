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

## Not run

| Program | Why |
|---|---|
| Discord 1.0.172, 1Password 8.12.48 | Installed, but they only touch the keyring once signed in to a real account, and no real secret goes into the store before stage D. |
| nm-applet 1.36.0 | It would register as the secret agent of the NetworkManager that is running this machine. |
| VS Code, Element, a mail client | Not installed here. |
| A Snap app | snapd is not installed here. |
| Apps on `org.gnome.Platform` using libsecret's portal backend | The runtime is not installed here. |

## Known rough edges

- **The prompt can lose keyboard focus on sway.** A window that opens after
  the prompt (a browser starting up) takes focus from it. The prompt stays on
  top as a floating window but has to be clicked before typing. An ordinary
  Wayland window cannot take focus back; this needs layer-shell on wlroots
  and KDE, and the shell's own prompter on GNOME.
- **Programs that run on a shared interpreter prompt on every run.** Python
  scripts, and Electron apps that use the system Electron, are the
  interpreter to the core, and an interpreter is only trusted for the life of
  one process. Programs that ship their own binary are not affected.
