# Using vaultd

For someone who has vaultd installed and running as their keyring. The
[README](../README.md#installing) gets you there, and
[switching.md](switching.md) if another keyring was there first.

`vaultctl doctor` looks over the install at any time and says what is
wrong with it. It changes nothing.

## Unlocking

The store has one password. While it is locked nothing can be read, and
the first program that needs a secret brings up a prompt for the password.

**At login.** If the store password is the password you log in with, the
PAM module opens the store as you log in and you are not asked again:

```sh
vaultctl passwd                 # set the store password to your login password
```

and, as root, the lines from `/usr/share/vaultd/vaultd.example` into the PAM
file of your login manager, and its `auth` line into the file of your
screen locker. The file says where each goes. The module cannot fail or
hold up a login; when anything goes wrong the store stays locked and asks
on first use. Changing your login password with `passwd` afterwards changes
the store's with it.

Some distributions keep a login manager's file under `/usr/lib/pam.d`,
where the next update of its package writes over it: Fedora does for GDM.
Copy it to `/etc/pam.d` under the same name and add the lines to the copy,
which is the one PAM then goes by. GNOME's lock screen uses GDM's file,
so it needs no line of its own.

Plasma's lock screen asks PAM for a service named `kde`. Where there is
no `/etc/pam.d/kde`, as on Debian, PAM goes by `/etc/pam.d/other`: make
`kde` a copy of that file and put the `auth` line after its first line.

Where a file is one `@include` line and little else (`greetd` and
`passwd` on Debian and Ubuntu), lines in the included file count for it
too, and a line of its own goes after the `@include`.

**By hand.**

```sh
vaultctl unlock
vaultctl lock
vaultctl status
```

**It locks by itself** before the machine suspends or hibernates, when you
log out, and when `vault-session` is stopped. Unlocking the screen opens it
again if the screen locker has the `auth` line. The first two can be turned
off with `--keep-open-on-sleep` and `--keep-open-on-exit` on `vault-session`
(`systemctl --user edit vault-session.service`).

## If the password is lost

`vaultctl init` printed a recovery code, once. It opens the store and lets
you set a new password:

```sh
vaultctl unlock --recovery
vaultctl passwd --recovery
```

Without the password and the code the store cannot be opened by anyone.
Keep the code somewhere that is not this machine.

## Who may read what

A program reads what it stored itself without a question, for as long as
it is the same program: the same package, the same Flatpak or snap, or the
same file for a program outside any of them.

For anything else the program has to ask, and you see a prompt. It says
which program, by the name and path the system has for it, and which items.
You answer with the store password and with how long the answer holds:

| | |
|---|---|
| Once | one read |
| While it runs | until that process exits |
| Until locked | until the store next locks |
| Always | until you take it back |

Not every program is offered all four. A script is run by an interpreter,
and anything can run an interpreter, so a script gets "While it runs" at
most and is asked again the next time it starts. A program that could not
be looked at properly (it is being debugged, its executable was deleted,
it runs in a container of its own making) gets "Once".

**The password goes into the prompt and nowhere else.** A program running
as you can draw a window that looks like the prompt. vaultd cannot stop you
from typing the password into the wrong window; it helps to notice whether
you were doing something that needs a secret when a prompt appears.

On sway, Hyprland, KDE Plasma and the other Wayland desktops that have the
layer-shell protocol, the prompt is shown above everything and keeps the
keyboard until you answer it or press Escape: a window that opens in the
meantime waits behind it and gets none of what you type. On GNOME and on
X11 the prompt is a window like any other, and one that opens after it can
take the keyboard; look where the cursor is before you type. If the
overlay is in your way, `Environment=VAULT_PROMPT_WINDOW=1` in
`systemctl --user edit vaultd.service` makes it a window everywhere.

Without a display, requests wait and are answered from a terminal:

```sh
vaultctl consent list
vaultctl consent allow --for session       # or: vaultctl consent deny
```

What is in force, and taking it back:

```sh
vaultctl grant list
vaultctl grant revoke 3f9a…                # any unique start of the id
```

To let a program in beforehand, so it never has to ask:

```sh
vaultctl grant add --exe /usr/lib/chromium/chromium --item 788a1596…
vaultctl grant add --exe /usr/bin/gh --collection default --ops read
```

It takes the program's executable, not a launcher script.

Every decision is written down, and the log shows when something was
removed from it:

```sh
vaultctl audit tail -n 50
vaultctl audit verify
```

## SSH keys

vaultd can hold your SSH keys and be the agent `ssh` and `git` talk to.
A key in the store is used and never handed out: a program you allow
gets signatures, not the key, and nothing gets either while the store is
locked.

```sh
vaultctl ssh generate --label laptop     # a new key; prints the public half
vaultctl ssh add ~/.ssh/id_ed25519       # or hand over one you have
vaultctl ssh list --public               # lines for authorized_keys, GitHub, ...
```

Point SSH at the agent, in `~/.ssh/config`:

```
Host *
    IdentityAgent /run/user/1000/vaultd/ssh-agent.sock
```

`vaultctl ssh socket` prints the path for your machine (it is under
`/run/vaultd/` where the system keeps the store). Setting `SSH_AUTH_SOCK`
to it in your shell's start-up file does the same for programs that do
not read `ssh_config`.

The first time `ssh` wants a signature you are asked, and the request
says what for: "ssh wants to log in as git with an SSH key". Allowing it
until the store locks is the usual answer. Once a key works from the
store, delete its file: as long as the file is there, every program can
still read it.

For git to sign commits with a key in the store:

```sh
git config --global gpg.format ssh
git config --global user.signingkey "key::$(vaultctl ssh list --public | head -n1 | cut -d' ' -f1,2)"
git config --global commit.gpgsign true
```

git runs `ssh-keygen` for this, which finds the agent through
`SSH_AUTH_SOCK`, so that has to be set where git runs. If `gpg.ssh.program`
points at another agent's signing program, unset it.

Only Ed25519 keys are taken. An agent you used before (1Password's,
`ssh-agent`, GNOME Keyring's) keeps working for as long as `ssh` is
pointed at it; pointing `ssh` at vaultd's is what switches over. A key
that exists only inside another agent cannot be copied out of it, which
is the point of such agents: make a new key here and add its public half
where the old one is registered.

## git over HTTPS

```sh
git config --global credential.helper vaultd
```

git then keeps the passwords and tokens of HTTPS remotes in the store,
through `git-credential-vaultd`: asked once by git, stored, and read back
without a question after that. Where a remote takes an SSH key, that is
the stronger choice: a token that git can read, any program can ask git
for.

## A command that needs a secret

```sh
vaultctl run -e GITHUB_TOKEN=service=github,user=ada -- gh release list
```

starts the command with the secret in its environment, so it is in no
argument, no file and no shell history. You are asked for the password
every time. For something that runs with nobody there, give that program
a permission of its own (`vaultctl grant add --exe ...`) and have it read
the item itself.

## Secrets by hand

```sh
echo -n hunter2 | vaultctl item add --label Mail -a service=mail -a user=ada
vaultctl item search -a service=mail
vaultctl item get -a service=mail
vaultctl item list
vaultctl collection list
```

`vaultctl` asks for the store password whenever it reads a secret. It is
never given a standing permission, because anything can run it.

## Backups

```sh
vaultctl export backup.vaultd            # encrypted under the store password
vaultctl import backup.vaultd            # adds what the store does not have
vaultctl check                           # reads everything back
```

A backup holds every item, the permissions and the policy. It restores
into a new store item for item, and into one that has moved on without
undoing anything. Make one before an upgrade and keep one off this
machine. `vaultctl export --plain everything.json` writes every secret in
the clear, for leaving vaultd or looking at what is there.
[backup.md](backup.md) has the details and both formats.

## Policy

Permissions say what a program may do. Policy says what happens when a
program has none: whether it is asked, refused or let in, and how long an
answer may hold. It is a list of rules, the first that matches wins, and a
rule that refuses goes before any permission.

```sh
vaultctl policy show > policy.toml       # edit, then:
vaultctl policy set policy.toml
```

`policy set` replaces the whole list, so start from what `policy show`
printed and put new rules above the ones that are there. Some that are
useful:

Programs that cannot be looked at get nothing, without a prompt:

```toml
[[rule]]
subject.class = ["opaque"]
action = "deny"
```

Scripts and such never read from the collection with the alias `work`
(`vaultctl collection create Work --alias work`):

```toml
[[rule]]
subject.class = ["interpreter", "opaque"]
object.collection = ["work"]
action = "deny"
```

One package reads the default collection without being asked. This is
wider than `grant add`, which names one item or one collection for one
program, and it holds for whatever that package installs:

```toml
[[rule]]
subject.package = ["git"]
object.collection = ["default"]
op = ["read"]
action = "allow"
```

No answer holds for longer than until the store locks: in the first rule
that `policy show` prints, change `max_lifetime = "persistent"` to
`"session"`.

A rule can match on `subject.class`, `subject.package`, `subject.exe` (a
path with `*` and `?`), `subject.app_id`, `object.collection`, `op` and
`channel`; [design.md](design.md) section 7 has what each means. A file
with a mistake in it changes nothing.

Three things to know before writing a rule that names a program:

- **Refuse by class or collection, not by name.** A rule on a package, a
  path or an app id only matches a program vaultd could identify. One it
  could not (class `opaque`) is not matched, so a `deny` on `subject.exe`
  does not keep out a copy of that program run in a way that hides what it
  is. The first two examples above are the kind that holds.
- **An `allow` on an app id lets in whoever says they are that app.** A
  Flatpak or Snap program is who its sandbox says it is, and any program
  can build a sandbox. Being asked once and saying yes is the safer way to
  let a sandboxed app in; an `allow` rule on `subject.app_id` is for a
  collection you would not mind any program reading.
- **`subject.package` and `subject.exe` are for programs outside a
  sandbox.** They never match a sandboxed one.

## Programs

[compat.md](compat.md) says what particular programs do, each as it was
run. In short:

- **Programs with an executable of their own** (git's credential helper,
  `gh`, browsers, mail clients) read back what they stored and are asked
  once for anything else.
- **Chromium, Chrome and Brave** keep one key in the keyring and do not
  wait for an answer: refused or left waiting, they start without it and
  drop the cookies and passwords they can no longer read. A browser that
  stored its key in vaultd itself is never asked. One whose key was brought
  over from another keyring needs the permission `vaultctl import` offers.
- **Scripts** (anything run by Python, Node, a shell) and `secret-tool`
  are asked every time they start. That is the price of anything being
  able to run them.
- **Flatpak apps** that talk to the keyring themselves are known by their
  app id. Those that go through the portal get a key of their own from
  vaultd once the portal is pointed at it. The prompt says of such a name
  that it is the sandbox's own word.
- **Programs that speak to KWallet directly** (KDE's own, and Chromium
  and python-keyring on Plasma) are answered once the front end runs with
  `--kwallet`: copy `org.kde.kwalletd6.service` and
  `org.kde.kwalletd5.service` from `/usr/share/vaultd/` to
  `~/.local/share/dbus-1/services/`, and `vault-session-kwallet.conf` to
  `~/.config/systemd/user/vault-session.service.d/`, then log in again.
  Where KDE's own daemon runs it keeps its names; `vaultctl doctor` says
  who has them.
- **AppImages** are asked every time they start. An AppImage runs from a
  mount that its own launcher serves, so the file vaultd could look at
  proves nothing about what is running.

## Having the system keep the store

The core is one of your own programs unless root says otherwise. The
kernel closes it to your other programs, but its files are yours and so is
the unit that starts it: a program running as you can copy the encrypted
store to guess at its password elsewhere, put an older copy back, or put
something of its own where the core should be.

```sh
sudo vaultd-system on "$USER"
```

moves the store to `/var/lib/vaultd/<uid>` and has a core that runs as a
system user made for it (`vaultd-<uid>`) keep it from then on, for you
alone. Nothing you run
can then read or change the files, stop or trace the core, or listen where
your programs and the login look for it. You notice nothing else: the
same password, items, permissions and log, the same commands. The store
comes over locked; log in again or run `vaultctl unlock`. A session that
is running carries on.

```sh
vaultctl status                    # says `mode: system`
vaultctl doctor                    # looks at this arrangement instead of the other
sudo vaultd-system status          # whose stores the system keeps
sudo vaultd-system off "$USER"     # the store comes back into your home
```

What it does not change: the password typed into a window that only looks
like the prompt still opens everything, and a program that already has a
permission can still be used by another program of yours. The README has
the two lists side by side.

Backups work as before and are yours to make: `vaultctl export` asks the
core, wherever it runs. A copy of the files themselves is root's to make
once the system keeps them.

## When something is off

```sh
vaultctl doctor          # the install: who has the keyring's name, units, the core, PAM, the portal
vaultctl check           # the store: every item reads back, the index and the log are whole
vaultctl audit tail      # what was asked and how it was answered
journalctl --user -u vaultd -u vault-session
journalctl -u "vaultd@$(id -u)"    # the core, where the system keeps the store
```
