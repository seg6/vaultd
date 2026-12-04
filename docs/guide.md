# Using vaultd

This guide covers day-to-day use of vaultd once it is installed and
running as your keyring. To install it, see the
[README](../README.md#install). If another keyring was there first,
see [switching.md](switching.md).

What you will do here:

- [Check the install](#check-the-install)
- [Unlock the store](#unlock-the-store), at login or by hand
- [Recover from a lost password](#recover-from-a-lost-password)
- [Decide who may read what](#decide-who-may-read-what): the prompt,
  permissions, the audit log
- [Keep SSH keys in the store](#keep-ssh-keys-in-the-store)
- [Keep git's HTTPS passwords in the store](#keep-gits-https-passwords-in-the-store)
- [Run a command with a secret](#run-a-command-with-a-secret)
- [Store and read secrets by hand](#store-and-read-secrets-by-hand)
- [Back up the store](#back-up-the-store)
- [Write policy](#write-policy)
- [Know what your programs will do](#know-what-your-programs-will-do)
- [Have the system keep the store](#have-the-system-keep-the-store)
  (system mode)
- [Troubleshoot](#troubleshoot)

## Check the install

`vaultctl doctor` checks the installation and reports what needs
attention. It changes nothing. Run it at any time.

```sh
vaultctl doctor
```

It prints one line for each problem and each note, then a count:

```
problem  vaultd  exits at startup: /usr/bin/vaultd has no file capabilities
                 fix: sudo setcap ...
note     login   logging in does not unlock the store

1 problem, 1 note, 10 checks passed. `vaultctl doctor -v` shows everything.
```

A `fix:` line is a command to run. `vaultctl doctor -v` lists every
check, including those that passed, and explains each finding. The
command fails when it finds a problem.

## Unlock the store

The store has one password. While the store is locked, nothing can be
read. The first program that needs a secret brings up a prompt for the
password.

### Unlock at login

If the store password is the same as your login password, the PAM module
`pam_vaultd.so` opens the store as you log in. You are not asked again.

1. Set the store password to your login password.

   ```sh
   vaultctl passwd
   ```

2. Read the example file. It says which line goes into which PAM file.

   ```sh
   less /usr/share/vaultd/vaultd.example
   ```

3. As root, add these three lines to the PAM file of your login manager
   (`/etc/pam.d/gdm-password`, `sddm`, `ly`, `login` and so on). Put each
   line after the lines of its kind that are already there. The
   `password` line goes after the module that changes the login password
   (`pam_unix.so`, often through an `include`).

   ```
   -auth      optional  pam_vaultd.so
   -session   optional  pam_vaultd.so
   -password  optional  pam_vaultd.so
   ```

4. As root, add the `auth` line to the PAM file of your screen locker
   (`/etc/pam.d/swaylock`, `hyprlock` and so on), after the lines that
   are there.

   ```
   -auth      optional  pam_vaultd.so
   ```

5. Log out and in, then check.

   ```sh
   vaultctl status
   ```

   The `state` line says the store is unlocked.

The module cannot fail a login or hold one up. When anything goes wrong,
the store stays locked and vaultd asks for the password on first use.

After this, changing your login password with `passwd` changes the store
password with it.

In system mode a store password that differs from your login password
is the recommended setup, and the store then stays locked at login. See
[Use a separate store password](#use-a-separate-store-password).

Some distributions need an extra step:

| Where | What to do |
|---|---|
| The login manager's file is under `/usr/lib/pam.d` (GDM on Fedora) | The next update of the package overwrites that file. Copy it to `/etc/pam.d` under the same name and add the lines to the copy. PAM then uses the copy. |
| GNOME's lock screen | Nothing. It uses GDM's file. |
| Plasma's lock screen | It asks PAM for a service named `kde`. If there is no `/etc/pam.d/kde` (Debian), PAM uses `/etc/pam.d/other`. Make `kde` a copy of `other` and put the `auth` line after its first line. |
| The file is one `@include` line and little else (`greetd` and `passwd` on Debian and Ubuntu) | Lines in the included file count for this file too. A line you add to this file goes after the `@include`. |
| `/etc/pam.d/passwd` | Nothing, if it includes the same password stack as the login manager's file. Otherwise give it the `password` line. |

### Unlock and lock by hand

```sh
vaultctl unlock
vaultctl lock
vaultctl status
```

`unlock` asks for the store password. `status` prints the state of the
store, the mode, and how many collections and items the store holds.

### When the store locks by itself

The store locks:

- before the machine suspends or hibernates,
- when you log out,
- when `vault-session` is stopped.

Unlocking the screen opens the store again if the screen locker's PAM
file has the `auth` line.

You can turn off the first two. Run `systemctl --user edit
vault-session.service` and give `vault-session` the options
`--keep-open-on-sleep`, `--keep-open-on-exit` or both.

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/vault-session --keep-open-on-sleep --keep-open-on-exit
```

If you also run the front end with `--kwallet`, keep that option on the
line. Then restart the service.

```sh
systemctl --user restart vault-session.service
```

## Recover from a lost password

`vaultctl init` printed a recovery code, once. The code opens the store
and lets you set a new password.

```sh
vaultctl unlock --recovery
vaultctl passwd --recovery
```

The first command prints `Unlocked.` and tells you to run the second.

Without the password and without the code, nobody can open the store.
Keep the code somewhere other than this machine.

## Decide who may read what

A program reads the items it stored without a question, for as long as
it is the same program. "The same program" means the same package, the
same Flatpak or snap, or the same file for a program outside all of
these.

For anything else the program has to ask, and you see a prompt.

A permission records which program vaultd took a request to come from.
It does not wall your programs off from each other. A request that
arrives over the message bus carries the name the bus gives it, and a
program can borrow that name. For secrets that matter, have vaultd
[ask every time](#ask-every-time).

### Answer a prompt

The prompt names the program, by the name and path the system has for
it, and the items. You answer with the store password and choose how
long the answer holds.

| Choice in the prompt | The answer holds | `--for` value |
|---|---|---|
| Once | for one read | `once` |
| While it runs | until that process exits | `process` |
| Until locked | until the store next locks | `session` |
| Always | until you revoke it | `persistent` |

Some programs are offered fewer choices:

- A script gets "While it runs" at most, and vaultd asks again the next
  time the script starts. A script is run by an interpreter, and any
  program can run an interpreter.
- A program that vaultd could not identify properly gets "Once". This is
  a program that is being debugged, whose executable was deleted, or that
  runs in a container it made itself.

### Type the password only into the prompt

A program running as you can draw a window that looks like the prompt.
vaultd cannot stop you from typing the password into the wrong window.
When a prompt appears, ask yourself whether you were doing something
that needs a secret.

How much the prompt is protected depends on the desktop:

| Desktop | How the prompt is shown |
|---|---|
| sway, Hyprland, KDE Plasma and other Wayland desktops with the layer-shell protocol | Above everything. The prompt keeps the keyboard until you answer it or press Escape. A window that opens in the meantime waits behind the prompt and gets nothing you type. |
| GNOME, and any desktop on X11 | As an ordinary window. A window that opens after the prompt can take the keyboard. Look where the cursor is before you type. |

If the overlay is in your way, you can have an ordinary window
everywhere. Run `systemctl --user edit vaultd.service` and add:

```ini
[Service]
Environment=VAULT_PROMPT_WINDOW=1
```

### Answer without a display

Without a display, requests wait. Answer them from a terminal.

```sh
vaultctl consent list
vaultctl consent allow --for session
vaultctl consent deny
```

`allow` asks for the store password. Without `--for` it gives the
shortest lifetime on offer. While more than one request is waiting,
`allow` and `deny` need the request id that `consent list` prints.

In system mode an answer from a terminal lasts until the store locks at
most. For a longer one, answer as root.

```sh
sudo vaultctl --owner "$USER" consent allow --for persistent
```

### See and revoke permissions

```sh
vaultctl grant list
vaultctl grant revoke 3f9a…
```

`grant revoke` takes any unique start of the id.

### Let a program in beforehand

A program with a permission never has to ask.

```sh
vaultctl grant add --exe /usr/lib/chromium/chromium --item 788a1596…
vaultctl grant add --exe /usr/bin/gh --collection default --ops read
```

`--exe` takes the program's executable. A launcher script does not work.
Give `--item` an item id, or `--collection` an alias or id. Without
`--ops` the program may read, write and delete.

In system mode `grant add` is done as root. See
[What takes root](#what-takes-root).

### Read the audit log

vaultd writes every decision to the audit log. The log shows when a
record was removed from it.

```sh
vaultctl audit tail -n 50
vaultctl audit verify
```

`audit verify` prints the number of records and `chain intact` when no
record was changed or taken out of the middle. Records removed from the
end do not show there. The journal has a copy of each record
(`journalctl --user -t vaultd`).

## Keep SSH keys in the store

vaultd can hold your SSH keys and act as the agent that `ssh` and `git`
talk to. The core uses a key in the store and never hands it out. A
program you allow gets signatures and does not get the key. While the
store is locked, a program gets neither.

Only Ed25519 keys are accepted.

### Add a key

Make a new key in the store. The command prints the public half.

```sh
vaultctl ssh generate --label laptop
```

Or hand over a key you have.

```sh
vaultctl ssh add ~/.ssh/id_ed25519
```

Print the public keys, as lines for `authorized_keys`, GitHub and so on.

```sh
vaultctl ssh list --public
```

### Point SSH at the agent

Print the path of the agent's socket for your machine.

```sh
vaultctl ssh socket
```

In user mode this prints a path like
`/run/user/1000/vaultd/ssh-agent.sock`. In system mode the socket is
under `/run/vaultd/`.

Put that path into `~/.ssh/config`.

```
Host *
    IdentityAgent /run/user/1000/vaultd/ssh-agent.sock
```

Some programs do not read `ssh_config`. For those, set `SSH_AUTH_SOCK`
to the same path in your shell's start-up file.

### The first signature

The first time `ssh` wants a signature, vaultd asks you. The request
says what the signature is for, for example "ssh wants to log in as git
with an SSH key". "Until locked" is the usual answer.

Once a key works from the store, delete its file. As long as the file is
there, every program can still read it.

### Sign git commits

```sh
git config --global gpg.format ssh
git config --global user.signingkey "key::$(vaultctl ssh list --public | head -n1 | cut -d' ' -f1,2)"
git config --global commit.gpgsign true
```

The second command uses the first key that `ssh list --public` prints.

git runs `ssh-keygen` to sign, and `ssh-keygen` finds the agent through
`SSH_AUTH_SOCK`. Set that variable where git runs. If `gpg.ssh.program`
points at another agent's signing program, unset it.

### Coming from another agent

An agent you used before (1Password's, `ssh-agent`, GNOME Keyring's)
keeps working for as long as `ssh` is pointed at it. Pointing `ssh` at
vaultd's agent is the switch.

A key that exists only inside another agent cannot be copied out of it.
Make a new key in vaultd and add its public half wherever the old one is
registered.

## Keep git's HTTPS passwords in the store

```sh
git config --global credential.helper vaultd
```

git then keeps the passwords and tokens of HTTPS remotes in the store,
through `git-credential-vaultd`. git asks you once, the helper stores
the answer, and later reads need no prompt.

Where a remote accepts an SSH key, the key is the stronger choice. Any
program can ask git for a token that git can read.

## Run a command with a secret

`vaultctl run` starts a command with a secret in its environment. The
secret is in no argument, no file and no shell history.

```sh
vaultctl run -e GITHUB_TOKEN=service=github,user=ada -- gh release list
```

`-e` takes `NAME=ITEM`. `ITEM` is an item id, or attributes as
`key=value,key=value`. The exit status is the command's.

`vaultctl run` asks for the store password every time. For a job that
runs with nobody there, give the job's program a permission instead
(`vaultctl grant add --exe ...`) and have it read the item itself.

## Store and read secrets by hand

```sh
echo -n hunter2 | vaultctl item add --label Mail -a service=mail -a user=ada
vaultctl item search -a service=mail
vaultctl item get -a service=mail
vaultctl item list
vaultctl collection list
```

`item add` reads the secret from standard input, or asks for it on a
terminal, and prints the id of the new item. `item get` prints the
secret.

`vaultctl` asks for the store password whenever it reads a secret.
vaultd never gives `vaultctl` a standing permission, because any program
can run it.

## Back up the store

```sh
vaultctl export backup.vaultd
vaultctl import backup.vaultd
vaultctl check
```

| Command | What it does |
|---|---|
| `vaultctl export backup.vaultd` | Writes a backup, encrypted under the store password. |
| `vaultctl import backup.vaultd` | Adds what the backup holds and the store does not. |
| `vaultctl check` | Reads everything back and reports what does not hold up. |

A backup holds every item, the permissions and the policy. Restored into
a new store, it brings back every item. Restored into a store that has
changed since, it undoes nothing.

Make a backup before an upgrade, and keep one off this machine.

In system mode `export` and `import` are done as root. See
[Backups in system mode](#backups-in-system-mode).

To write every secret in the clear, for leaving vaultd or for looking at
what the store holds:

```sh
vaultctl export --plain everything.json
```

[backup.md](backup.md) has the details and both file formats.

## Write policy

Permissions say what a program may do. Policy says what happens when a
program has no permission: vaultd asks you, refuses, or lets the program
in. Policy also limits how long an answer may hold.

### Show and replace the policy

```sh
vaultctl policy show > policy.toml
```

Edit `policy.toml`, then:

```sh
vaultctl policy set policy.toml
```

`policy set` prints the number of rules that now apply. It replaces the whole
list. Start from what `policy show` printed and put new rules above the
existing ones.

A file with a mistake in it changes nothing. A file without rules is
refused unless you pass `--allow-empty`. With no rules, only the
built-in fallback is left: vaultd asks for the password every time and
remembers nothing.

In system mode `policy set` is done as root. See
[What takes root](#what-takes-root).

### How vaultd applies the rules

Policy is an ordered list of rules. For each request the core decides in
this order:

1. If any matching rule has `action = "deny"`, the core refuses. This
   comes before any permission.
2. If any matching rule has `action = "ask-always"`, the core asks. This
   also comes before any permission, wherever the rule stands in the
   list.
3. If a permission covers the request, the core allows it.
4. Otherwise the first matching rule decides.
5. If no rule matches, the core asks for the password and lets the
   answer hold for one read.

### Rule fields

A rule matches when every match field it has matches. A field that is
left out matches everything. An empty list is an error.

| Match field | Value | Matches |
|---|---|---|
| `subject.class` | list of `package`, `system`, `sandboxed`, `user-binary`, `interpreter`, `opaque` | the kind of program |
| `subject.package` | list of package names | a program installed by one of these packages |
| `subject.exe` | one path, where `*` stands for any run of characters and `?` for one | the path of the program's executable |
| `subject.app_id` | list of app ids | a sandboxed program with one of these app ids |
| `object.collection` | list of collection ids or aliases | items in one of these collections |
| `op` | list of `read`, `write`, `delete` | the operation |
| `channel` | list of `direct`, `relayed` | whether the program talks to the core itself or through the front end |

| Other field | Value | Meaning |
|---|---|---|
| `action` | `allow`, `ask`, `ask-always` or `deny` | what the core does. Required. |
| `level` | `password` | how you confirm an `ask`. `password` is the default and the only level this version accepts. |
| `max_lifetime` | `once`, `process`, `session` or `persistent` | the longest an answer to an `ask` may hold. The default is `once`. Under `ask-always` an answer always holds for one use. |
| `notify` | `true` or `false` | marks the record in the audit log. Nothing is shown on the desktop. |

[design.md](design.md) section 7 describes each field in full.

### Examples

Programs that vaultd cannot identify get nothing, without a prompt:

```toml
[[rule]]
subject.class = ["opaque"]
action = "deny"
```

Scripts and unidentified programs never read from the collection with
the alias `work`:

```toml
[[rule]]
subject.class = ["interpreter", "opaque"]
object.collection = ["work"]
action = "deny"
```

To make a collection with that alias:

```sh
vaultctl collection create Work --alias work
```

One package reads the default collection without being asked:

```toml
[[rule]]
subject.package = ["git"]
object.collection = ["default"]
op = ["read"]
action = "allow"
```

This rule is wider than `grant add`. `grant add` names one item or one
collection for one program. The rule holds for every program the package
installs.

No answer holds for longer than until the store locks. In the first rule
that `policy show` prints, change

```toml
max_lifetime = "persistent"
```

to

```toml
max_lifetime = "session"
```

### Ask every time

Put secrets that matter in a collection with an `ask-always` rule.
vaultd then asks for every read of an item in it.

A permission that stands can be borrowed. A request that arrives over
the message bus is attributed to the program the bus names, and another
program can take that name. Under `ask-always` no standing permission
counts, including the permission of the program that stored the item. A
borrowed permission releases nothing until you answer a prompt.

Make the collection:

```sh
vaultctl collection create Bank --alias bank
```

Everything in it asks every time:

```toml
[[rule]]
object.collection = ["bank"]
action = "ask-always"
```

Or only requests that come through the front end ask every time. A
program that talks to the core itself keeps its permissions:

```toml
[[rule]]
object.collection = ["bank"]
channel = ["relayed"]
action = "ask-always"
```

An `ask-always` rule holds wherever it stands in the list. An `allow`
rule above it does not get around it.

What to expect:

- The prompt offers "Once" and nothing longer.
- Every read costs a prompt. A program that reads its secret at every
  start, such as a browser or a mail client, prompts at every start.
- `vaultctl` reads such an item as it reads any other, with the store
  password.
- Anyone who has the store password can answer the prompt. See
  [Type the password only into the prompt](#type-the-password-only-into-the-prompt).

### Before you write a rule that names a program

- Refuse by class or by collection, never by name. A rule on a package,
  a path or an app id only matches a program that vaultd could identify.
  A program it could not identify (class `opaque`) is not matched. A
  `deny` on `subject.exe` therefore does not keep out a copy of that
  program that is run in a way that hides what it is. The first two
  examples above are the kind that holds.
- An `allow` on an app id lets in any program that claims to be that
  app. A Flatpak or Snap program is whatever its sandbox says it is, and
  any program can build a sandbox. To let a sandboxed app in, the safer
  way is to be asked once and say yes. Use an `allow` rule on
  `subject.app_id` only for a collection you would not mind any program
  reading.
- `subject.package` and `subject.exe` are for programs outside a
  sandbox. They never match a sandboxed program.

## Know what your programs will do

[compat.md](compat.md) describes particular programs, with the versions
that were tested. In short:

| Kind of program | What happens |
|---|---|
| Programs with their own executable (git's credential helper, `gh`, browsers, mail clients) | They read back what they stored. vaultd asks once for anything else. |
| Chromium, Chrome and Brave | See below. |
| Scripts (anything run by Python, Node or a shell) and `secret-tool` | vaultd asks every time they start, because any program can run them. |
| Flatpak apps that talk to the keyring themselves | vaultd knows them by their app id. |
| Flatpak apps that go through the portal | They get their own key from vaultd once the portal is pointed at it. |
| Programs that speak to KWallet directly (KDE's own, and Chromium and python-keyring on Plasma) | vaultd answers them once the front end runs with `--kwallet`. See below. |
| AppImages | vaultd asks every time they start. |
| A packaged program started with `LD_PRELOAD` or `LD_LIBRARY_PATH` at a library in your home directory | vaultd asks every time. `vaultctl whoami`, run the same way, shows the flag `injected-file`. Start the program without the library, or install the library where only root can write. |

For a Flatpak app, the prompt says that the name is the sandbox's own
claim.

An AppImage runs from a mount that the AppImage's launcher serves. The file
vaultd could look at proves nothing about what is running.

### Chromium, Chrome and Brave

These browsers keep one key in the keyring and do not wait for an
answer. If the browser is refused or left waiting, it starts without the
key and drops the cookies and passwords it can no longer read.

- A browser that stored its key in vaultd itself is never asked.
- A browser whose key was brought over from another keyring needs the
  permission that `vaultctl import` offers. See
  [switching.md](switching.md#let-browsers-and-the-portal-read-their-keys).

### Answer for KWallet

Copy the two bus files and the drop-in for the front end:

```sh
install -Dm644 -t ~/.local/share/dbus-1/services \
    /usr/share/vaultd/org.kde.kwalletd6.service \
    /usr/share/vaultd/org.kde.kwalletd5.service
install -Dm644 -t ~/.config/systemd/user/vault-session.service.d \
    /usr/share/vaultd/vault-session-kwallet.conf
```

Then log out and in.

Where KDE's own daemon runs, it keeps its names. `vaultctl doctor` says
which program has them.

## Have the system keep the store

By default the core is one of your own programs. This is user mode. The
kernel closes the core to your other programs, but the store's files
belong to you, and so does the unit that starts the core. In user mode a
program running as you can:

- copy the encrypted store and guess at its password elsewhere,
- put an older copy of the store back,
- put a program of its choosing where the core should be.

System mode takes these away.

### Turn system mode on

```sh
sudo vaultd-system on "$USER"
```

This moves the store to `/var/lib/vaultd/<uid>`. From then on a core
that runs as a system user made for this store (`vaultd-<uid>`) keeps
it, for you alone. Nothing you run can then:

- read or change the store's files,
- stop or trace the core,
- listen where your programs and the login look for the core.

The password, the items, the permissions and the audit log are the
same. Four commands now take root as well as the store password. See
[What takes root](#what-takes-root).

The store comes over locked. Log in again or run `vaultctl unlock`. A
session that is running carries on.

### Check it, and turn it off

```sh
vaultctl status
vaultctl doctor
sudo vaultd-system status
sudo vaultd-system off "$USER"
```

| Command | What you see |
|---|---|
| `vaultctl status` | `mode: system` |
| `vaultctl doctor` | the checks for system mode in place of those for user mode |
| `sudo vaultd-system status` | the users whose stores the system keeps |
| `sudo vaultd-system off "$USER"` | the store moves back into your home |

### What takes root

In system mode the core refuses these commands unless root runs them:

| Command | What it leaves behind |
|---|---|
| `vaultctl export`, with or without `--plain` or `--passphrase` | a copy of the store, SSH keys included |
| `vaultctl import`, from a backup or from another keyring | items and permissions |
| `vaultctl grant add` | a standing permission for a program |
| `vaultctl policy set` | a changed policy |

Run them with `sudo` and `--owner`, which takes your user name or
number:

```sh
sudo vaultctl --owner "$USER" policy set policy.toml
sudo vaultctl --owner "$USER" grant add --exe /usr/bin/gh --collection default --ops read
```

`vaultctl` still asks for the store password. Root and the password are
both needed.

Without `sudo` the core answers:

```
this store is in system mode, so this must be run as root: sudo vaultctl --owner USER ...
```

The store password is what a look-alike of the prompt collects. With
this rule the password alone gives no copy of the store, no permission
by path and no changed policy.

To bring over another keyring with `vaultctl import
--from-secret-service`, do it before you turn system mode on.

### Use a separate store password

In system mode, the recommended setup is a store password that differs
from your login password. Programs that steal passwords ask for the
login password. With a separate store password that gets them nothing
from the store.

```sh
vaultctl passwd
```

The PAM module unlocks with the login password, so the store is no
longer unlocked at login. The first use after login asks for the store
password.

Leave the `pam_vaultd.so` lines out of your PAM files, or take them out
again. With them, every login tries the login password on a locked
store, and the core counts that as a wrong password.

You can also keep one password for both and have the store unlock at
login. In user mode nothing changes.

### What system mode does not change

- The password alone still does two things. It unlocks the store and
  reads the secrets it holds through a direct connection, as `vaultctl`
  does. It answers a prompt in your place. An answer given that way
  lasts until the store locks at most. If you type the password into a
  window that only looks like the prompt, that program can do both.
- A program that already has a permission can still be used by another
  program of yours.
- A request that arrives over the message bus still carries a name that
  a program can borrow.

The [README](../README.md#security-model) lists what each mode gives.

### Backups in system mode

In system mode root takes the backup. The store password is still
asked.

```sh
sudo vaultctl --owner "$USER" export /root/backup.vaultd
sudo vaultctl --owner "$USER" import /root/backup.vaultd
```

The file belongs to root. Only root can copy the store's files
themselves.

## Troubleshoot

Start with these.

| Command | What it looks at |
|---|---|
| `vaultctl doctor` | The install: which program has the keyring's name, the units, the core, PAM, the portal. |
| `vaultctl check` | The store: every item reads back, the index and the audit log are whole. |
| `vaultctl audit tail` | What was asked and how it was answered. |
| `journalctl --user -u vaultd -u vault-session` | The logs of the core and the front end in user mode. |
| `journalctl -u "vaultd@$(id -u)"` | The log of the core in system mode. |

```sh
vaultctl doctor
vaultctl check
vaultctl audit tail
journalctl --user -u vaultd -u vault-session
journalctl -u "vaultd@$(id -u)"
```
