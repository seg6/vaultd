# Using vaultd

This guide is for day-to-day use, once vaultd is installed and running
as your keyring. To install it, see the [README](../README.md#install).
`vaultctl setup` moves you over from the keyring you had before, and
[switching.md](switching.md) explains what it does.

What you can do here:

- [Check the install](#check-the-install)
- [Unlock the store](#unlock-the-store), at login or by hand
- [Recover from a lost password](#recover-from-a-lost-password)
- [Use a security key](#use-a-security-key), for the store, its prompts
  and [polkit](#authenticate-to-polkit-the-same-way)
- [Connect a personal secret](#connect-a-personal-secret) to an application's lookup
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

`vaultctl doctor` looks over the installation and reports anything that
needs attention. It only looks and changes nothing, so you can run it
whenever you like.

```sh
vaultctl doctor
```

It prints a line for each problem and each note it finds, followed by a
count:

```
problem  vaultd  exits at startup: /usr/bin/vaultd has no file capabilities
                 fix: sudo setcap ...
note     login   login does not unlock the store

1 problem, 1 note, 10 ok. All checks: vaultctl doctor -v
```

A `fix:` line gives the command to run. `vaultctl doctor -v` lists every
check, including the ones that passed, and explains each finding. When
`doctor` finds a problem, it exits with a failure.

## Unlock the store

The store has a single password, and while the store is locked nothing
in it can be read. You don't have to unlock it ahead of time: the first
program that needs a secret brings up a prompt that asks for the
password.

### Unlock at login

If your store password is the same as your login password, the PAM
module `pam_vaultd.so` can open the store while you log in, and you are
not asked for it again. Setting this up takes five steps.

1. Set the store password to your login password.

   ```sh
   vaultctl passwd
   ```

2. Read the example file, which says which line goes into which PAM
   file.

   ```sh
   less /usr/share/vaultd/vaultd.example
   ```

3. As root, add these three lines to the PAM file of your login manager
   (`/etc/pam.d/gdm-password`, `sddm`, `ly`, `login` and so on). Put
   each line after the lines of its kind that are already there. The
   `password` line goes after the module that changes the login
   password, which is `pam_unix.so`, often reached through an `include`.

   ```
   -auth      optional  pam_vaultd.so
   -session   optional  pam_vaultd.so
   -password  optional  pam_vaultd.so
   ```

4. As root, add the `auth` line to the PAM file of your screen locker
   (`/etc/pam.d/swaylock`, `hyprlock` and so on), after the lines that
   are already there.

   ```
   -auth      optional  pam_vaultd.so
   ```

5. Log out and back in, then check the result. The `state` line should
   say that the store is unlocked.

   ```sh
   vaultctl status
   ```

The module can neither fail a login nor hold one up. If anything goes
wrong, the store stays locked and vaultd asks for the password the first
time a program needs it. Once the lines are in place, changing your
login password with `passwd` changes the store password along with it.

In system mode the recommended setup is a store password that differs
from your login password, and with it the store stays locked at login.
[Use a separate store password](#use-a-separate-store-password) explains
this.

Some distributions lay out their PAM files differently and need an
extra step:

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

`unlock` asks for the store password. `status` shows the state of the
store, the mode vaultd runs in, and how many collections and items the
store holds.

### When the store locks by itself

The store also locks without being told to, at these times:

- before the machine suspends or hibernates,
- when you log out,
- when `vault-session` is stopped.

If your screen locker's PAM file has the `auth` line, unlocking the
screen opens the store again.

You can turn off locking on suspend and on logout. Run `systemctl --user
edit vault-session.service` and give `vault-session` the option
`--keep-open-on-sleep`, `--keep-open-on-exit` or both:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/vault-session --keep-open-on-sleep --keep-open-on-exit
```

If you also run the front end with `--kwallet`, keep that option on the
same line. Then restart the service:

```sh
systemctl --user restart vault-session.service
```

## Recovery delivery

`init`, the creation step of `setup` and `recovery rotate` ask before
displaying the code on the controlling terminal. Save it before pressing
Enter. A terminal recorder may still capture the display. Without a terminal,
pass an open writable descriptor numbered 3 or higher. The destination
must be separate from standard streams and the password descriptor.
`--yes` does not choose a destination. For a new store with a password
already available on descriptor 4, use a protected, new file.

```sh
(umask 077; set -C; vaultctl --no-input --password-fd 4 --recovery-fd 3 init 3>recovery.txt)
```

The descriptor receives the code and a newline. Move it to secure storage.
If delivery fails after the change, use another credential and rotate again.
If the connection drops before acknowledgement, check the vault first.
The client never retries an uncertain change.

## Recover from a lost password

When you ran `vaultctl init`, it displayed a recovery code, and that was
the only time it showed it. With the code you can open the store and
set a new password:

```sh
vaultctl unlock --recovery
vaultctl passwd --recovery
```

The first command unlocks the store silently. The second sets a new
password. Plain `unlock` on an open vault does nothing. Explicit key,
recovery and descriptor-based unlocks still verify the credential.
`unlock --if-locked` skips input when the vault is already open.

The code keeps working after that. If it may have been seen, or you no
longer have it, replace it while you know the password:

```sh
vaultctl recovery rotate
```

This displays a new code once and the old one stops unlocking the
store. An older copy of the database, such as a backup of the file
itself, is still opened by the old code.

Without either the password or the code, nobody can open the store, so
keep the code somewhere other than this machine.

## Use a security key

A FIDO2 key with hmac-secret can unlock the store and answer prompts.
The key verifies you with a PIN or a built-in method such as Face ID or a
fingerprint. List connected devices separately from enrolled credentials.

```sh
vaultctl key devices
vaultctl key list
```

With several devices connected, choose the new one explicitly. The name
you give a credential is only a label. For example, to authorize the change
with an enrolled YubiKey and register nod in system mode, run

```sh
sudo vaultctl --owner "$USER" key add nod --device nod --approve-with yubikey
vaultctl key test --device nod
```

In user mode omit `sudo` and `--owner "$USER"`. The store's approval policy
still applies. A password may be required to unlock first. Open nod on your
phone and approve twice, once to register and once to verify. Both steps
use the same open device. If a selector matches multiple devices, use the
current path from `vaultctl key devices`. Paths can change on reconnect.

Adding a key makes it the default. A later successful verification with
another key moves the preference to that key. `vaultctl unlock --key`
tries the preferred connected model. Use `vaultctl unlock --key --device nod` to choose nod instead.
A device name is a routing hint. A credential must still verify. Matching
models and tied last-use times require a choice. On the desktop, choose
another device below the animation to cancel the current request and
start a new one. PINs stay with the original device.

`vaultctl keys list` also lists credentials. For removal, select an
approver with `key delete KEY --approve-with DEVICE`. When possible the
default is a different enrolled model. A locked store with records from
an earlier release may need one ordinary unlock to refresh the model
information available to PAM.

### Answer with the key only

```sh
vaultctl key approval touch
```

From then on prompts, `vaultctl consent allow` and everything that
asked for the password a moment before take a touch instead. The
password still unlocks the store, and does nothing else. A window that
looks like the prompt gets your password, and the password is no longer
enough to read secrets or answer prompts.

The recovery code counts as a key, for when you lose yours. Add a second
key if you have one. `vaultctl key approval password` goes back to the
password. To replace a lost key, use `vaultctl key add --recovery`, then
`vaultctl key delete OLD_KEY --recovery`. You can also use
`vaultctl key approval password --recovery`. Removing the last key disables global
touch consent. If a policy rule requires touch, enroll another key or change
that rule first. In system mode run these commands as root with `--owner`.

A rule can also ask for a key for some items only, with
`level = "touch"`; see [rule fields](#rule-fields).

In system mode the core needs to be let at the key. Run
`sudo vaultd-system on "$USER"` once more after installing this version,
restart the core with `sudo systemctl restart "vaultd@$(id -u).service"`,
and plug the key in again.

### Authenticate to polkit the same way

`vault-polkit-agent` answers polkit with the same prompt: `pkexec`,
system services, and apps that ask polkit to check it is you. It
replaces the desktop's own agent, since only one serves a session.
Stop that one from starting (on Hyprland, remove its `exec-once`
line), then:

```sh
systemctl --user enable --now vault-polkit-agent
```

What the prompt asks for is what PAM asks for in `/etc/pam.d/polkit-1`.
In system mode, use the vault's enrolled key for polkit and sudo while
leaving the vault locked. Place this line before the existing password
authentication step in each service's PAM configuration.

```
auth       sufficient   pam_vaultd.so key verify_only
```

Use `pam_vaultd.so key` without `verify_only` for login and screen unlock
when those should open the vault. After upgrading an existing vault,
unlock it once to prepare verification for use while locked.

For keys registered separately with pam_u2f, the corresponding setup is

```
auth       sufficient   pam_u2f.so cue
auth       include      system-auth
```

The key is registered for pam_u2f with `pamu2fcfg`, apart from vaultd's
own. To try the agent beside the desktop's, run it for one shell only:

```sh
vault-polkit-agent --process $$ &
pkexec true
```

## Connect a personal secret

Open **Vault Desktop** from the application menu or run `vault-desktop`.
It uses the same vault as `vaultctl`. If the vault has an enrolled key and
Linux detects a FIDO device, the desktop prompts for a touch or fingerprint
first. The vault checks that the key belongs to it. A PIN field appears only
when the key needs it. If no device is detected, use the password or choose
**Use security key** after plugging it in. A vault that requires key approval
still asks for the key after a password unlock.

The desktop locks after five minutes without input, or after eight hours
even if you stay active. Typing, scrolling and clicking in the focused window
count. Mouse movement, polling and application requests do not. In **Settings**
choose 1, 5, 15 or 30 minutes and configure locks on screen lock and suspend.
Saving requires verification and ends other desktop sessions for this vault.

- **Lock desktop** or `Ctrl+Shift+L` clears drafts and ends this window's session.
  Other applications can continue using the vault.
- **Lock vault** or `Ctrl+L` locks the whole vault. The session service also
  locks it on suspend by default, independently of the desktop switch.
- By default a reveal or a connection requires verification each time.
  **Reuse for 1 minute** accepts a verification from the previous 60 seconds
  for the selected category. Activity never restarts that minute. Replacing
  or deleting a value, removing access and changing settings always require
  a new verification.

For a custom screen locker that does not report a lock through logind or
the screensaver service, run this from its lock hook on your session bus.
It only asks listening desktop windows to lock.

```sh
dbus-send --session --type=signal /org/vaultd/Desktop org.vaultd.Desktop.ScreenLocked
```

1. Select **New secret**, choose **API token** or **Password**, give it a
   name and enter a single line of up to 1024 bytes. Select **Create secret**.
   For an existing personal item, select it and choose **Use with**.
2. Enter the executable that asks the keyring, such as `gh`. Choose
   **Detect lookup**. You have 60 seconds to make the app ask. Choose a
   read operation that won't create or replace a credential. For GitHub CLI,
   run `gh auth token --hostname github.com >/dev/null`. The first request
   should fail if there is no token. The redirection keeps any token off
   the terminal.
3. Select **Review connection** for the request you recognize. Check the
   executable, collection, account and service. An empty attribute counts.
   An omitted attribute means something different. The optional service
   or username you entered when saving the item is for your reference.
4. Choose **One read**, **Until vault locks**, **Until revoked** or
   **Use existing policy**. Select **Connect**. In system mode the desktop
   uses existing policy. Approve access at the usual prompt if asked.
5. Repeat the same action in the app. **Secret released** means vaultd
   returned the item to that process after a matching search. The remote
   service still has to accept it. Some clients read more than once.

A connection answers a search only while the vault is unlocked. It requires
the same app identity, search scope and exact set of attributes. It persists
across locks. Access is a separate decision. A read grant covers the item
even if the app asks for it another way. One read can go to the next process
of that app and expires on lock if unused. No choice here grants writes.

If nothing appears, check whether the app actually asked Secret Service.
An environment token, local configuration or existing keyring entry can
satisfy the request first. Some apps send a helper to ask. Only unmatched
searches with attributes from the selected executable appear here.
Chromium Safe Storage and portal keys stay private. A connected lookup
that also matches a stored credential fails until you resolve the conflict.

In **Applications**, choose the app and open **Lookups**. Select **Manage**
to inspect matches and releases since unlock, test the connection, revoke an
item read grant or disconnect a lookup. **Security** lists all connected
lookups and lets you lock the vault. Disconnecting leaves the secret in
place. Other grants and collection policy can still apply.

In **Check access**, select an application, action and item. The daemon
evaluates a desktop request without reading the secret or changing access.
For a verified portal client you can check retrieval of its own key only.
A reported app ID alone cannot establish access.
**Activity** lists the latest 80 audit events. To change the light or
dark theme for this window, open **Settings**.

In **My secrets**, **New secret** also offers **Secure note**. Enter adds a
line. Input stays masked and the same 1024-byte limit applies. A saved note
opens in its overview. For passwords and tokens, choose **Finish later** if
you only want to save the item.

Select **Reveal** and confirm **Show secret** to read a personal value.
The daemon authorizes and records the read. The window hides the value after
15 seconds, when it loses focus, or when you select **Hide**. **Copy value**
explicitly copies the revealed value and closes the dialog. Clipboard history
may keep the value after the dialog closes or the vault locks.

**Edit** lets you rename the item, update a username or service, or replace
the value. **Delete** asks for confirmation and removes the item's grants
and connected lookups along with the secret. If another client changes the
item first, the desktop clears the stale draft and asks you to review the
current version. Once you submit a change, wait for the result. If the
connection fails, inspect the item before retrying.

Replacement clears
item grants except the read permissions you explicitly keep. Revoke the
old token at its issuer if it should stop working. An app can keep a copy.

## Decide who may read what

A program can read the items it stored itself without being asked, for
as long as it is still the same program. vaultd counts it as the same
program when it comes from the same package or the same Flatpak or
snap, or, for a program outside all of these, when it is the same file.
To read anything else, a program has to ask, and you see a prompt.

An item belongs to the program that last put a secret into it. When
another program replaces that secret, which it has to ask for, the item
is the other program's from then on: the first one, and every program
you let read it before, asks again for that item. A program cannot
leave an item where another will keep its password and read it later.

A permission only records which program vaultd took a request to come
from. It does not wall your programs off from each other. A request
that arrives over the message bus carries the name the bus gives it,
and another program can borrow that name. For secrets that matter, have
vaultd [ask every time](#ask-every-time).

### Answer a prompt

The prompt names the program that is asking, by the name and path the
system has for it, and lists the items it wants. You answer with the
store password and choose how long the answer holds, from the menu above
the password. The last column is the matching value for
`vaultctl consent allow --for`.

| Choice in the prompt | The answer holds | `--for` value |
|---|---|---|
| Allow this time only | for one read | `once` |
| Allow until this program exits | until that process exits | `process` |
| Allow until the store is locked | until the store next locks | `session` |
| Always allow, until revoked | until you revoke it | `persistent` |

Two kinds of program are offered fewer choices:

- A script gets "Allow until this program exits" at most, and vaultd asks again the next
  time the script starts. That is because a script is run by an
  interpreter, and any program can run an interpreter.
- A program that vaultd could not identify properly gets only "Once".
  This is a program that is being debugged, one whose executable was
  deleted, or one that runs in a container it made itself.

### Type the password only into the prompt

Any program running as you can draw a window that looks like the
prompt, and vaultd cannot stop you from typing the password into the
wrong window. So when a prompt appears, ask yourself whether you were
just doing something that needs a secret.

How well the prompt itself is protected depends on the desktop:

| Desktop | How the prompt is shown |
|---|---|
| sway, Hyprland, KDE Plasma and other Wayland desktops with the layer-shell protocol | Above everything. The prompt keeps the keyboard until you answer it or press Escape. A window that opens in the meantime waits behind the prompt and gets nothing you type. |
| GNOME, and any desktop on X11 | As an ordinary window. A window that opens after the prompt can take the keyboard. Look where the cursor is before you type. |

If the overlay gets in your way, you can have the prompt as an ordinary
window on every desktop. Run `systemctl --user edit vaultd.service` and
add:

```ini
[Service]
Environment=VAULT_PROMPT_WINDOW=1
```

### Answer without a display

When there is no display, requests wait until you answer them from a
terminal:

```sh
vaultctl consent list
vaultctl consent allow --for session
vaultctl consent deny
```

`allow` asks for the store password, and without `--for` it gives the
shortest lifetime on offer. While more than one request is waiting,
`allow` and `deny` need the request id that `consent list` prints.

In system mode an answer given from a terminal lasts at most until the
store locks. For a longer one, answer as root:

```sh
sudo vaultctl --owner "$USER" consent allow --for persistent
```

### Check application ownership

```sh
vaultctl app
vaultctl app show helium
vaultctl app item ITEM
vaultctl app activity --item ITEM
vaultctl app activity --after 1642
```

The first command lists owners and programs with grants. Use an executable
path or full identity for ambiguous names. An item has a creator, an owner
and a last secret writer when those are known. Writing a shared credential
keeps its owner and invalidates earlier grants to other programs. A recorded
grant may therefore have stopped working. The activity view counts actual
release records, creations, denials and build approvals across retained history. The number after `--after` is an audit sequence.

A key bound to a specific build stays put if the binary changes at the same
path. Review the old identity and verify the replacement independently.
Run `vaultctl app approve-update ITEM --sha256 FULL_NEW_DIGEST` to move
that private key to the reviewed build. This replaces all grants on the
item with a read grant for that build. Collection permissions and policy
remain in force. See [Who has my keys?](application-experience.md).

A portal row groups keys by the exact key holder and reported app ID.
`portal` means the recognized broker held the portal bus name when observed.
`reported` means that evidence is absent. Neither a friendly name nor an app
ID grants access. `vaultctl app list --brokers` shows underlying holders.
A collection permission is counted once. A lookup connects an exact search
to a credential and can exist without a grant.

```sh
vaultctl app show --portal com.spotify.Client
vaultctl access check helium read ITEM
vaultctl access check --request REQUEST
vaultctl audit --item ITEM --after 100
vaultctl audit show 123
```

The preview evaluates a hypothetical desktop request by default. Use
`--direct` for a direct client. Unknown means the supplied evidence is
insufficient. A live, single-operation request carries its own identity.
No preview reads the secret or consumes a grant. Filtered history returns
the last 20 matches by default. Use `--limit` to change this. Verification
of the retained chain is a separate `audit verify` operation.

### See and revoke permissions

```sh
vaultctl access
vaultctl access show GRANT
vaultctl access revoke GRANT
```

`grant list` shows issued permissions. Policy, ownership or a later write
can still block access. Use `grant revoke` with a unique ID prefix to
remove a permission.

### Let a program in beforehand

You can give a program permission before it first asks. Use `access grant PATH read ITEM` for a single operation. To assign
an unowned private key use `item assign` and review the exact identity.
The older `grant add` interface can still assign an unowned private key
when granting read access.
Verify the executable first. Collection grants never assign ownership.

```sh
vaultctl item assign ITEM --exe /usr/lib/chromium/chromium
vaultctl grant add --exe /usr/bin/gh --collection default --ops read
```

`--exe` takes the program's executable; a launcher script does not
work. Give `--item` an item id, or `--collection` an alias or id.
Without `--ops` the program may read, write and delete.

In system mode `grant add` has to be run as root. See
[What takes root](#what-takes-root).

### Read the audit log

vaultd writes every decision to the audit log. These commands show the
latest records and check the log:

```sh
vaultctl audit tail -n 50
vaultctl audit verify
```

`audit verify` prints the number of records and `chain intact` when no
record was changed or taken out of the middle of the log. It cannot see
records that were removed from the end. The journal keeps a copy of
each record, which `journalctl --user -t vaultd` shows, and
`--with-journal` compares the two:

```sh
vaultctl audit verify --with-journal
```

It fails when the journal saw a record the log no longer has at its
end. In system mode the journal's copy belongs to the core's user, so run
it as root or as a member of the `systemd-journal` group.

## Keep SSH keys in the store

vaultd can hold your SSH keys and act as the agent that `ssh` and `git`
talk to. The core uses a key in the store to sign and never hands the
key out, so a program you allow gets signatures but never the key
itself. While the store is locked, a program gets neither.

Only Ed25519 keys are accepted.

### Add a key

You can make a new key inside the store. The command prints its public
half.

```sh
vaultctl ssh generate --label laptop
```

Or hand over a key you already have:

```sh
vaultctl ssh add ~/.ssh/id_ed25519
```

To print the public keys as lines for `authorized_keys`, GitHub and so
on:

```sh
vaultctl ssh list --public
```

### Point SSH at the agent

Next, print the path of the agent's socket on your machine:

```sh
vaultctl ssh socket
```

In user mode this is a path like `/run/user/1000/vaultd/ssh-agent.sock`.
In system mode the socket is under `/run/vaultd/`. Put that path into
`~/.ssh/config`:

```
Host *
    IdentityAgent /run/user/1000/vaultd/ssh-agent.sock
```

Some programs do not read `ssh_config`. For those, set `SSH_AUTH_SOCK`
to the same path in your shell's start-up file.

### The first signature

The first time `ssh` wants a signature, vaultd asks you. The prompt
says what the signature is for, in a line such as "ssh wants to log in
as git with it". "Allow until the store is locked" is the usual answer.

Once a key works from the store, delete its file. As long as the file
is there, every program can still read the key from it.

### Sign git commits

```sh
git config --global gpg.format ssh
git config --global user.signingkey "key::$(vaultctl ssh list --public | head -n1 | cut -d' ' -f1,2)"
git config --global commit.gpgsign true
```

The second command uses the first key that `ssh list --public` prints.

git runs `ssh-keygen` to sign, and `ssh-keygen` finds the agent through
`SSH_AUTH_SOCK`, so that variable has to be set wherever git runs. If
`gpg.ssh.program` points at another agent's signing program, unset it.

### Coming from another agent

An agent you used before, such as 1Password's, `ssh-agent` or GNOME
Keyring's, keeps working for as long as `ssh` is pointed at it.
Switching to vaultd means pointing `ssh` at vaultd's agent instead.

A key that exists only inside another agent cannot be copied out of it.
For such a key, make a new one in vaultd and add its public half
wherever the old one is registered.

## Keep git's HTTPS passwords in the store

```sh
git config --global credential.helper vaultd
```

With this setting git keeps the passwords and tokens of HTTPS remotes
in the store, through `git-credential-vaultd`. git asks you for a
password once, the helper stores the answer, and later reads need no
prompt.

Where a remote accepts an SSH key, the key is the stronger choice,
because any program can ask git for a token that git can read.

## Keep Docker's registry logins in the store

Set the helper in `~/.docker/config.json`:

```json
{ "credsStore": "vaultd" }
```

`docker login` then keeps the login in the store, through
`docker-credential-vaultd`, instead of in that file. Podman, Buildah and
Skopeo read the same setting. Logins that the file already holds stay
there until you log in again or remove them from it.

When the store is locked, `docker login`, `docker pull` from a private
registry and `docker logout` ask for it to be unlocked.

## Run a command with a secret

`vaultctl run` starts a command with a secret in its environment, so
the secret never appears in an argument, in a file or in your shell
history.

```sh
vaultctl run -e GITHUB_TOKEN=service=github,user=ada -- gh release list
```

`-e` takes `NAME=ITEM`, where `ITEM` is an item id or attributes
written as `key=value,key=value`. `vaultctl run` exits with the
command's exit status.

A project's variables can live in a file, in the `.env` form many tools
read. A value that starts with `vault:` names an item, and any other
value is set as written, so the file holds no secrets and can be
committed:

```sh
# .env
DATABASE_HOST=localhost
DATABASE_PASSWORD=vault:service=postgres,user=app
export API_TOKEN="vault:4f1c2a9b0d3e"
```

```sh
vaultctl run --env-file .env -- npm run dev
```

`-e` wins over the file for the same name. For a program that reads its
password from its input, `--stdin ITEM` gives it the secret there,
followed by the end of the input:

```sh
vaultctl run --stdin service=backup -- restic -r /srv/restic snapshots --password-file /dev/stdin
```

`vaultctl run` asks for the store password every time. For a job that
runs while nobody is there, give the job's program a permission instead
(`vaultctl grant add --exe ...`) and have the program read the item
itself.

## Run a program away from the store

vaultd tells programs apart and asks before it hands out a secret, but
a program you run still reaches the core, the session bus and the SSH
agent, and runs as you. For a program you do not trust, such as a
dependency's install script or a tool you are trying out, you can take
those away from it with [bubblewrap](https://github.com/containers/bubblewrap):

```bash
#!/bin/bash
# nokeys: run a program where it cannot reach vaultd, the keyring or an
# SSH agent. Usage: nokeys COMMAND [ARG...]
set -euo pipefail
runtime=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
args=(--dev-bind / / --ro-bind "$HOME" "$HOME" --bind "$PWD" "$PWD")
# The store's files in user mode, the core's sockets in either mode, the
# session bus and the agents of the session: all under these.
for dir in "$HOME/.local/share/vaultd" "$runtime" /run/vaultd; do
    if [[ -d $dir ]]; then
        args+=(--tmpfs "$dir")
    fi
done
# An agent whose socket lives somewhere else, such as a password manager's.
if [[ -S ${SSH_AUTH_SOCK:-} ]]; then
    args+=(--ro-bind /dev/null "$SSH_AUTH_SOCK")
fi
args+=(--unshare-pid --proc /proc --new-session --die-with-parent
    --unsetenv DBUS_SESSION_BUS_ADDRESS --unsetenv SSH_AUTH_SOCK)
exec bwrap "${args[@]}" -- "$@"
```

Save it as `~/.local/bin/nokeys`, make it executable, and run the
program through it:

```sh
nokeys npm install
```

Inside, the program finds:

- no core socket, in user mode or system mode, so `vaultctl` and the
  helpers say vaultd is not running
- no session bus, so no Secret Service, KWallet or portal
- no SSH agent, neither vaultd's nor one whose socket is elsewhere
- no other process: it sees only its own, so it cannot read another
  program's memory
- your home directory read-only, except the directory you ran it from,
  so it cannot change your shell's startup files to run something
  outside the jail later
- its own session, so it cannot type into your terminal

The network is left as it is. A program that needs the Wayland display
gets it back with one more argument after the `--tmpfs` of the runtime
directory:

```bash
args+=(--ro-bind "$runtime/$WAYLAND_DISPLAY" "$runtime/$WAYLAND_DISPLAY")
```

A program on the display can draw a window that looks like vault-prompt,
so a program that does not need the display is better off without it.
Sockets in the abstract namespace are not files, and the jail does not
hide them. One is the session bus where `DBUS_SESSION_BUS_ADDRESS`
starts with `unix:abstract=`. Adding `--unshare-net` hides them, and
the network with them.

## Store and read secrets by hand

```sh
echo -n hunter2 | vaultctl item add --label Mail -a service=mail -a user=ada
vaultctl item search -a service=mail
vaultctl item reveal ITEM
vaultctl item list
vaultctl collection list
```

`item add` reads the secret from standard input, or asks for it when
run on a terminal, and prints the id of the new item. `item get` writes exact bytes to a pipe or file. Use `item reveal` to
display escaped text or a binary size on the controlling terminal.

### Personal credentials from the CLI

```sh
vaultctl item create "GitHub token" --kind token --print-id
vaultctl item connect ITEM --exe /usr/bin/gh
vaultctl app show gh
vaultctl item replace ITEM
vaultctl item disconnect LOOKUP
```

Trigger the application's lookup while the second command waits. Review
the observed attributes and collection. The application may need to retry.
By default the connection adds no permission. Existing policy and grants
apply. Use `--read session` to request read access as part of the connection.
Replacement retires item grants unless you select eligible read grants
with `--keep GRANT`. Disconnect leaves permissions in place unless you
include `--revoke GRANT`. In system mode, granting or preserving access
requires an administrator.

### Scripts

Use `--json` on structured reads for full IDs. `--no-input` disables terminal
questions and security key gestures. A successful command exits 0, including
a preview that predicts denial. An operational failure exits 1 and a syntax
error exits 2. `run` preserves the child status. Raw streams such as
`item get`, `policy show` and exports have their own formats.

`vaultctl` asks for the store password whenever it reads a secret.
vaultd never gives `vaultctl` a standing permission, because any
program can run it.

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

A backup holds every item, along with the permissions and the policy.
Restored into a new store, it brings back every item. Restored into a
store that has changed since, it undoes nothing.

Make a backup before an upgrade, and keep one off this machine.

In system mode `export` and `import` have to be run as root. See
[Backups in system mode](#backups-in-system-mode).

If you are leaving vaultd, or want to look at what the store holds, you
can write every secret out in the clear:

```sh
vaultctl export --plain everything.json
```

[backup.md](backup.md) has the details and both file formats.

## Write policy

Permissions say what a particular program may do. Policy decides what
happens when a program has no permission: vaultd asks you, refuses, or
lets the program in. Policy also limits how long an answer may hold.

### Show and replace the policy

To change the policy, first write the current one to a file:

```sh
vaultctl policy show > policy.toml
```

Edit `policy.toml`, then load it:

```sh
vaultctl policy set policy.toml
```

`policy set` replaces the whole list of rules, so start from what
`policy show` printed and put new rules above the existing ones.

A file with a mistake in it changes nothing. A file without rules is
refused unless you pass `--allow-empty`. With no rules, only the
built-in fallback is left, and it asks for the password every time and
remembers nothing.

In system mode `policy set` has to be run as root. See
[What takes root](#what-takes-root).

### How vaultd applies the rules

Policy is an ordered list of rules. For each request the core goes
through these steps in order:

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

A rule matches a request when every match field it has matches. A field
that is left out matches everything, and an empty list is an error.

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
| `level` | `password` or `touch` | how you confirm an `ask`. `password` is the default. `touch` takes a security key, and the store needs one first. Where `vaultctl key approval touch`, everything takes a touch. |
| `max_lifetime` | `once`, `process`, `session` or `persistent` | the longest an answer to an `ask` may hold. The default is `once`. Under `ask-always` an answer always holds for one use. |
| `notify` | `true` or `false` | marks the record in the audit log and shows a desktop notification. The same notification is not repeated within ten minutes. |

[design.md](design.md) section 7 describes each field in full.

### Examples

This rule gives programs that vaultd cannot identify nothing, without a
prompt:

```toml
[[rule]]
subject.class = ["opaque"]
action = "deny"
```

This one keeps scripts and unidentified programs from ever reading the
collection with the alias `work`:

```toml
[[rule]]
subject.class = ["interpreter", "opaque"]
object.collection = ["work"]
action = "deny"
```

A collection with that alias is made like this:

```sh
vaultctl collection create Work --alias work
```

This rule lets one package read the default collection without being
asked:

```toml
[[rule]]
subject.package = ["git"]
object.collection = ["default"]
op = ["read"]
action = "allow"
```

Such a rule is wider than `grant add`. `grant add` names one item or
one collection for one program, while the rule holds for every program
the package installs.

To make sure no answer holds for longer than until the store locks,
change this line in the first rule that `policy show` prints

```toml
max_lifetime = "persistent"
```

to

```toml
max_lifetime = "session"
```

### Ask every time

Put secrets that matter in a collection with an `ask-always` rule, and
vaultd asks for every read of an item in it.

This matters because a standing permission can be borrowed. A request
that arrives over the message bus is attributed to the program the bus
names, and another program can take that name. Under `ask-always` no
standing permission counts, not even the permission of the program that
stored the item, so a borrowed permission releases nothing until you
answer a prompt.

First make the collection:

```sh
vaultctl collection create Bank --alias bank
```

Then have everything in it ask every time:

```toml
[[rule]]
object.collection = ["bank"]
action = "ask-always"
```

Or have only the requests that come through the front end ask every
time, so that a program that talks to the core itself keeps its
permissions:

```toml
[[rule]]
object.collection = ["bank"]
channel = ["relayed"]
action = "ask-always"
```

An `ask-always` rule holds wherever it stands in the list, and an
`allow` rule above it does not get around it.

What to expect from such a collection:

- The prompt offers "Once" and nothing longer.
- Every read costs a prompt. A program that reads its secret every time
  it starts, such as a browser or a mail client, prompts every time it
  starts.
- `vaultctl` reads such an item as it reads any other, with the store
  password.
- Anyone who has the store password can answer the prompt. See
  [Type the password only into the prompt](#type-the-password-only-into-the-prompt).

### Before you write a rule that names a program

- Refuse by class or by collection, never by name. A rule on a package,
  a path or an app id only matches a program that vaultd could
  identify, and a program it could not identify (class `opaque`) is not
  matched. A `deny` on `subject.exe` therefore does not keep out a copy
  of that program that is run in a way that hides what it is. The first
  two examples above are the kind of rule that holds.
- An `allow` on an app id lets in any program that claims to be that
  app. A Flatpak or Snap program is whatever its sandbox says it is,
  and any program can build a sandbox. The safer way to let a sandboxed
  app in is to be asked once and say yes. Use an `allow` rule on
  `subject.app_id` only for a collection you would not mind any program
  reading.
- `subject.package` and `subject.exe` are for programs outside a
  sandbox. They never match a sandboxed program.

## Know what your programs will do

[compat.md](compat.md) describes particular programs, together with the
versions that were tested. In short:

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
| A packaged program started with `LD_PRELOAD` or `LD_AUDIT` naming a path that is not a file of the system, such as `/proc/self/fd/3` | vaultd asks every time, and `vaultctl whoami` shows the flag `preload`. A library named without a path, which the loader finds among the system's, does not count. |

For a Flatpak app, the prompt names the app id and says that it comes
from the app's sandbox and is not verified.

AppImages are asked every time because an AppImage runs from a mount
that the AppImage's launcher serves, so the file vaultd could look at
proves nothing about what is running.

### Chromium, Chrome and Brave

These browsers keep one key in the keyring and do not wait for an
answer when they ask for it. If the browser is refused or left waiting,
it starts without the key and drops the cookies and passwords it can no
longer read.

A recognized browser normally reads its own key under its creator grant.
Two apps using the same Chromium Safe Storage attributes get separate
keys when vaultd can tell their executables apart. A generic Electron
runtime or a process that has lost its identity cannot acquire a key.
Stop the app before investigating a missing key to protect the profile.

A private key imported without an owner needs an explicit assignment.
Verify which app created it before accepting a suggested owner. See
[switching.md](switching.md#let-browsers-and-the-portal-read-their-keys).

### Answer for KWallet

For vaultd to answer programs that speak to KWallet directly, copy the
two bus files and the drop-in for the front end:

```sh
install -Dm644 -t ~/.local/share/dbus-1/services \
    /usr/share/vaultd/org.kde.kwalletd6.service \
    /usr/share/vaultd/org.kde.kwalletd5.service
install -Dm644 -t ~/.config/systemd/user/vault-session.service.d \
    /usr/share/vaultd/vault-session-kwallet.conf
```

Then log out and back in.

Where KDE's own daemon runs, it keeps its names. `vaultctl doctor` says
which program has them.

## Have the system keep the store

By default the core is one of your own programs, which is called user
mode. The kernel closes the core to your other programs, but the
store's files belong to you, and so does the unit that starts the core.
That leaves any program running as you able to:

- copy the encrypted store and guess at its password elsewhere,
- put an older copy of the store back,
- put a program of its choosing where the core should be.

System mode takes these away.

### Turn system mode on

```sh
sudo vaultd-system on "$USER"
```

This moves the store to `/var/lib/vaultd/<uid>`. From then on the store
is kept, for you alone, by a core that runs as a system user made for
this store (`vaultd-<uid>`). After that, nothing you run can:

- read or change the store's files,
- stop or trace the core,
- listen where your programs and the login look for the core.

The password, the items, the permissions and the audit log stay the
same. Four commands now take root as well as the store password; they
are listed under [What takes root](#what-takes-root).

The store comes over locked, so log in again or run `vaultctl unlock`.
A session that is already running carries on.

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
| `vaultctl app approve-update` | a new build associated with a private key |
| `vaultctl key add`, `key rm`, `key consent` | changes to keys or touch consent |

Run them with `sudo` and `--owner`, which takes your user name or
number:

```sh
sudo vaultctl --owner "$USER" policy set policy.toml
sudo vaultctl --owner "$USER" grant add --exe /usr/bin/gh --collection default --ops read
```

`vaultctl` still asks for the store password, so both root and the
password are needed. Without `sudo` the core answers:

```
this store is in system mode, so this must be run as root: sudo vaultctl --owner USER ...
```

The reason for this rule is that the store password is exactly what a
look-alike of the prompt collects. With the rule in place, the password
alone gives no copy of the store, no permission by path and no changed
policy.

If you want to bring over another keyring with `vaultctl import
--from-secret-service`, do it before you turn system mode on.

### Use a separate store password

In system mode the recommended setup is a store password that differs
from your login password. Programs that steal passwords ask for the
login password, and with a separate store password that gets them
nothing from the store.

```sh
vaultctl passwd
```

The PAM module unlocks with the login password, so the store is no
longer unlocked at login, and the first use after login asks for the
store password.

Leave the `pam_vaultd.so` lines out of your PAM files, or take them out
again. If they stay, every login tries the login password on a locked
store, and the core counts that as a wrong password.

You can also keep one password for both and have the store unlock at
login. In user mode nothing changes.

### What system mode does not change

- The password alone can still do two things. It unlocks the store and
  reads the secrets it holds over a direct connection, as `vaultctl`
  does. It also answers a prompt in your place, though an answer given
  that way lasts at most until the store locks. If you type the
  password into a window that only looks like the prompt, the program
  behind that window can do both. With
  [a security key](#answer-with-the-key-only) for consent it can do
  neither.
- A program that already has a permission can still be used by another
  program of yours.
- A request that arrives over the message bus still carries a name that
  a program can borrow.

[security.md](security.md) lists what each mode gives.

### Backups in system mode

In system mode root takes the backup, and the store password is still
asked for:

```sh
sudo vaultctl --owner "$USER" export /root/backup.vaultd
sudo vaultctl --owner "$USER" import /root/backup.vaultd
```

The file belongs to root, and only root can copy the store's files
themselves.

## Troubleshoot

When something does not work, start with these commands:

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
