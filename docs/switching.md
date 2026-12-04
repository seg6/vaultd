# Switching to vaultd from another keyring

This document moves you from GNOME Keyring, KWallet, oo7 or another
keyring to vaultd, and back if you want.

A desktop has one keyring that programs talk to. It is the program that
owns the name `org.freedesktop.secrets` on the session bus. Switching has
three parts, in this order:

1. Import what the old keyring holds.
2. Stop the old keyring from starting.
3. Let vaultd take the name.

None of this changes or deletes anything in the old keyring, so you can
go back.

## Before you start

Install vaultd as the [README](../README.md#install) describes. Then
find out which keyring runs now.

```sh
busctl --user status org.freedesktop.secrets | grep -E '^(PID|Comm)='
```

The `Comm=` line names the program. Follow the procedure for it:

- [From GNOME Keyring](#from-gnome-keyring)
- [From oo7](#from-oo7)
- [From KWallet](#from-kwallet)
- [From KeePassXC](#from-keepassxc)
- [From a desktop without its own keyring](#from-a-desktop-without-its-own-keyring)

You do every step as your own user. You undo a step by deleting the file
it wrote or by running the opposite command. Only PAM lines need root,
and the old keyring's PAM lines can stay.

### What was tested

The steps come from each project's source and packaging: gnome-keyring
51.1, oo7 0.7.3, and KDE Frameworks 6 with `ksecretd`.

| Steps | Tested, there and back, on |
|---|---|
| The bus file | Fedora 45 |
| oo7, and gnome-keyring installed beside it | Fedora 45 |
| GNOME Keyring | Ubuntu 26.04 (gnome-keyring 50) |
| KWallet, the `apiEnabled` setting | Debian 13 (Frameworks 6.13) |
| KWallet, the `KSecretD` setting | not tested |

[compat.md](compat.md) has the details. The check at the end of
[Turn vaultd on](#turn-vaultd-on) tells you whether the switch worked on
your machine.

## Import the old keyring

Every procedure below starts with this. Do it while the old keyring
still runs.

```sh
systemctl --user enable --now vaultd.socket
vaultctl init
vaultctl import --from-secret-service
```

The first command starts vaultd's core and nothing else. The old keyring
keeps the name. `vaultctl init` creates the store, asks for a new
password and prints the recovery code once. Run it only if you have no
store yet.

`import` asks for the store password. It then reads every collection and
item the old keyring has: labels, attributes, secrets and the times the
old keyring recorded. If the old keyring is locked, or protects some
items separately, the old keyring shows its window to unlock them.
`import` waits for it.

`import` prints what it added, for example `Added 41 items and 2
collections.` It lists anything it could not read under `Not brought
over:`, with the old keyring's reason. If it lists anything, it exits
with a failure. Everything else is in the store all the same.

You can run `import` again at any time. It adds only what the store does
not have yet from that keyring. It never changes an item that is already
in the store.

These steps are for user mode. In system mode the core refuses `import`
and `grant add` unless root runs them (see
[What takes root](guide.md#what-takes-root)). Import the old keyring
first and turn system mode on afterwards.

### What comes over

- The old keyring's default collection (GNOME's "Login", the default
  wallet) goes into the store's default collection. Programs look there.
- Other collections come over under their labels.
- Attributes are kept exactly. Programs find their items by them.

### What does not come over

- The collection that some keyrings keep in memory for one login.
- An item, when the store already has a different item with exactly the
  same attributes. The item in the store was stored since and is the
  newer of the two.
- SSH and GPG keys that the old keyring's agent served. They are not in
  the Secret Service.
- The old keyring's password. It is not in the Secret Service either.

### Let browsers and the portal read their keys

No imported item belongs to a program yet. The first time a program
wants one of its old items, vaultd asks you once and remembers the
answer.

Two kinds of item are keys to data that the program encrypted itself.
These programs do not wait for an answer.

- The key of Chromium, Chrome or Brave. A browser that is refused its
  key starts without it. It then throws away the cookies and passwords
  it can no longer decrypt.
- The keys of sandboxed (Flatpak) programs that keep their own keyring
  file. The desktop portal fetches these keys. If the portal may not
  read a program's old key, the portal is handed a new key, and the new
  key does not open the program's file.

`import` recognises both kinds.

| How you run `import` | What it does |
|---|---|
| On a terminal | It asks, once for each program, whether the browser or the portal may read its keys without being asked. Say yes unless you have a reason not to. |
| With `--allow-known` | It answers yes without asking. |
| In a script, without `--allow-known` | It prints the commands and gives no permission. |

The printed commands look like this.

```sh
vaultctl grant add --exe /usr/lib/chromium/chromium --item 788a159621ce…
```

The same command lets any other program in beforehand. `--exe` takes the
path of the program's executable. A launcher script does not work. Give
it `--item` or `--collection`.

```sh
vaultctl grant list
vaultctl grant revoke 3f9a…
```

`grant list` shows the permissions in force. `grant revoke` takes one
back.

## How a keyring gets started

A keyring is started in up to four ways:

- a service of your user session,
- the message bus, on first use of the name,
- an autostart entry of the desktop,
- a PAM module at login.

Close each one that applies. If one stays open, the old keyring comes
back at the next login and takes the name first.

The message bus matters for every keyring. The bus starts a keyring when
a program asks for the name and no program has it. The file
`org.freedesktop.secrets.service` says which program the bus starts.
gnome-keyring installs one for the whole system. A file of the same name
in your home directory is used in place of the system's file. Every
procedure below puts vaultd's file there.

```sh
install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
    -t ~/.local/share/dbus-1/services
```

From the next login on, the bus starts `vault-session` for that name and
nothing else.

## From GNOME Keyring

GNOME Keyring is started by:

- a socket unit of your user session (enabled for everyone on Arch and
  Debian),
- the bus,
- autostart entries on GNOME, Unity, MATE and Cinnamon,
- `pam_gnome_keyring.so` under GDM and, on some distributions, SDDM.

Step 3 turns off the whole daemon. The daemon also keeps a PKCS#11
certificate store and, in builds before 48 and still on Fedora, an SSH
agent. If you use either, skip step 3 and do the other steps. Whether
the daemon then stays off the name is not tested.

1. Import. See [Import the old keyring](#import-the-old-keyring).

   ```sh
   systemctl --user enable --now vaultd.socket
   vaultctl init
   vaultctl import --from-secret-service
   ```

2. Put vaultd's bus file into your home directory.

   ```sh
   install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
       -t ~/.local/share/dbus-1/services
   ```

3. Mask the units. This also stops the daemon now.

   ```sh
   systemctl --user mask --now gnome-keyring-daemon.socket gnome-keyring-daemon.service
   ```

4. Block the two other names that the bus starts gnome-keyring for.

   ```sh
   for name in org.gnome.keyring org.freedesktop.impl.portal.Secret; do
       printf '[D-BUS Service]\nName=%s\nExec=/bin/false\n' "$name" \
           > ~/.local/share/dbus-1/services/"$name".service
   done
   ```

5. On GNOME, Unity, MATE and Cinnamon only, hide the autostart entry.

   ```sh
   mkdir -p ~/.config/autostart
   printf '[Desktop Entry]\nHidden=true\n' > ~/.config/autostart/gnome-keyring-secrets.desktop
   ```

6. [Turn vaultd on](#turn-vaultd-on).

The PAM lines can stay (`pam_gnome_keyring.so` in `/etc/pam.d`, or
`pam-auth-update` on Debian and Ubuntu). The daemon they start waits for
the session to pick it up and gives up when nothing does. On Ubuntu
26.04 that daemon exits within two minutes of the login and never has
the name. Removing the lines is cleaner and needs root.

GNOME Keyring's files are in `~/.local/share/keyrings`. Nothing here
touches them.

To undo, unmask the units and delete the files that steps 4 and 5
wrote.

```sh
systemctl --user unmask gnome-keyring-daemon.socket gnome-keyring-daemon.service
```

## From oo7

GNOME 51 and Fedora 45 use oo7. It is a service of your user session
that GNOME's session asks for. Since 0.7 the bus does not start it.

1. Import. See [Import the old keyring](#import-the-old-keyring).

   ```sh
   systemctl --user enable --now vaultd.socket
   vaultctl init
   vaultctl import --from-secret-service
   ```

2. Put vaultd's bus file into your home directory. With oo7 0.4 to 0.6
   the bus could start oo7 too, and this file stops that.

   ```sh
   install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
       -t ~/.local/share/dbus-1/services
   ```

3. Mask the service. The second name is an alias that older versions
   were started through.

   ```sh
   systemctl --user mask --now oo7-daemon.service dbus-org.freedesktop.secrets.service
   ```

4. If gnome-keyring is still installed next to oo7, do steps 3 to 5 of
   [From GNOME Keyring](#from-gnome-keyring) as well. The bus can still
   start gnome-keyring.

5. [Turn vaultd on](#turn-vaultd-on).

The PAM lines can stay. `pam_oo7.so` only holds your password for the
daemon to collect and starts nothing.

oo7's files are in `~/.local/share/keyrings/v1`. When oo7 first ran, it
took over gnome-keyring's and KWallet's files and left the originals in
place, each with an empty `.migrated` file beside it.

To undo:

```sh
systemctl --user unmask oo7-daemon.service dbus-org.freedesktop.secrets.service
```

## From KWallet

On Plasma, `pam_kwallet5.so` starts `ksecretd` at login (Frameworks 6.14
and later, `kwalletd6` before). The bus starts either one when a KDE
program asks for its wallet. KWallet has no unit and no autostart entry
to turn off. It has a setting in `~/.config/kwalletrc`.

1. Import. See [Import the old keyring](#import-the-old-keyring).

   ```sh
   systemctl --user enable --now vaultd.socket
   vaultctl init
   vaultctl import --from-secret-service
   ```

2. Put vaultd's bus file into your home directory.

   ```sh
   install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
       -t ~/.local/share/dbus-1/services
   ```

3. Change one of the two settings below.

   Option A, with Frameworks 6.14 or later. This is the way KDE
   documents for using another keyring.

   ```sh
   kwriteconfig6 --file kwalletrc --group KSecretD --key Enabled false
   ```

   `ksecretd` then exits when it is started. `kwalletd6` passes what KDE
   programs ask of the wallet on to the keyring that has the name.

   Option B, on any version since Frameworks 5.97. This keeps KDE
   programs on KWallet and only takes KWallet off the name.

   ```sh
   kwriteconfig6 --file kwalletrc --group org.freedesktop.secrets --key apiEnabled false
   ```

   `kwalletd6` then keeps running, without the name.

4. Log out and in. With option B, `kwalletd6` still has the name in the
   session where you changed the setting.

5. [Turn vaultd on](#turn-vaultd-on).

With option A, vaultd sees `kwalletd6` as the program that asks,
whichever KDE program is behind it. What you allow `kwalletd6`, you
allow all KDE programs.

With either option, an entry that a program stored through KWallet's own
interface, and not through the Secret Service, stays KWallet's business:

- `import` brings such an entry over as an item named after its folder
  and key, with no attributes. No program looks for it in vaultd under
  that name.
- A program that prefers KWallet's own interface on Plasma, as
  python-keyring does, goes on storing in KWallet after the switch.

To have vaultd answer KWallet's own interface as well, see
[Answer for KWallet](guide.md#answer-for-kwallet) in the guide.

The PAM lines can stay. KWallet's files are in
`~/.local/share/kwalletd`.

To undo, run the same command with `true`.

## From KeePassXC

1. Import. See [Import the old keyring](#import-the-old-keyring).

   ```sh
   systemctl --user enable --now vaultd.socket
   vaultctl init
   vaultctl import --from-secret-service
   ```

2. Put vaultd's bus file into your home directory.

   ```sh
   install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
       -t ~/.local/share/dbus-1/services
   ```

3. In KeePassXC's settings, turn off "Enable KeePassXC Freedesktop.org
   Secret Service integration". KeePassXC has the name only while it runs
   with that setting on.

4. [Turn vaultd on](#turn-vaultd-on).

## From a desktop without its own keyring

On sway, Hyprland, Xfce and similar desktops, a keyring is started only
by:

- the bus,
- gnome-keyring's socket unit, where the distribution enables it,
- the PAM lines that the login manager has.

Follow the procedure for the keyring that is installed. There is nothing
else to do. If no keyring is installed, put vaultd's bus file in place
and [turn vaultd on](#turn-vaultd-on).

```sh
install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
    -t ~/.local/share/dbus-1/services
```

## Turn vaultd on

This is the last step of every procedure. The bus file must be in place.

1. If the old keyring still runs in this session, stop it or log out and
   in.

2. Enable and start vaultd.

   ```sh
   systemctl --user enable --now vaultd.socket vault-session.service
   ```

3. Check which program has the name.

   ```sh
   busctl --user status org.freedesktop.secrets | grep -E '^(PID|Comm)='
   ```

   The `Comm=` line shows `vault-session`. If `vault-session` cannot
   take the name, its log says which program holds it.

   ```sh
   journalctl --user -u vault-session
   ```

4. For sandboxed programs, point the portal at vaultd. Put the line from
   `/usr/share/vaultd/vaultd-portals.conf` into the `[preferred]`
   section of `~/.config/xdg-desktop-portal/portals.conf`.

   ```ini
   [preferred]
   org.freedesktop.impl.portal.Secret=vaultd
   ```

   The portal reads one such file and no other. If you do not have one
   yet, start from a copy of your desktop's file
   (`/usr/share/xdg-desktop-portal/gnome-portals.conf`,
   `kde-portals.conf`, `sway-portals.conf` and so on). Otherwise you
   lose every other portal choice your desktop made.

   Then restart the portal.

   ```sh
   systemctl --user restart xdg-desktop-portal
   ```

5. Run the check.

   ```sh
   vaultctl doctor
   ```

   `doctor` reports what is still wrong: which program has the name,
   which program the bus would start for it, which units are on, and
   whether another keyring is still set to start.

To have logging in open the store, see
[Unlock at login](guide.md#unlock-at-login) in the guide.

## Import later

The old keyring does not have to be the session's keyring to be read. At
any later time you can start it on a separate message bus and import
from there. `vaultctl` finds the store by its socket and does not need
the bus for that.

1. In one terminal, start a bus that prints its address and runs the old
   keyring.

   ```sh
   dbus-run-session -- sh -c 'echo "$DBUS_SESSION_BUS_ADDRESS"; exec OLD-KEYRING'
   ```

   Replace `OLD-KEYRING` with one of these.

   ```sh
   gnome-keyring-daemon --foreground --components=secrets --control-directory="$(mktemp -d)"
   /usr/lib/oo7-daemon --login        # /usr/libexec/oo7-daemon on Fedora; asks for its password here
   ksecretd                           # shows its own window to unlock
   ```

2. In another terminal, give `import` the address that the first one
   printed.

   ```sh
   vaultctl import --from-secret-service --bus 'unix:path=/tmp/dbus-…,guid=…'
   ```

3. Stop the first terminal's command with Ctrl-C.

Limits:

- The separate bus and `--bus` are tested with a second vaultd standing
  in for the old keyring. The three commands for `OLD-KEYRING` come from
  each project's source and are not tested.
- `ksecretd` exits at once while the `KSecretD` setting from
  [From KWallet](#from-kwallet) turns it off. Set that back to `true`
  for as long as the import takes.

## Going back

You can write out everything in the store and put it into another
keyring.

1. Write every item, with its secret in the clear, to a file.
   [backup.md](backup.md#plain-export-format) has the format.

   ```sh
   vaultctl export --plain everything.json
   ```

2. Turn vaultd off and delete the bus file.

   ```sh
   systemctl --user disable --now vault-session.service vaultd.socket vaultd.service
   rm ~/.local/share/dbus-1/services/org.freedesktop.secrets.service
   ```

3. Turn the old keyring on again. Follow "To undo" in the procedure for
   your keyring.

4. Log out and in, and check that the old keyring holds the name.

   ```sh
   busctl --user status org.freedesktop.secrets | grep -E '^(PID|Comm)='
   ```

5. Put the export into the old keyring with the recipe in
   [backup.md](backup.md#put-a-plain-export-into-another-keyring).

   The old keyring still has everything it had before the switch. Only
   items stored since need to go back. The recipe stores each item under
   its attributes, and that replaces the old keyring's copy of the same
   item.

6. Delete `everything.json`. It holds every secret in the clear.

7. If you added them, remove the line from `portals.conf` and the
   `pam_vaultd.so` lines from the PAM files.

The store stays in `~/.local/share/vaultd` until you delete it.

## What can go wrong

Run `vaultctl doctor` first. It checks most of the following.

| What you see | Cause | What to do |
|---|---|---|
| `busctl` still names the old keyring after step 3 of "Turn vaultd on" | The old keyring still runs in this session and holds the name. | Stop it, or log out and in. The log of `vault-session` says which program holds the name. |
| The old keyring is back after the next login | One of the four ways it gets started is still open. | Read [How a keyring gets started](#how-a-keyring-gets-started) and redo the procedure for your keyring. Check that the bus file is in `~/.local/share/dbus-1/services`. |
| `kwalletd6` still has the name | You changed `apiEnabled` in this session. | Log out and in. |
| `import` exits with a failure and lists items under `Not brought over:` | The old keyring did not hand those items out. The line gives its reason. | Everything else is in the store. Fix the cause and run `import` again. |
| A Chromium, Chrome or Brave profile lost its cookies and saved passwords | The browser was refused its key, or left waiting, and started without it. | The browser needs the permission before it starts. See [Let browsers and the portal read their keys](#let-browsers-and-the-portal-read-their-keys). |
| A Flatpak program no longer opens its keyring file | The portal could not read the program's old key and was handed a new one. | The portal needs the permission before the program starts. See the same section. |
| Your desktop's other portal choices are gone | Your new `portals.conf` holds only vaultd's line. | Start the file from a copy of your desktop's portals file and add the line to it. |
| A KDE program still stores in KWallet | It uses KWallet's own interface. | See [From KWallet](#from-kwallet). |
| `ksecretd` exits at once when you import later | The `KSecretD` setting turns it off. | Set `Enabled` back to `true` for the import. |
