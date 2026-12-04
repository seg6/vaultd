# Moving over from another keyring, and going back

A desktop has one keyring that programs talk to: whichever program owns the
name `org.freedesktop.secrets` on the session bus. Moving to vaultd is
three things in this order: bring over what the old keyring holds, stop
the old keyring from starting, and let vaultd take the name. Nothing in the
old keyring is changed or deleted by any of it, so the way back stays open.

```sh
busctl --user status org.freedesktop.secrets | grep -E '^(PID|Comm)='
```

says which keyring is running now.

## 1. Bring everything over

Do this while the old keyring is still the one that runs. The first line
starts vaultd's core and nothing else: the old keyring keeps the name.

```sh
systemctl --user enable --now vaultd.socket
vaultctl init                           # once: a store, its password, its recovery code
vaultctl import --from-secret-service
```

`import` asks for the store password, then reads every collection and item
the old keyring has: labels, attributes, secrets and the times it kept. If
the old keyring is locked, or guards some items on their own, it shows its
own window to unlock them; `import` waits for it.

What comes over:

- The old keyring's default collection (GNOME's "Login", the default
  wallet) goes into the store's default collection, because that is where
  programs look. Other collections come over under their own labels.
- Attributes are kept exactly. Programs find their items by them.
- The collection some keyrings keep in memory for one login is left out.
- An item is skipped when the store already has a different item with
  exactly the same attributes: that one was stored since, and is the newer
  of the two.

`import` prints what it added and lists anything it could not read, with
the keyring's reason. If something is listed it exits with a failure, and
everything else is in the store all the same. It can be run again at any
time: it adds only what the store does not have yet from that keyring, and
never changes an item that is already there.

What does not come over, because it is not in the Secret Service: SSH and
GPG keys an old keyring's agent served, and the old keyring's own password.

### Programs that will not wait to be asked

Nothing that comes over belongs to a program yet. The first time a program
wants one of its old items, vaultd asks you, once, and remembers the answer.

Two kinds of item are keys to something their program encrypted itself,
and the program does not wait for an answer:

- **The key of Chromium, Chrome or Brave.** A browser that is refused its
  key starts without it and throws away the cookies and passwords it can no
  longer decrypt.
- **The keys of sandboxed (Flatpak) programs** that keep their own keyring
  file. They are fetched by the desktop portal, and a portal that may not
  read a program's old key is handed a new one, which does not open the
  program's file.

`import` recognises both. On a terminal it asks, once for each program,
whether the browser or the portal may read its keys without being asked;
say yes unless you have a reason not to. `--allow-known` answers yes
without asking. In a script without it, `import` prints the commands
instead:

```sh
vaultctl grant add --exe /usr/lib/chromium/chromium --item 788a159621ce…
```

The same command lets any other program in beforehand. It takes the path of
the program's executable, not of a launcher script, and an item or
`--collection`. `vaultctl grant list` shows what is in force and
`vaultctl grant revoke` takes it back.

## 2. Turn the old keyring off

A keyring is started in up to four ways, and each has to be closed or the
old keyring comes back at the next login and takes the name first: a
service of your user session, the message bus starting it on first use, an
autostart entry of the desktop, and a PAM module at login. The sections
below go through them for each keyring.

What follows was taken from each project's source and packaging as they
stood in December 2026 (gnome-keyring 51.1, oo7 0.7.3, KDE Frameworks 6
with `ksecretd`). Since then they were run, there and back: the steps
for the message bus, for oo7 and for gnome-keyring beside it on Fedora
45, those for GNOME Keyring on Ubuntu 26.04 (gnome-keyring 50), and
KWallet's `apiEnabled` on Debian 13 (Frameworks 6.13)
([compat.md](compat.md)). KWallet's other setting, for `ksecretd`, was
not. The check at the end of section 3 is what says whether it worked. Everything here is done as your own user
and is undone by deleting the file or running the opposite command; only
the PAM lines need root, and they can stay.

### The message bus, for every keyring

The bus starts a keyring when a program asks for the name and nobody has
it. Which program it starts is written in a file named
`org.freedesktop.secrets.service`; gnome-keyring installs one for the whole
system, and a file of the same name in your own directory is used instead
of it. Put vaultd's there:

```sh
install -Dm644 /usr/share/vaultd/org.freedesktop.secrets.service \
    -t ~/.local/share/dbus-1/services
```

From the next login on, the bus starts `vault-session` for that name and
nothing else.

### GNOME Keyring

It is started by a socket unit of your user session (enabled for everyone
on Arch and Debian), by the bus, by autostart entries on GNOME, Unity, MATE
and Cinnamon, and by `pam_gnome_keyring.so` under GDM and, on some
distributions, SDDM.

```sh
systemctl --user mask --now gnome-keyring-daemon.socket gnome-keyring-daemon.service

# Two more names the bus starts gnome-keyring for.
for name in org.gnome.keyring org.freedesktop.impl.portal.Secret; do
    printf '[D-BUS Service]\nName=%s\nExec=/bin/false\n' "$name" \
        > ~/.local/share/dbus-1/services/"$name".service
done

# Only on the desktops named above.
mkdir -p ~/.config/autostart
printf '[Desktop Entry]\nHidden=true\n' > ~/.config/autostart/gnome-keyring-secrets.desktop
```

This turns off the whole daemon, which also kept a PKCS#11 certificate
store and, in builds before 48 and still on Fedora, an SSH agent. If you
use either, leave the units alone and do only the other two steps; whether
the daemon then stays off the name was not tried.

The PAM lines (`pam_gnome_keyring.so` in `/etc/pam.d`, or
`pam-auth-update` on Debian and Ubuntu) can stay: the daemon they start
waits to be picked up by the session and gives up when nothing does. On
Ubuntu 26.04 it was gone within two minutes of the login and never had
the name. Removing the lines is cleaner and needs root.

Its files are in `~/.local/share/keyrings` and are not touched.

To undo: `systemctl --user unmask gnome-keyring-daemon.socket
gnome-keyring-daemon.service`, and delete the files written above.

### oo7

GNOME 51 and Fedora 45 use oo7. It is a service of your user session that
GNOME's session asks for; since 0.7 the bus does not start it.

```sh
systemctl --user mask --now oo7-daemon.service dbus-org.freedesktop.secrets.service
```

The second name is an alias older versions were started through. With 0.4
to 0.6 the bus could start oo7 too, and the file from "The message bus"
above is what stops that. `pam_oo7.so` only holds your password for the
daemon to collect and starts nothing; its lines can stay.

If gnome-keyring is still installed next to oo7, do its steps as well: the
bus can still start it.

Its files are in `~/.local/share/keyrings/v1`. oo7 took over
gnome-keyring's and KWallet's files when it first ran and left the
originals in place, each with an empty `.migrated` file beside it.

To undo: `systemctl --user unmask oo7-daemon.service
dbus-org.freedesktop.secrets.service`.

### KWallet

On Plasma, `pam_kwallet5.so` starts `ksecretd` at login (Frameworks 6.14
and later; `kwalletd6` before), and the bus starts either when a KDE
program asks for its wallet. It has no unit and no autostart entry to turn
off; it has a setting, in `~/.config/kwalletrc`.

With Frameworks 6.14 or later, the way KDE documents for using another
keyring:

```sh
kwriteconfig6 --file kwalletrc --group KSecretD --key Enabled false
```

`ksecretd` then exits when started, and `kwalletd6` passes what KDE
programs ask of the wallet on to the keyring that has the name. vaultd
therefore sees `kwalletd6` as the program asking, whichever KDE program is
behind it, and what you allow `kwalletd6` you allow all of them.

On any version since Frameworks 5.97, to keep KDE programs on KWallet and
only take it off the name:

```sh
kwriteconfig6 --file kwalletrc --group org.freedesktop.secrets --key apiEnabled false
```

`kwalletd6` then keeps running, without the name. It still has the name
in the session the setting was changed in, so log out and in before
section 3.

Either way, what a program stored through KWallet's own interface and
not through the Secret Service stays KWallet's business. `import` brings
such an entry over as an item named after its folder and key, with no
attributes, and nothing will look for it in vaultd under that name. A
program that prefers KWallet's own interface on Plasma, as python-keyring
does, goes on storing there after the switch.

The PAM lines can stay. Its files are in `~/.local/share/kwalletd`.

To undo: the same commands with `true`.

### KeePassXC

Turn off "Enable KeePassXC Freedesktop.org Secret Service integration" in
its settings. It has the name only while it runs with that setting on.

### Desktops without a keyring of their own

On sway, Hyprland, Xfce and the like nothing starts a keyring except the
bus, gnome-keyring's socket unit where the distribution enables it, and
whatever PAM lines the login manager has. The steps above for the keyring
that is installed are all there is to do.

## 3. Turn vaultd on

With the files installed as in the [README](../README.md#installing), and
the bus's file in place as in section 2:

```sh
systemctl --user enable --now vaultd.socket vault-session.service
```

If the old keyring is still running in this session, stop it first or log
out and in; `vault-session` says which program holds the name when it
cannot take it. Then:

```sh
busctl --user status org.freedesktop.secrets | grep -E '^(PID|Comm)='
```

names `vault-session`.

For sandboxed programs, put the line from
`/usr/share/vaultd/vaultd-portals.conf` into `~/.config/xdg-desktop-portal/portals.conf`, so the portal asks vaultd
for their keys, and restart the portal
(`systemctl --user restart xdg-desktop-portal`). The portal reads one such
file and no other: if you do not have one yet, start from a copy of your
desktop's (`/usr/share/xdg-desktop-portal/gnome-portals.conf`,
`kde-portals.conf`, `sway-portals.conf` and so on), or every other portal
choice your desktop made is lost.

To have logging in open the store, see the [guide](guide.md#unlocking).

`vaultctl doctor` looks over all of this and says what is still wrong: who
has the name, whom the bus would start for it, which units are on, and
whether another keyring is still set to start.

## Importing later

The old keyring does not have to be the session's keyring to be read. Any
time later, start it on a message bus of its own and import from there;
`vaultctl` finds the store by its socket, not by the bus:

1. In one terminal, start a bus that prints its address and runs the old
   keyring:

   ```sh
   dbus-run-session -- sh -c 'echo "$DBUS_SESSION_BUS_ADDRESS"; exec OLD-KEYRING'
   ```

   where `OLD-KEYRING` is one of

   ```sh
   gnome-keyring-daemon --foreground --components=secrets --control-directory="$(mktemp -d)"
   /usr/lib/oo7-daemon --login        # /usr/libexec/oo7-daemon on Fedora; asks for its password here
   ksecretd                           # shows its own window to unlock
   ```

2. In another, give `import` the address the first one printed:

   ```sh
   vaultctl import --from-secret-service --bus 'unix:path=/tmp/dbus-…,guid=…'
   ```

3. Stop the first with Ctrl-C.

The bus and `--bus` were tried this way with a second vaultd standing in
for the old keyring; the three commands in step 1 are from each project's
source and were not run. `ksecretd` exits at once while the setting from
section 2 turns it off, so set that back to `true` for as long as this
takes.

## Going back

Everything in the store can be written out and put into another keyring.

1. `vaultctl export --plain everything.json` writes every item with its
   secret in the clear ([backup.md](backup.md) has the format).
2. Turn vaultd off and the old keyring on again: disable the units, delete
   the bus's file, and undo what section 2 did for your keyring.

   ```sh
   systemctl --user disable --now vault-session.service vaultd.socket vaultd.service
   rm ~/.local/share/dbus-1/services/org.freedesktop.secrets.service
   ```

3. Log out and in, check that the old keyring holds the name, and pour the
   export into it with the recipe at the end of [backup.md](backup.md).
   What the old keyring still has from before is untouched, so only what
   was stored since needs to go back; the recipe stores each item under its
   attributes, which replaces the old keyring's copy of the same item.
4. Delete `everything.json`. Remove the line from `portals.conf` and the
   PAM lines if you added them.

The store itself stays in `~/.local/share/vaultd` until you delete it.
