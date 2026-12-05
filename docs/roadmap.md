# Roadmap

This page shows how far vaultd has come, what is planned before 1.0 and
after it, and what vaultd will not do. Nothing here has a date.

## Now

vaultd has not been released yet. Everything in this table is built and
tested.

| Area | State |
|---|---|
| Core: store, grants, policy, audit log | done |
| Command line (`vaultctl`) | done |
| Consent prompt, as an overlay on wlroots compositors and a window elsewhere | done |
| Secret Service front end and secret portal | done |
| Unlock at login (PAM), lock before sleep and at logout | done |
| Backup, restore, store check, plain export, format upgrades | done |
| Import from another Secret Service keyring | done |
| Packages for Arch, Fedora, Debian and Ubuntu | done |
| System mode | done |
| SSH agent | done, Ed25519 only |
| git credential helper, `vaultctl run` | done |
| KWallet's own D-Bus interface | done |
| Hardware keys | not started |

For what was run with which program, desktop and distribution, see
[compat.md](compat.md).

## Next: before 1.0

1.0 is meant to support these:

| | |
|---|---|
| Desktops | GNOME, KDE Plasma, wlroots compositors (sway, Hyprland, niri, labwc), an X11 session |
| Distributions | Arch, Fedora, Debian stable, Ubuntu LTS |
| Login managers | GDM, SDDM, greetd, ly, console login |
| Migrating from | GNOME Keyring, oo7, KWallet, KeePassXC |

Getting there leaves this work open:

- [ ] The overlay prompt on labwc, Hyprland, niri and KDE Plasma. So far
      it is tested on sway.
- [ ] The prompt with dead keys, at fractional scale and with a screen
      reader.
- [ ] Login with autologin and with a fingerprint.
- [ ] Import from KeePassXC.
- [ ] KDE's own programs against the KWallet interface.
- [ ] Packages built from a release tag on each distribution.
- [ ] Signed release tags.
- [ ] An outside security review.

## Later

The largest weakness vaultd has today is the look-alike prompt: a
program running as you can draw a window that looks like the real one.
FIDO2 keyslots, with a touch on a hardware key as a consent level, would
remove that weakness, because a look-alike window cannot fake a touch.

Also planned for after 1.0:

- a TPM-bound keyslot, for machines that log in without a password
- desktop notifications when a secret is released under a rule that asks
  for one
- RSA and ECDSA keys in the SSH agent, if there is demand
- a stable core protocol, so that other programs can talk to the core
  without going through the Secret Service

## Not planned

- A PKCS#11 module or a replacement for gnome-keyring's certificate store.
- A password manager: no browser extension, no form filling, no sync.
- Protection against root or a compromised kernel.
- Support for kernels older than 6.9 or buses that cannot identify a
  caller's process.
