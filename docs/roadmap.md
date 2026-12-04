# Roadmap

Where vaultd is, what comes next, and what has to be true before 1.0.
Nothing here has a date.

## Now

vaultd is unreleased. Everything in this table is built and tested.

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

[compat.md](compat.md) lists what was run with which program, desktop
and distribution.

## Next: before 1.0

The target for 1.0:

| | |
|---|---|
| Desktops | GNOME, KDE Plasma, wlroots compositors (sway, Hyprland, niri, labwc), an X11 session |
| Distributions | Arch, Fedora, Debian stable, Ubuntu LTS |
| Login managers | GDM, SDDM, greetd, ly, console login |
| Migrating from | GNOME Keyring, oo7, KWallet, KeePassXC |

Open work:

- [ ] The overlay prompt on labwc, Hyprland, niri and KDE Plasma. It is
      tested on sway.
- [ ] The prompt with dead keys, at fractional scale and with a screen
      reader.
- [ ] Login with autologin and with a fingerprint.
- [ ] Import from KeePassXC.
- [ ] KDE's own programs against the KWallet interface.
- [ ] Packages built from a release tag on each distribution.
- [ ] Signed release tags.
- [ ] An outside security review.

## Later

- **FIDO2 keyslots and touch as a consent level.** A touch on a hardware
  key cannot be faked by a look-alike window, which removes the largest
  weakness vaultd has today.
- **A TPM-bound keyslot** for machines that log in without a password.
- **Desktop notifications** when a secret is released under a rule that
  asks for one.
- **RSA and ECDSA keys** in the SSH agent, if there is demand.
- **A stable core protocol**, so that other programs can talk to the core
  without going through the Secret Service.

## Not planned

- A PKCS#11 module or a replacement for gnome-keyring's certificate store.
- A password manager: no browser extension, no form filling, no sync.
- Protection against root or a compromised kernel.
- Support for kernels older than 6.9 or buses that cannot identify a
  caller's process.
