# vaultd

A secret store for the Linux desktop. It is meant to replace gnome-keyring,
oo7 and KWallet as the Secret Service provider and to add what they leave
out: every release of a secret is attributed to the program that asked, needs
a decision the first time, and is logged.

The store is split in two. The core (`vaultd`) owns storage, keys, policy,
grants and the audit log, and speaks a private protocol on a unix socket. A
session front end will translate the Secret Service D-Bus API to that
protocol. Today both run as the logged-in user; the core is written so it can
move under its own system user later without a format or protocol change.

See [docs/design.md](docs/design.md) for the design, the threat model and
what is and is not claimed.

## Status

Early. The core and the `vaultctl` command line work; the D-Bus front end,
the prompter and hardware keyslots do not exist yet. Do not keep secrets in
it that you cannot afford to lose.

## Layout

| Crate | Contents |
|---|---|
| `crates/vaultd-proto` | wire types, framing and a blocking client |
| `crates/vaultd` | the core daemon |
| `crates/vaultctl` | command line client |
