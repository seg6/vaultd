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
the prompter and hardware keyslots do not exist yet, so nothing that speaks
Secret Service can use it. Do not keep secrets in it that you cannot afford
to lose.

## Trying it

```sh
cargo build --release
./target/release/vaultd --socket /tmp/vaultd-demo/core.sock --data-dir /tmp/vaultd-demo/data &
alias vaultctl="$PWD/target/release/vaultctl --socket /tmp/vaultd-demo/core.sock"

vaultctl init                                  # sets the password, prints the recovery code
echo -n hunter2 | vaultctl item add --label Mail -a service=mail -a user=ada
vaultctl item search -a service=mail           # asks for the password to show labels
vaultctl item get -a service=mail              # asks for the password, prints the secret
vaultctl audit tail                            # who read what, and how it was allowed
vaultctl whoami                                # how the core classifies the caller
```

`vaultctl` asks for the password on every read. That is deliberate: anything
can run it, so it is never given a standing grant. A program that talks to
the core itself reads back what it stored without asking.

## Installing

```sh
install -Dm755 target/release/vaultd target/release/vaultctl -t /usr/bin
setcap cap_ipc_lock+ep /usr/bin/vaultd
install -Dm644 dist/systemd/vaultd.socket dist/systemd/vaultd.service -t /usr/lib/systemd/user
systemctl --user enable --now vaultd.socket
```

The file capability is what makes the kernel start the core non-dumpable, so
other programs of the same user cannot attach to it or read its memory. The
unit passes `--require-secure-exec`, and the core refuses to start without
it.

## Layout

| Path | Contents |
|---|---|
| `crates/vaultd-proto` | wire types, framing and a blocking client |
| `crates/vaultd` | the core daemon |
| `crates/vaultctl` | command line client |
| `dist/systemd` | user units for socket activation |
| `docs/design.md` | design, threat model and decisions |

## Tests

```sh
cargo test
```

The tests serve a core from the test process and drive it over its socket,
both through the client library and through the `vaultctl` binary. They
expect Linux 6.13 or later (`PIDFD_GET_INFO`) and a mounted `/proc`.
