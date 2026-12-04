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

Early. The core, the `vaultctl` command line and the consent prompt work.
The D-Bus front end does not exist yet, so nothing that speaks Secret Service
can use it, and neither do unlock at login, backup or hardware keys. Do not
keep secrets in it that you cannot afford to lose.

One limit is worth knowing before anything else: consent is given by typing
the store password into a window, and any program running as you can draw a
window that looks the same. vaultd makes a program ask and records the
answer. It cannot stop you from typing the password into the wrong window.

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

Any other program has to ask. `ask` is the smallest client that does:

```sh
cargo build --release --example ask
./target/release/examples/ask <item id> /tmp/vaultd-demo/core.sock
```

A prompt opens, naming the program and the item, and offers how long the
access should last. Without a display, or with `vaultd --no-prompter`, the
request waits instead and is answered from a terminal:

```sh
vaultctl consent list
vaultctl consent allow --for session    # or: vaultctl consent deny
```

## Installing

```sh
install -Dm755 target/release/vaultd target/release/vault-prompt target/release/vaultctl -t /usr/bin
setcap cap_ipc_lock+ep /usr/bin/vaultd
install -Dm644 dist/systemd/vaultd.socket dist/systemd/vaultd.service -t /usr/lib/systemd/user
systemctl --user enable --now vaultd.socket
```

The file capability is what makes the kernel start the core non-dumpable, so
other programs of the same user cannot attach to it or read its memory. The
unit passes `--require-secure-exec`, and the core refuses to start without
it. The core starts the `vault-prompt` that sits next to it and no other.

## Layout

| Path | Contents |
|---|---|
| `crates/vaultd-proto` | wire types, framing and a blocking client |
| `crates/vaultd` | the core daemon |
| `crates/vaultctl` | command line client |
| `crates/vault-prompt` | the window that asks for consent |
| `dist/systemd` | user units for socket activation |
| `docs/design.md` | design, threat model and decisions |

## Tests

```sh
cargo test
```

The tests serve a core from the test process and drive it over its socket,
both through the client library and through the `vaultctl` binary. Consent
is tested with a prompter that follows a script, and once with the real one
where there is no display. They expect Linux 6.13 or later
(`PIDFD_GET_INFO`) and a mounted `/proc`. No test opens a window.
