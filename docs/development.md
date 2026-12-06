# Development

```sh
cargo test
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

The tests need Linux 6.9, a mounted `/proc` and a bus that reports
`ProcessFD`. They never touch your session bus, your system bus or your
keyring. A test that needs a program you do not have (sway, OpenSSH, git,
`secret-tool`, Chromium) prints that it was skipped.

| Test | What it covers |
|---|---|
| `crates/vaultd/tests/claims.rs` | One test per guarantee in [security.md](security.md) |
| `crates/vaultd/tests/canary.rs` | Runs the real `vaultd`, sends a secret through every kind of request, then searches the audit log, the journal, the core's output and every file it wrote |
| `crates/vaultd/tests/crash.rs` | Kills the core with SIGKILL while it writes, 40 times. `VAULTD_CRASH_ROUNDS=5000` runs more |
| `crates/vaultd/tests/formats.rs` | Opens a store written by every format so far |
| `crates/vaultd/tests/load.rs` | 10,000 items, with one client flooding the core while another is served |
| `crates/vaultd/tests/agent.rs` | The SSH agent against OpenSSH |
| `crates/vaultd/tests/system.rs` | System mode. Needs spare user ids in `/etc/subuid`, or `VAULTD_SYSTEM_TESTS=sudo` |
| `crates/vault-session/tests/` | The front end on a private bus, with `secret-tool`, python-keyring, git and Chromium |
| `crates/vault-prompt/tests/` | The prompt on a headless sway |
| `crates/pam-vaultd/tests/` | The PAM module loaded by the real libpam, without root |
| `tests/system-mode.sh` | The system units and `vaultd-system`. Needs root. CI runs it |

The fuzz targets in `fuzz/` are run separately, as
[releasing.md](releasing.md#fuzzing) describes.

## Layout

| Path | Contents |
|---|---|
| `crates/vaultd-proto` | Wire types, framing and a blocking client |
| `crates/vaultd` | The core daemon |
| `crates/vaultctl` | Command-line client |
| `crates/git-credential-vaultd` | git credential helper |
| `crates/docker-credential-vaultd` | Docker credential helper |
| `crates/vault-prompt` | Consent prompt |
| `crates/vault-session` | Secret Service front end, portal backend, KWallet interface |
| `crates/pam-vaultd` | PAM module |
| `dist/` | Install script, packaging, systemd units, bus and portal files, PAM lines, `vaultd-system` |
| `man/` | Manual pages |
| `fuzz/` | Fuzz targets, a separate workspace |
| `docs/` | The documents |

## Try it without installing

This runs a throwaway core in `/tmp` and leaves your session alone.

```sh
cargo build --release
./target/release/vaultd --socket /tmp/vaultd-demo/core.sock \
    --data-dir /tmp/vaultd-demo/data &
alias vaultctl="$PWD/target/release/vaultctl --socket /tmp/vaultd-demo/core.sock"

vaultctl init
echo -n hunter2 | vaultctl item add --label Mail -a service=mail -a user=ada
vaultctl item search -a service=mail
vaultctl item get -a service=mail
vaultctl audit tail
vaultctl whoami
```

`vaultctl` asks for the password on every read. Anyone can run it, so
vaultd never gives it a standing permission.

To see a prompt, build the smallest client that asks for one:

```sh
cargo build --release --example ask
./target/release/examples/ask <item id> /tmp/vaultd-demo/core.sock
```

Without a display, or with `vaultd --no-prompter`, the request waits and
you answer it from a terminal:

```sh
vaultctl consent list
vaultctl consent allow --for session
```

To try the Secret Service front end, give it a message bus of its own so
that it stays away from your real keyring:

```sh
dbus-run-session -- sh -c '
  ./target/release/vault-session --socket /tmp/vaultd-demo/core.sock &
  sleep 1
  echo -n s3cret | secret-tool store --label Demo service demo
  secret-tool lookup service demo'
```
