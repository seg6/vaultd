# Development

```sh
sh dist/check-rust.sh
cargo test --workspace --locked
```

The Rust checks cover both workspaces. In application code, propagate
recoverable errors and reserve `expect` for invariants with an explanation.
Keep a blank line between declarations and between methods. Check macro
bodies by eye as rustfmt can preserve their original spacing.

## Before pushing

Run `git config --local core.hooksPath .githooks` once per clone to enable
the pre-push hook. It needs Python 3 and the Rust tools above.
If you have actionlint installed, the hook also checks the workflows.
If you already use custom hooks, call `.githooks/pre-push` from your own
hook and pass it Git’s input.

The hook checks release metadata, formatting, Clippy and library tests.
It checks each distinct tree once, even when pushing a branch and tag
together. A release tag must match the package version and changelog.
A clean checkout reuses your Cargo build. If you have local changes or push
another branch, the hook checks the outgoing files in a temporary directory.
Your working files and index stay untouched.

CI also runs the integration tests, system tests and dependency checks.

## Tests

The tests need Linux 6.9, a mounted `/proc` and a bus that reports
`ProcessFD`. They never touch your session bus, your system bus or your
keyring. A test that needs a program you do not have (sway, OpenSSH, git,
`secret-tool`, Chromium) prints that it was skipped.

| Test | What it covers |
|---|---|
| `crates/vaultd/tests/claims.rs` | One test per guarantee in [security.md](security.md) |
| `crates/vaultd/tests/claims/faults.rs` | Forces audit inserts and a deferred SQLite commit to fail, then checks the store, grants, audit trail and subscriber events through retry |
| `crates/vaultctl/src/doctor/daemon.rs` | Disconnects, malformed frames, wrong request IDs and incompatible versions |
| `crates/vaultctl/src/setup/tests.rs` | Interrupted writes, stale plans, competing writers, failed imports and retrying undo |
| `crates/vault-session/tests/kwallet.rs` | Private bus clients, handle ownership and failed searches and audit writes |
| `crates/vaultd/tests/canary.rs` | Runs the real `vaultd`, sends a secret through every kind of request, then searches the audit log, the journal, the core's output and every file it wrote |
| `crates/vaultd/tests/crash.rs` | Kills the core with SIGKILL while it writes, 40 times. `VAULTD_CRASH_ROUNDS=5000` runs more |
| `crates/vaultd/tests/formats.rs` | Opens a store written by every format so far |
| `crates/vaultd/tests/load.rs` | 10,000 items, with one client flooding the core while another is served |
| `crates/vaultd/tests/agent.rs` | The SSH agent against OpenSSH |
| `crates/vaultd/tests/system.rs` | System mode. Needs spare user ids in `/etc/subuid`, or `VAULTD_SYSTEM_TESTS=sudo` |
| `crates/vault-session/tests/` | The front end on a private bus, with `secret-tool`, python-keyring, git and Chromium |
| `crates/vault-desktop/src/tests.rs` | Native controls, concurrent edits, delayed replies, session expiry, event delivery and secret lifetimes |
| `python3 tests/try-desktop.py --check` | After `cargo build --release`, run the desktop against a throwaway daemon and the real GitHub CLI on a private bus |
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
| `crates/vault-desktop` | Credential manager, application inventory and access review |
| `crates/vault-prompt` | Consent prompt |
| `crates/vault-session` | Secret Service front end, portal backend, KWallet interface |
| `crates/pam-vaultd` | PAM module |
| `dist/` | Install script, packaging, systemd units, bus and portal files, PAM lines, `vaultd-system` |
| `man/` | Manual pages |
| `fuzz/` | Fuzz targets, a separate workspace |
| `docs/` | The documents |

## Following a request

Start with the command or D-Bus method, then follow the protocol call to
the core. The core makes the access decision for both clients.

### Daemon

`crates/vaultd/src/core.rs` owns the shared state and the transaction
boundary. Its child modules divide request handling by responsibility.

| Module | Responsibility |
|---|---|
| `core/dispatch.rs` | Check the connection on every request and route calls according to their locking needs |
| `core/authentication.rs` | Check credentials, throttle attempts and retire proofs on expiry or a change of lock epoch |
| `core/access.rs` | Evaluate policy and grants, plan batch access and record refusals |
| `core/permissions.rs` | Change grants, application bindings and policy |
| `core/items.rs`, `core/collections.rs` | Resolve objects, filter metadata and perform store operations |
| `core/records.rs` | Build audit records, send alerts and resolve labels for display |

Keep slow work such as inspecting a new executable outside the state lock.
After taking the lock again, recheck the caller and target before writing.
For a mutation that requires an audit record, put the record and all related
writes in the same `State::atomically` closure. Emit change events after
the transaction commits.

### Secret Service

`crates/vault-session/src/service.rs` runs the event loop and routes D-Bus
calls. In `service/peers.rs`, the bus name selects the peer and its sessions.
Dropping the peer closes all its sessions. Use the same ownership checks for
method calls and for listing or describing paths in `service/properties.rs`.

`service/methods.rs` handles the root interface. `service/objects.rs` handles
item and collection operations. Deferred calls go through
`service/prompts.rs`. Several calls can share one core consent decision.
When a peer leaves, withdraw its pending work without replying. When the
core connection goes away, dismiss started requests and preserve prompts
that clients have yet to start. `service/events.rs` translates the resulting
notifications. Portal and KWallet calls have their own adapters.

Keep KWallet dispatch and pending replies in `service/kwallet.rs`. Its
child modules own handles, folders, reads, writes and entry encoding.
Check the sender's handle again when consent completes. Keep a failed
lookup distinct from a missing entry through the whole call. A caller
may treat a missing entry as a reason to create a replacement.

The database fault tests use triggers and schema changes on disposable
stores. A deferred foreign key lets every statement succeed before the
commit fails. Keep these controls in the tests.

### Command line

`crates/vaultctl/src/args.rs` defines global options and the command tree.
Keep subcommand parsing beside the handler. Route each command once in
`main.rs` and open a session only on a path that needs one. Use `resolve.rs`
for names and ID prefixes, `session.rs` for authentication and requests, and
`output.rs` for presentation. Check stdout, stderr and the exit status
separately in `crates/vaultctl/tests/cli.rs`. A successful lock is silent.

Doctor and setup share read-only discovery in `installation.rs`. Each
doctor probe reports findings through `doctor/report.rs`. Use the mode
from the daemon greeting to select subsequent checks. Keep display text
out of those decisions.

`setup/plan.rs` builds the steps from observations through `setup/host.rs`.
Keep the plan free of writes so dry runs exercise the same logic. After
confirmation, `setup/apply.rs` takes the journal lock and checks the plan
again. Record each reversible change in `setup/journal.rs` before applying
it. Stage complete files beside their destination in `setup/files.rs`.
Undo must handle an intent whose operation never ran, preserve user edits
and retain failed steps for a retry.

## Desktop changes

Keep the session and dialog state in `vault-desktop/src/app/state.rs`.
Only a verified workspace owns an inventory, an editor or a revealed value.
Views render data and edit local form fields. They emit messages for navigation
and operations. `app/update.rs` translates those messages to transitions or
daemon requests. `app/mod.rs` tracks request IDs, deadlines and completions.
`backend.rs` owns the blocking client and event subscription on a worker.
The identity and permission display rules live in `model.rs`. Authorization
stays in the core.

When adding a write, test a stale target and a delayed response as well as
success. Never replay a mutation on reconnect. Test a new modal with a small
viewport and check the actions are reachable by scrolling. Use sample values
in tests and captures.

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


## Terminal regression checks

Build the workspace and run `python3 tests/terminal.py`. It creates a
disposable store and uses a controlling pseudo-terminal separate from stdout
and stderr. It exercises initialization, mismatched passwords, rotation,
secret output and four terminal widths. Set `VAULTD_TEST_BIN` to a directory
of matching binaries to test a release build.
