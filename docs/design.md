# vaultd design

`vaultd` is a secret store for the Linux desktop. It aims to replace
gnome-keyring, oo7 and KWallet as the Secret Service provider, and to add what
those leave out: every release of a secret is attributed to the program that
asked, needs a decision the first time, and is logged.

Names (`vaultd`, `vault-session`, `vault-prompt`, `vaultctl`) are working names.

## 1. Summary

The store is split into two processes:

- **core** (`vaultd`): owns storage, keys, policy, grants and the audit log.
  Speaks one private protocol on a unix socket. No D-Bus, no UI, no
  user-writable configuration.
- **session front end** (`vault-session`): owns `org.freedesktop.secrets` on
  the session bus and translates it to the core protocol. Holds no keys and no
  persistent state.

By default both run as the logged-in user ("user mode"). Root can have the
core for a user run as a system user of its own instead ("system mode",
section 12), with no change to the storage format or the protocol: the
split exists for that.

### What user mode gives

This is cost and visibility, not an enforced boundary:

- A process that simply asks for every secret gets nothing without the store
  password or a hardware touch.
- Every release of a secret is attributed, logged and optionally notified.
- Grants and policy cannot be forged without the master key.

### What user mode does not give

Same-user malware can still: replace the daemon's autostart with a look-alike
and phish the password, copy the encrypted database, pause the daemon and take
its bus name, roll the database back to an older copy, act through any
program that already holds a grant, and, where the message bus or a sandbox
is what says who a program is, pass for another program (section 4.3).
Section 12 lists which of these system mode removes.

## 2. Goals and non-goals

Goals:

1. Drop-in replacement for existing Secret Service clients.
2. No silent bulk read. A new (client, secret) pair needs a decision.
3. Prompts are rare: creators can read what they created, and packaged
   programs keep their grants across updates.
4. A storage format with per-collection keys, so one collection can require a
   hardware gesture while another opens at login.
5. A core that makes no assumption about running as the user.

Non-goals:

- Protecting against root.
- Protecting a secret after it has been released to a client.
- Tamper-resistant identity for browsers, Electron apps or interpreters.
- A trusted prompt path. No Linux compositor offers one.

## 3. Components

```
 Secret Service clients            native clients
 (libsecret, Chromium, ...)        (vaultctl, helpers)
          │ D-Bus                        │
          ▼                              │
   ┌───────────────┐                     │
   │ vault-session │  relayed channel    │  direct channel
   └───────┬───────┘                     │
           │        core protocol        │
           └──────────────┬──────────────┘
                          ▼
                    ┌───────────┐  socketpair   ┌──────────────┐
                    │  vaultd   │──────────────▶│ vault-prompt │
                    │  (core)   │               └──────────────┘
                    └─────┬─────┘
                          ▼
                      store.db
```

| Component | Runs as | Holds keys | Persistent state | State |
|---|---|---|---|---|
| `vaultd` | user, or a system user of the store's own (section 12) | yes | `store.db`, `service.key` | implemented |
| `vaultctl` | user | no | none | implemented |
| `git-credential-vaultd` | user | no | none | implemented |
| `vault-session` | user | no | none | implemented |
| `vault-prompt` | user | no | none | implemented |
| `pam_vaultd.so` | whatever logs the user in | no | none | implemented |
| `vaultd-system` | root | no | none | implemented |

Rules that system mode rests on:

1. The core acts on no environment variables (other than the socket-activation
   pair `LISTEN_FDS`/`LISTEN_PID`) and reads no user-writable file other than
   its own data directory. Paths come from its command line, which in system
   mode is a root-owned unit. A fixed list of variables that say where the
   session's display is gets handed on to the prompter untouched (5.5); in
   system mode the core does not start the prompter and hands on nothing.
2. The core never draws UI and never connects to a bus.
3. The core treats everything a front end says about a caller as a claim. The
   only caller evidence it accepts is a pidfd.
4. A prompt is made from facts the core established itself: who is asking,
   for how many items, with which names. The prompter owns every sentence.
   Clients supply no display strings; the one thing of theirs a prompt can
   show is the label of an item they stored.

### Process hardening

- The packaged binary carries `cap_ipc_lock=ep`. A binary with file
  capabilities starts in secure-execution mode and non-dumpable, before its
  first instruction runs. Checked on Linux 7.3 with `fs.suid_dumpable=2`: the
  owning user cannot read such a process's `/proc/<pid>/environ`, `mem`, `fd`
  or `exe`.
- The same file capability names `cap_setuid,cap_setgid=ei`. To a user who
  starts the binary that gives nothing: a file's inheritable capabilities
  count only where the process already has them as inheritable, and a
  user's processes have none. It is there for system mode (12.1): a file
  capability makes the kernel clear the ambient capabilities a unit gave,
  and these two get through because the file names them.
- `--require-secure-exec` makes the core exit unless it was started that way.
  Without it (development runs) the core falls back to
  `prctl(PR_SET_DUMPABLE, 0)`, which leaves a window between exec and the call.
- `RLIMIT_CORE=0`.
- Keys live in `memfd_secret` memory, which is absent from the kernel's direct
  map and unreachable through ptrace and `process_vm_readv`. Where the syscall
  is unavailable the core falls back to locked, non-dumpable anonymous memory.
- Secret-bearing buffers are zeroized on drop.

## 4. Channels and caller identity

### 4.1 Channels

Every connection has a channel, fixed at `Hello`:

| Channel | Meaning | Who the subject is | Trust |
|---|---|---|---|
| `direct` | The peer is the requester. | The process that wrote the request (`SCM_PIDFD`). | Attribution. |
| `relayed` | The peer forwards requests for others. Only the front end installed with the core may. | The process behind the pidfd attached to each request. | Attribution, as good as the front end's source for it (4.3). |

Policy can match on channel.

The relayed channel is taken from one program only: the front end the core
was installed with. That is the file named by `--front-end`, by default the
`vault-session` beside the core, running as a program the core can identify
(not `opaque`, not an interpreter). Anyone else who says `relayed` is
refused, at `Hello` and again on every request. Without this any program
could attach the pidfd of a program that holds a grant and be answered as
that program.

On a relayed connection a request made for another process carries that
process's pidfd; a request without one is made by the relay itself. The relay
is named in the audit record. A relaying connection cannot `Authenticate` or
`Init`, so one password never stands in for every program behind it.

A connection belongs to one process: the one that wrote its first request.
The socket has `SO_PASSPIDFD` set, so with everything it reads the core gets
a pidfd of the process that wrote those bytes, from the kernel. A request
from any other process ends the connection, and a request pieced together
from two writers is refused. The process that called `connect()` is not
asked about at all: it can hand the socket to a child and then turn into a
program the store trusts. The option has to be on the listening socket
before a client connects, because a connection takes after its listener as
it was at that moment; the socket unit sets it (`PassCredentials=yes`) and
so does the core. A process can name another as the writer only with
`CAP_SYS_ADMIN` over its PID namespace, which an unprivileged process has
only inside a user namespace of its own, and a process in one is `opaque`.

Every caller has to be a live process of the store's owner. That holds in
system mode as well, where the core is not: root is not answered either.

### 4.2 Subject record

For every request that touches a secret the core builds a subject record from
a pidfd. It never accepts a PID.

1. Obtain the pidfd: the one the kernel attached to the request (direct),
   or the descriptor the front end attached to it (relayed).
2. `PIDFD_GET_INFO` for pid and credentials (Linux 6.13). On 6.9 to 6.12
   the pid is read from the descriptor's `fdinfo`, and the user from the
   process directory once step 3 has shown it to be the right one. The
   pidfs inode number is the process instance id. Before 6.9 every pidfd
   has the same number, so the core refuses to start on such a kernel.
3. Open `/proc/<pid>` as a directory, then check the pidfd is still alive.
   From here every read uses `openat` on that directory.
4. Read `exe` (path, device, inode, owner, mode, SHA-256), `status`,
   `cgroup`, the mount and user namespaces, and the parent chain.
5. Classify.

| Class | Condition | Matcher for grants |
|---|---|---|
| `package` | Executable and every parent directory are root-owned and not group- or world-writable, a package owns the file, and it is not a generic tool. | package name + path |
| `system` | Root-owned chain, no owning package. | digest + path |
| `sandboxed` | Runs inside a Flatpak instance, or in the unit snapd starts an installed snap's programs in. | engine + app id |
| `user-binary` | Executable under a path the user can write. | digest + path |
| `interpreter` | Interpreter, shell or generic secret/bus tool. | process instance |
| `opaque` | Could not be inspected, is being traced, runs a deleted executable, lives in a foreign mount or user namespace, or runs a file from a file system that a program serves (FUSE). | process instance |

Notes:

- `package` is what lets grants survive rolling updates: the match is package
  name plus path, not digest.
- The generic-tool list ships with the core (`python*`, `node`, `bash`,
  `awk`, `curl`, `socat`, `secret-tool`, `busctl`, `vaultctl`, the dynamic
  loaders `ld-linux*`, ...). Anyone can drive these, so they never earn an
  identity of their own. The list is a list: a program that runs what it is
  handed and is not on it has an identity until it is added.
- On FUSE the contents of a file are whatever the serving program answers
  each time it is asked. It can give the kernel one program to run and the
  core another to take the digest of, so a digest says nothing there. This
  makes every AppImage `opaque`: it runs from a mount its own runtime
  serves.
- Package ownership comes from the package manager's own database, which
  is root-owned: pacman's, dpkg's, or rpm's where rpm keeps it in SQLite
  (Fedora, RHEL 9 and later). The files are read directly; the core runs
  no program to find out who a caller is. A package that names a file
  under `/bin`, `/sbin` or `/lib` on a system where those are links into
  `/usr` owns the file under either name. Where no database is understood
  (openSUSE keeps rpm's in another format), an installed program is
  `system` and its grants are tied to its digest.
- A snap is known by the name of its control group
  (`snap.<snap>.<app>-<uuid>.scope`), the way snapd itself tells them
  apart, and only if snapd has a snap of that name installed. Any program
  can ask the user's service manager for a scope of that name, so this
  says no more than a path does.
- All of this is attribution: it is used for display, trust-on-first-use and
  audit, and can be defeated by a program that injects into or scripts the
  named executable. That is so in system mode as well.

### 4.3 What an identity is worth

On the core's own socket a program cannot be taken for another: section 4.1.
Elsewhere the core goes by what something else says, and three of those
things can be made to say what a program wants. None of them helps a
program that simply asks. Each lets a program that sets out to borrow
another program's standing grant do so, and none can be closed from user
mode. System mode closes none of them either: the bus, the sandboxes and
the front end are where they were.

- **The message bus names whoever opened the connection.** The front end
  asks the bus for the pidfd of each caller (`GetConnectionCredentials`,
  `ProcessFD`), and the bus took that when the connection was opened. D-Bus
  has nothing that says who wrote a message. A program that opens a bus
  connection, forks, and lets the parent turn into an installed program
  while the child keeps the connection is that installed program to the
  bus, and so to the front end and the core. Every Secret Service
  implementation that tells callers apart has this.
- **A sandbox is what it says it is.** A Flatpak program is known by the
  `/.flatpak-info` in its root and a snap by the name of its control group.
  Any program can start `bwrap` with a file of that name, start an
  installed Flatpak app's sandbox with a shell in it, or ask the service
  manager for a scope with a snap's name. So: an application id has to
  have the shape of one; the prompt says that the name is the sandbox's own
  word and looks it up only in what Flatpak and snapd export; and policy
  rules keyed on a path or a package never match a sandboxed subject.
  Flatpak offers nothing a host process can verify.
- **The front end is a program of the user's.** Started by someone else with
  a library preloaded into it, or pointed at a message bus that someone
  else runs, the installed `vault-session` tells the core whatever it is
  made to.

Membership of a control group or a unit proves nothing either: a user's
processes can move between the groups that user was delegated.

## 5. Core protocol

### 5.1 Transport

- `AF_UNIX`, `SOCK_STREAM`. User mode path:
  `/run/user/<uid>/vaultd/core.sock` (directory 0700, socket 0600).
- Frame: 4-byte little-endian length, then one CBOR map. A request is at
  most 1 MiB. An answer can be a list of everything in the store and may be
  up to 64 MiB; one that would be longer is refused with `invalid`, and the
  connection goes on.
- At most 128 connections at once, 32 of them from one process, counted by
  the process that connected.
- At most one file descriptor per frame, sent with `SCM_RIGHTS` on the
  `sendmsg` that carries the first byte of the frame.
- Secrets are CBOR byte strings, never text.

```
request   { "id": u64, "method": text, "params": map }
response  { "id": u64, "ok": map }  |  { "id": u64, "err": { "code": text, "msg": text } }
event     { "event": text | { text: map } }
```

The core never delays a response for user interaction. Anything interactive
returns at once and completes through an event.

Request ids start at 1. A response with id 0 is the core ending the
connection and saying why: too many connections, or a request from a process
the connection does not belong to.

### 5.2 Errors

`locked`, `needs_consent`, `denied`, `not_found`, `exists`, `invalid`,
`rate_limited`, `unsupported`, `internal`.

`needs_consent` about a single item names the item. A front end that got it
from a write knows from that which item to ask the user about, without
searching for it first.

### 5.3 Methods

| Method | Purpose | Consent |
|---|---|---|
| `Hello` | Version and channel negotiation. | |
| `Status` | Store and collection lock state. | |
| `Whoami` | The subject record the core built for the caller. | |
| `Init` | Create the store; returns the recovery code once. | |
| `Unlock` | Load the master key from a password or recovery code. Counts as `Authenticate` on a direct connection. | |
| `Lock` | Drop all keys. | |
| `Authenticate` | Prove knowledge of the store password on this connection. | |
| `SetPassword` | Replace the password keyslot. | fresh password |
| `ListCollections`, `CreateCollection` | | fresh password to take an alias that is in use |
| `DeleteCollection`, `SetAlias` | | fresh password |
| `Search` | Find items by attributes. | |
| `ListItems`, `GetItem` | Item references and metadata. | |
| `CreateItem` | Store a secret; the creator receives a grant. | |
| `UpdateItem`, `DeleteItem` | | grant with the operation |
| `RequestAccess` | Turn a consent into a grant. | per policy |
| `GetSecret` | Release a secret. Never a key the core signs with (section 13). | grant or per policy |
| `GetSecretFor` | `GetSecret`, with the name of the command the caller is about to start with the secret. The log repeats it as the caller's word. | grant or per policy |
| `SshGenerate` | Have the core make an SSH key; returns its public half. | fresh password |
| `SshList` | The SSH keys the core holds: label, public half, fingerprint. | |
| `ListGrants`, `RevokeGrant` | | fresh password |
| `AddGrant` | Let a program, named by the path of its executable, use an item or a collection without being asked. Direct channel only. | fresh password |
| `GetPolicy`, `SetPolicy` | | fresh password |
| `AuditTail`, `AuditVerify` | Read the log; check its chain. | |
| `Check` | Read every row back and list what does not hold up. Changes nothing. | fresh password |
| `Export` | Write a backup, or everything in the clear, into the file whose descriptor comes with the request. Direct channel only. | fresh password |
| `Import` | Add what a backup holds and the store does not, from the file whose descriptor comes with the request: an encrypted backup with its passphrase, or the same contents in the clear. Direct channel only. | fresh password |
| `Subscribe` | Receive store events on this connection. | |
| `StartConsent` | Ask the user to unlock the store, or for access to items. Returns a ticket at once. | |
| `GetConsent` | A ticket's state, while it waits and for a minute after. | |
| `CancelConsent` | Withdraw a request, on the connection that made it. | |
| `ListConsents` | Every request waiting for the user. | |
| `AnswerConsent` | Answer a waiting request from a terminal. Direct channel only. | the password |

"Fresh password" means a successful `Authenticate` or `Unlock` on the same
connection within the last 60 seconds. A lock ends it on every connection.

Five wrong passwords or recovery codes within five minutes block further
attempts until the oldest one ages out. Password checks run outside the
core's lock, so a slow KDF never stalls other connections.

Events. `ConsentCompleted` goes to the connection that made the request,
always. The rest go to connections that sent `Subscribe`: `Locked`,
`Unlocked`, `ItemCreated`, `ItemChanged`, `ItemDeleted`, `CollectionCreated`,
`CollectionChanged`, `CollectionDeleted`. Events are queued per connection
and written by that connection's own thread between responses, so a client
that stops reading holds up nobody else. A connection that falls 256 events
behind is closed, and so learns that its picture of the store is stale.

### 5.4 Access states

`Search`, `ListItems` and `GetItem` report one state per item, for the calling
subject:

| State | Meaning | Secret Service mapping |
|---|---|---|
| `granted` | A grant or allow rule covers it. | unlocked |
| `ask` | A decision is needed. | locked; `Unlock` returns a prompt |
| `denied` | A deny rule matches. | locked; the prompt completes as dismissed |
| `locked` | The collection key is not loaded. | locked; `Unlock` returns a prompt |

Items are never hidden. A client that sees no match assumes the secret does
not exist and may overwrite it.

### 5.5 Consent

There are two consent levels, and no bare "click to allow":

- `password`: the core verifies the bytes by unwrapping the password keyslot.
  Failed attempts are rate limited.
- `touch`: the core talks to a FIDO2 token itself and requires user
  verification. (Planned.)

A click can be produced by input injection on every current compositor, so it
proves nothing and is not offered.

Two ways to deliver a consent:

- **Inline** (implemented): a client with a terminal calls `Authenticate` with
  the password. For the next 60 seconds that connection satisfies
  password-level consent. This is sound in user mode because knowing the
  password already means being able to decrypt the database.
- **Prompted**: a client calls `StartConsent` and gets a ticket back at once.
  The core queues the request and starts `vault-prompt` with one end of a
  socket pair. The password typed there goes to the core, which checks it.
  One prompt is shown at a time; the others wait their turn.

A ticket ends in exactly one of three states, announced by `ConsentCompleted`:

| State | When |
|---|---|
| `granted` | The password was right. The grants exist, at the lifetime the user picked. |
| `denied` | Policy rules the request out, or the requester became another program while the user was asked. Asking again will not help. |
| `dismissed` | Everything else: the user said no, did not answer in two minutes, typed three wrong passwords; the requester withdrew, disconnected or exited; the store was locked; the prompter crashed. |

How a request is handled:

- **What the user is offered.** The lifetimes on offer are those up to the
  shortest of what the client asked for, what policy allows for the items,
  and what the requester's class can hold. A packaged, system or sandboxed
  program has "until the store locks" preselected; anything else the
  shortest choice.
- **A locked store.** A request for items made while the store is locked is
  queued as it is. The password that answers it opens the store and gives
  the access, so the user is asked once and not twice. Policy is sealed with
  the store, so it is applied when the store opens; until then the prompt
  has no item names to show and says so.
- **The requester is checked again** when the password arrives. The grant
  goes to what the process is at that moment, and only if that is still the
  program the prompt named.
- **Being turned down costs time.** After a request that got as far as the
  screen ends without a grant, the same program (class and executable) has
  to wait before it may ask again: 5 seconds, doubling each time up to 5
  minutes, forgotten after a grant. At most 16 requests wait at once, 4 per
  process, and asking for the same thing twice returns the same ticket.
- **Wrong passwords** at the prompt count towards the same limit as
  everywhere else.
- **No prompter, or no display.** If the prompter cannot be started or
  reports that it has nowhere to put a window, the request stays waiting.
  `vaultctl consent list|allow|deny` answers it from a terminal, with the
  password, on the direct channel. That also works while a prompt is up; the
  prompt then closes.
- **Which display.** The prompter gets a fixed list of variables from the
  core's own environment (`WAYLAND_DISPLAY`, `DISPLAY`, `XDG_RUNTIME_DIR` and
  the like) and nothing else. Only when the core knows no display at all,
  because it was started before the session, does it use the one the
  requester named, and then only a Wayland socket name or a local X display
  number, never a path or a host.
- **The prompter** inherits its socket and no other descriptor. It never
  holds keys and never touches the store. It is the binary installed next to
  `vaultd`, never one found through `PATH`.
- **A core that cannot start it.** In system mode the core is another user
  and has no way to the owner's display. It then tells its subscribers that
  a prompt is wanted (`PromptWanted`), and the front end, which runs in the
  session, starts `vault-prompt --attach <socket>`. The prompt connects to
  the core like any client and says `ShowConsent`; if a request is waiting,
  the connection is the prompt's from then on and carries what the socket
  pair carries otherwise. The core takes this only from the program it
  would have started itself, which keeps other programs from holding up
  the queue and is no defence: a program of the user's can start that very
  binary, and can draw a prompt of its own in any case. If no prompt comes
  within ten seconds the request waits for `vaultctl consent`, as with no
  prompter at all. A prompt with nowhere to show a window says so on the
  connection, with the same result.
- **Where the prompt is shown.** On a compositor with the layer shell it is
  a surface of the overlay layer that asks for the keyboard to itself, so a
  window that opens while it is up does not get what is typed. Anywhere
  else it is a window, and the compositor decides which window that is.
  The overlay makes the real prompt dependable and is no defence: any
  program can put up an overlay of its own.

What this does not solve: any program of the same user can draw an identical
window and ask for the password, and can point a core it starts itself at a
display of its choosing. That stays true until consent can be a hardware
touch.

## 6. Grants

A grant says: this subject may perform these operations on this object.

| Field | Values |
|---|---|
| subject | `package{name, path}`, `digest{sha256, path}`, `sandbox{engine, app_id}`, `instance(id)` |
| object | `item(id)`, `collection(id)` |
| ops | any of `read`, `write`, `delete` |
| level | consent level that produced it |
| lifetime | `once`, `process`, `session`, `persistent` |
| origin | `creator`, `consent`, `admin` |

Rules:

1. **A grant never names a PID.** `process` and `once` are bound to the pidfs
   instance id and die with the process.
2. **Longest lifetime by class:**

   | Class | Longest lifetime |
   |---|---|
   | `package`, `sandboxed` | `persistent` |
   | `system`, `user-binary` | `persistent`, pinned to the digest |
   | `interpreter` | `process` |
   | `opaque` | `once` |

3. **Creator owns.** The subject that creates an item receives a grant for it
   with all three operations, at the longest lifetime its class allows. This
   is what keeps prompts rare: a program reading back what it stored never
   asks.
4. `once` is consumed by the next `GetSecret` from that instance. A `once`
   grant that does not cover reading is consumed by its first use instead,
   so leave to change or delete an item once is good for one change.
5. `session` and shorter grants live in memory only and end when the store
   locks. `persistent` grants are stored encrypted, one row each.
6. **What is brought over from another keyring has no creator**, and so no
   grant: each program asks once for what used to be its own.
7. **The password can name a program.** `AddGrant` takes the path of an
   executable and gives the program found there a `persistent` grant of
   origin `admin`: the package that owns the file where a package does, and
   otherwise that exact file by its digest. It is refused for a script and
   for a program that runs whatever it is handed, for the reason such
   programs never keep a grant. Said again for the same program and object
   it widens the grant it made.

## 7. Policy

Policy decides what happens when no grant matches. It is an ordered list of
rules; the first match wins.

Evaluation for an operation on an item:

1. First matching rule with `action = "deny"` → `denied`.
2. A matching grant → `granted`.
3. First matching rule → its action.
4. Built-in default: `ask` at `password` level, longest lifetime `once`.

```toml
# Default policy

[[rule]]
subject.class = ["package", "sandboxed", "system", "user-binary"]
action = "ask"
level = "password"
max_lifetime = "persistent"

[[rule]]
subject.class = ["interpreter"]
action = "ask"
level = "password"
max_lifetime = "process"
notify = true

[[rule]]
subject.class = ["opaque"]
action = "ask"
level = "password"
max_lifetime = "once"
notify = true
```

Match keys: `subject.class`, `subject.package`, `subject.exe` (glob),
`subject.app_id`, `object.collection`, `op`, `channel`. Actions: `allow`,
`ask`, `deny`.

- The keys that name an identity (`subject.package`, `subject.exe`,
  `subject.app_id`) never match an `opaque` subject. Its executable path is
  whatever its own mount namespace says, and an `allow` rule keyed on a path
  must not be satisfiable that way. For the same reason `subject.package`
  and `subject.exe` never match a `sandboxed` subject.
- That cuts both ways: a `deny` rule keyed on an identity does not apply to
  an `opaque` subject. A rule meant to keep something out is written on
  class, collection or operation.
- `subject.app_id` is satisfied by any program that builds a sandbox saying
  so (section 4.3). An `allow` rule on it allows whoever takes that trouble.
- `object.collection` takes ids and aliases. While the store is unlocked,
  which collection has an alias is read from the collections' sealed
  descriptions, not from the copy the database keeps in the clear for a
  locked store.
- `level = "touch"` is rejected until FIDO2 keyslots exist.
- Storing a new item needs no consent, because it discloses nothing. A `deny`
  rule on `write` still applies.

Policy is stored inside the database as an authenticated blob and edited only
through the core.

### Metadata

Each collection is `private` (the default) or `open`.

- In a `private` collection a caller without a grant can still *find* an item
  by presenting its exact attributes, and learns its id and access state. It
  cannot read the label or the attributes, so it cannot enumerate which sites
  and accounts are stored.
- In an `open` collection labels and attributes are readable by every
  same-user caller, as in today's keyrings.

## 8. Storage

One SQLite database in WAL mode at `<data-dir>/store.db`, mode 0600, and
`<data-dir>/service.key`. Every sensitive column is encrypted by the core
before it reaches SQLite.

### 8.1 Key hierarchy

```
password ──Argon2id──▶ KEK ──unwrap──▶ MK                    (password keyslot)
recovery code ──HKDF──▶ KEK ──unwrap──▶ MK                   (recovery keyslot)
FIDO2 hmac-secret ──HKDF──▶ KEK ──unwrap──▶ MK or CK         (planned)

MK ──HKDF "meta"────▶ metadata key     (labels, attributes)
MK ──HKDF "sealed"──▶ sealed-blob key  (policy)
MK ──HKDF "grants"──▶ grant key
MK ──unwrap─────────▶ CK               (collections with login protection)
CK ──HKDF "item" ‖ item id──▶ item key (one secret)

SK ──HKDF "index"──▶ IK   (blind attribute index)
SK ──HKDF "audit"──▶ AK   (audit chain)
```

- **MK** (master key): 32 random bytes, unwrapped at unlock.
- **CK** (collection key): 32 random bytes per collection. A collection's
  protection decides which keyslots can unwrap it: `login` (wrapped under MK)
  or `gesture` (wrapped only under a hardware keyslot; planned).
- **SK** (service key): 32 random bytes available before unlock, kept in
  `service.key`. It protects no secrets. It lets the core match attributes
  and write audit records while the store is locked.

Primitives: XChaCha20-Poly1305 with random 24-byte nonces, HKDF-SHA256,
HMAC-SHA256, Argon2id calibrated at setup to about half a second with a floor
of 64 MiB. Every ciphertext binds the store id, a table tag and the row id
as associated data, so a row cannot be moved to another row or another
store. The descriptions of collections and items bind the row's version as
well, which is stored beside them: that catches a ciphertext put under
another version, not an older row put back whole (section 8.7).

### 8.2 Schema

```sql
meta(key, value)                       -- format version, store id
keyslots(id, target_kind, target_id, type, params, wrapped, label, created)
collections(id, version, protection, metadata, meta_ct)
aliases(name, collection_id)
items(id, collection_id, version, meta_ct, secret_ct)
attr_tags(item_id, tag)                -- first 16 bytes of HMAC(IK, name ‖ 0 ‖ value)
grants(id, version, ct, last_used, uses)
sealed(name, generation, ct)           -- 'policy'
audit(seq, ts, record, mac)            -- mac = HMAC(AK, previous mac ‖ seq ‖ ts ‖ record)
```

### 8.3 Store states

| State | Keys loaded | Search | Read secret |
|---|---|---|---|
| Uninitialised | none | | |
| Locked | SK | matches by blind index, all reported `locked` | no |
| Unlocked | SK, MK, login CKs | by blind index, with access state | subject to grants and policy |

### 8.4 Whole changes

A request that changes the store writes all of its rows in one SQLite
transaction: an item, its search tags, the grant of the program that stored
it and the audit record of all three are kept together or not at all. The
same goes for deleting a collection with its items and their grants, moving
an alias, changing the password, and an import. The audit record is written
inside the transaction, so there is no change without its record.

If such a request fails after rows were written, the rows are taken back,
and the core locks the store: what it holds in memory (grants, collection
keys, the policy) may be ahead of the file, and the next unlock reads the
file again.

The database runs with `synchronous=FULL`, so a change that was answered is
on disk. A test starts the core as a process, kills it with SIGKILL at
random moments and checks what it left (README, Tests).

### 8.5 Formats and upgrades

`meta.format` holds the format of the store. It is read before anything
else when the file is opened, before the journal mode is set or a table is
created:

- A format newer than this code is refused, and the file is left as it was.
- An older format is brought up one step at a time. The file is first
  checkpointed and copied to `store.db.format-N`; then every step and the
  new format number are one transaction. A step that fails leaves the store
  in its old format.
- A step, once released, is never changed.

Format 1 is the only one so far. Backup files and their contents have
version numbers of their own, checked the same way.

### 8.6 Backups

The core writes and reads backups itself, through a descriptor to a regular
file that the client opened and passed with the request. The store is read
in one piece under the core's lock; the key is made and the file written
after the lock is released, so a slow disk holds up nobody. An encrypted
backup is never in the clear outside the core. For the plain export the
core writes CBOR into a memory file and `vaultctl` turns that into JSON.

An import adds collections and items by id and changes none that exist.
Permissions in the backup are added when what they are for exists and the
store has none for the same program and object. All of it is one
transaction. [backup.md](backup.md) describes both files field by field.

### 8.7 Known limits

- **Rollback.** In user mode a same-user process can replace the database
  with an older copy, undoing a revocation. It can also put back one older
  row: a secret, a grant, a keyslot or the policy as the store once wrote
  it still checks out. In system mode the files are not the user's to
  touch, and this is gone.
- **Deletion.** A same-user process can delete rows or the file (in user
  mode). This is denial of service, not disclosure. Deleting the stored policy brings back
  the default rules, which allow nothing without the password; grants are
  separate rows and are not affected.
- **Lockout.** A same-user process can keep the password throttle tripped by
  guessing wrong on purpose. Denial of service again; restarting the core
  clears it.
- **Blind index.** Someone holding the database and `service.key` can test
  guesses of attribute values offline. They learn nothing about labels or
  secrets. Two items with the same attribute have the same tag, so the
  database alone shows which items share an attribute, though not which.
- **Questions.** Any program of the user's can dismiss a question that is
  waiting, without the password, and several processes together can fill
  the queue (16 waiting, 4 from one process) or take every connection.
  Denial of service: the same program can stop the core outright.
- **Who answers.** A client does not check what is listening on the core's
  socket. In user mode the socket is in the user's runtime directory, and
  whatever a program of the user's puts there is handed what the client
  sends, the login password from the PAM module included. In system mode
  the socket is in a directory of root's, and clients look nowhere else
  once the system keeps the store (12.2).
- **Copies in memory.** Keys and secrets are kept in memory that is wiped
  and, where the kernel allows, hidden. Two kinds of intermediate copy are
  not wiped: what the CBOR decoder buffers for a message with flattened
  fields, and the big integers of the front end's key exchange.

## 9. Audit

Every release or refusal of a secret, every change to an item, collection,
alias, grant, policy or password, and every unlock or authentication attempt,
successful or not, produces a record: time, event, subject (class, package,
executable, digest, instance, parent chain), object ids, operation, outcome,
consent level, grant id and channel. Records never contain labels or secrets.
Searches and metadata reads are not logged.

A secret is released only after its record has been written.

- Records form an HMAC chain under AK, so edits and gaps are detectable.
  Because AK comes from SK, the log can be written while the store is locked.
- Each record is also sent to the journal. Journal files are not writable by
  the user, so truncating the database log does not erase the copy.
- In user mode SK is a file the user can read, so the chain catches accidents
  and careless edits, not a same-user program that sets out to forge it. The
  journal copy is the stronger record there.
- `AuditVerify` checks the records that are there. It cannot tell that
  records were cut off the end, or that the starting point in
  `meta.audit_base` was moved forward: for that the log has to be compared
  with the journal.
- `notify` on a rule marks the record. Nothing is shown on the desktop yet.
- Records older than a year are removed (`vaultd --audit-keep-days`; 0 keeps
  everything), when the core starts and about daily after that. The number
  and chain value of the last record removed are kept in `meta.audit_base`,
  so the rest still verifies, and a record of the removal is appended.

Planned: alarms for decoy items and for sweeps (many distinct secrets read by
one subject in a short time), and desktop notifications.

## 10. Secret Service front end

`vault-session` owns `org.freedesktop.secrets` on the session bus and
implements `org.freedesktop.Secret.Service`, `.Collection`, `.Item`,
`.Session` and `.Prompt`, with both the `plain` and
`dh-ietf1024-sha256-aes128-cbc-pkcs7` session algorithms. It holds no keys
and makes no decisions. Each call is passed to the core on the relayed
channel together with the caller's process, and the core decides for that
process.

**Who is calling.** For every sender the service asks the bus for
`GetConnectionCredentials` and takes the `ProcessFD` from the answer: a pidfd
the bus obtained from the client's socket, so it names the process that
connected and cannot be a reused PID. It is kept for as long as the sender is
on the bus. A sender for which the bus gives no pidfd is refused.

**No object tree.** Nothing about the store is kept in the service. A call
names a path, the path says what it is about, and the answer is put together
from what the core says at that moment for that caller. Dispatch is by hand,
without the D-Bus library's object server, because the same object has to
answer differently to different callers.

**Paths.** A collection is `/org/freedesktop/secrets/collection/<id>` and an
item is `<collection>/<item id>`, ids in lower-case hex. The same collection
answers at `aliases/<alias>`, and the default collection also answers at
`collection/login`, which some clients hard-code. Paths the service hands out
are always the ones made from ids.

**Lock state is per caller.** A collection is locked when the store is. An
item is locked for a caller when that caller has no grant to read it, so two
clients can see different values of `Item.Locked` for one item. Changes of an
item's lock state are sent to the one client they are true for, as
`PropertiesChanged` carrying the new value. They are never sent as an
invalidation: libsecret keeps reading its cached value after one.

| D-Bus call | Core call | Notes |
|---|---|---|
| `Service.SearchItems`, `Collection.SearchItems` | `Search` | `granted` → unlocked, everything else → locked. Works on a locked store. |
| `Item.GetSecret`, `Service.GetSecrets` | `GetSecret` | No grant or a locked store → `IsLocked`, at once. `GetSecrets` leaves such items out. |
| `Service.Unlock` | `StartConsent` | Read access to the items named, or opening the store, or both in one request. Returns a prompt unless everything named is open already. |
| `Service.Lock` | `Lock` | Naming any collection locks the store. Items alone change nothing. |
| `Collection.CreateItem` | `CreateItem` | The creator's grant makes the item readable at once. |
| `Item.SetSecret`, setting `Label`, `Attributes`, `Type` | `UpdateItem` | |
| `Item.Delete` | `DeleteItem` | Without a grant: a prompt for leave to delete, once. |
| `Service.CreateCollection` | `CreateCollection` | Only the alias `default` may be asked for, and a collection that has it is returned as it is. On a locked store: a prompt. |
| `Prompt.Prompt` | `StartConsent` | The core shows its own prompt. The window id is ignored. |
| `Prompt.Dismiss`, a client leaving the bus | `CancelConsent` | |

**Writes that need consent are held.** `CreateItem` with `replace` that hits
an item the caller may not write, `SetSecret` and setting a property are not
answered with an error or a prompt object. The reply waits while the core
asks the user for leave to write that one item, and then carries the result,
or `IsLocked` if the user said no. `SetSecret` and `Properties.Set` have no
way to return a prompt, and of the clients that get one from `CreateItem`,
python's secretstorage ignores it and reports success. Reads are not held:
clients are written to get `IsLocked` and to unlock, and one that lists
everything would otherwise raise a prompt per item.

**What the bus cannot do.** `Collection.Delete`, moving an alias with
`SetAlias` and renaming a collection answer `NotSupported`. In the core these
need a password presented on the same connection, which a relayed connection
cannot do, and they change what every other client sees. They are done with
`vaultctl`.

**Errors.** `locked` and `needs_consent` become
`org.freedesktop.Secret.Error.IsLocked`; `not_found` becomes `NoSuchObject`;
`denied` becomes `org.freedesktop.DBus.Error.AccessDenied`; `invalid`, which
is also what a store that was never set up answers, `InvalidArgs`;
`rate_limited` `LimitsExceeded`; `unsupported` `NotSupported`; anything else,
and a core that cannot be reached, `Failed`.

**Limits.** 32 sessions and 8 unanswered requests per client, 256 items per
call, 512 calls waiting in all. A prompt object nobody starts goes after five
minutes.

Requirements that come from reading and running clients:

1. **Reply to every method call at once**, except the held writes above and
   the wait for `Prompt.Completed`. Chromium gives up on a call after a few
   seconds.
2. **The `locked` array contains true matches only.** libsecret unlocks the
   first entry and reads it.
3. **Never hide an item.**
4. **`Completed` is the first signal a client receives after it starts a
   prompt.** go-keyring takes whatever signal arrives first as the prompt's
   result, so the notice that an item's lock state changed is sent after it.
5. **Keep attributes byte-identical on import.** Chromium finds its storage
   key by schema and attributes.

### 10.1 The portal for sandboxed programs

A Flatpak app without access to the Secret Service keeps its secrets in a
file of its own, encrypted with a key it gets from the desktop portal. The
portal asks a backend for that key, and `vault-session` is one: it owns
`org.freedesktop.impl.portal.desktop.vaultd` and answers
`org.freedesktop.impl.portal.Secret.RetrieveSecret` at
`/org/freedesktop/portal/desktop`.

The key is an ordinary item in the default collection, 64 random bytes,
carrying the attributes GNOME's keyring uses for the same thing
(`xdg:schema=org.freedesktop.portal.Secret`, `app_id=<id>`). It is created
for, and so belongs to, whoever called: the portal. No caller is trusted for
being the portal. A program that calls the backend itself gets a key made for
it under its own identity, and can read the portal's only through a prompt
like any other item. Among the items that match, only one the caller can
already read is used, so an item planted under the same attributes is never
handed to an app as its key.

While the store is locked the request waits, and all waiting requests of one
caller share a single unlock prompt. The portal can withdraw a request by
closing its handle.

The session bus is reachable by the attacker, so everything arriving on this
path is attribution-grade in both modes. Secrets that need more belong in a
gesture-protected collection or behind a broker endpoint.

### 10.2 Reading another keyring

`vaultctl import --from-secret-service` is the front end's interface used
from the other side: a client of whatever owns `org.freedesktop.secrets`
at that moment. It opens a session, encrypted where the keyring offers it
and plain where not, asks the keyring to unlock what is locked and waits
for its prompt, and reads every collection and item. The collection a
keyring keeps for one login (`session`) is left out. What cannot be read
is listed and does not stop the rest. A keyring that is vaultd's own
front end is refused.

What was read goes to the core as the contents of a backup, in the clear,
in a memory file: one `Import`, so one transaction. Three things differ
from a restore:

- **Ids are worked out, not carried.** An item's id is a hash of its
  collection, label, attributes and creation time, and a collection's of
  its object path. Reading the same keyring again therefore adds only what
  is new in it, and changing a secret over there does not change the item
  here.
- **The keyring's default collection becomes the store's.** Programs look
  for their items there. Other collections come over under their labels.
- **An item the store already holds another item for, with exactly the
  same attributes, stays out.** That one was stored after the switch, and
  a program that finds its item by attributes must not find the old one
  next to it.

Nothing that comes over carries a grant. One exception is offered, not
taken, for items that are keys to something their program encrypted
itself, because such a program does not wait to be let in:

- the key a Chromium-family browser encrypts its profile with (recognised
  by its schema and `application` attribute): refused, the browser carries
  on without it and destroys what it cannot decrypt
  ([compat.md](compat.md));
- the keys of sandboxed programs (schema `org.freedesktop.portal.Secret`):
  the portal backend hands out only a key its caller can already read
  (10.1), so without a grant the portal is given a new key, which does not
  open the keyring file the program encrypted under the old one.

For these the importer offers an `AddGrant` for the installed executable
of the browser or of the desktop portal.

### 10.3 KWallet's own interface

KDE's programs, and Chromium and python-keyring on Plasma, do not speak
the Secret Service: they call `org.kde.KWallet` on `org.kde.kwalletd6`
(or `5`). From Frameworks 6.14 KDE's own daemon passes entries on to
whoever provides the Secret Service; before that, and where it is not
installed, nobody answers. Started with `--kwallet`, the front end takes
both names (never from a daemon that has them) and serves the interface
at `/modules/kwalletd6` and `/modules/kwalletd5`.

An entry is an item laid out the way KDE's daemon lays it out when it
stores through the Secret Service, so the two can follow each other:
`server` is the folder, `user` the key, `type` one of `plaintext`, `map`
(a JSON object of strings) and `base64`; the schema is
`org.qt.keychain`. A wallet is a collection, and the one KDE calls the
network wallet, `kdewallet`, is the default collection.

The caller is known the way a Secret Service caller is, and the rules are
the same: a program reads and changes its own entries without a question
and is asked for anything else, while the call waits. Calls that return
many entries at once never ask and return what the caller may already
use. A handle belongs to the bus connection that opened the wallet and
ends with it, and when the store locks.

Not served: changing a wallet's password and deleting a wallet, which are
the store's own business (`vaultctl`), and wallets in files (`openPath`).

## 11. Unlock, locking and enrolment

`vaultctl init` creates the store, a password keyslot and a recovery
keyslot. The recovery code is shown once. `vaultctl unlock --recovery` opens
the store with it and `vaultctl passwd` then sets a new password.

### 11.1 Unlock at login

The store password is meant to be the login password, as with
gnome-keyring. `pam_vaultd.so` carries the one to the other:

| PAM step | What the module does |
|---|---|
| `auth` | Takes the password PAM already has. If the user's core socket exists (a screen being unlocked, or any login in system mode, where the socket is there from boot), opens the store with it now. Otherwise keeps it for the next step, in memory that is wiped when PAM is done. |
| `session` | Waits up to two seconds for the socket, which appears with the user's service manager, and opens the store with the kept password. |
| `password` | After the login password has been changed, changes the store's from the old one to the new one. Without both (root setting a password) it does nothing, and the store keeps its old password. |

The module runs inside the login manager, usually as root, so it is built to
do nothing there that can go wrong for a login:

- It never speaks the core protocol. It starts `vaultctl` in a child process
  that first gives up every privilege (groups, gid, uid of the user being
  logged in), closes every descriptor it inherited and keeps an environment
  of one variable. The password goes down a pipe to the child's standard
  input and nowhere else.
- The child gets a deadline (five seconds unless configured) and is killed
  when it passes.
- Every entry point returns `PAM_IGNORE`. A wrong password, a missing core,
  a hung helper and a store that was never created all end the same way:
  the login goes on and the store stays locked, to be opened on first use
  through a prompt.
- `vaultctl unlock --if-locked` is what it runs, so a store that is already
  open is left alone and a mistyped screen-lock password is not counted
  against the store.
- It is written not to panic (the lints that forbid unwrapping, indexing and
  unchecked arithmetic are errors in that crate): the release profile aborts
  on a panic, and an abort would take the login manager with it.

A login without a password (autologin, a fingerprint) gives the module
nothing to carry. The store stays locked until first use.

### 11.2 Locking

The core locks when told to and when it stops. It learns of nothing by
itself: rule 2 keeps it off every bus. `vault-session` does the telling,
on a connection of its own to the core so it works whatever else the
service is busy with, and gives the core three seconds to answer:

| When | How it is noticed |
|---|---|
| Before suspend or hibernate | logind's `PrepareForSleep`. The service holds a delay lock so the machine waits until the keys are gone, then lets go. |
| Logout | logind's `SessionRemoved`, when the user is left with no session (state `lingering`, `closing` or `offline`). On most machines logging out also stops the user's services and the core with them; this is for users whose services are kept running. In system mode the core's unit is stopped once the user's service manager has stopped (`PartOf=`, `Before=user@<uid>.service`). |
| The service is stopped | `SIGTERM`, `SIGINT` or `SIGHUP`, which is what the service manager sends when a graphical session ends. |
| The session bus goes away | The service's connection closes. |

Another service taking the bus name does not lock the store: that is a
replacement, not an end. `--keep-open-on-sleep` and `--keep-open-on-exit`
turn the first and the other three off.

Because it is what locks before sleep, the service is started with the
user's services and not on first use. It may then be running before any
display exists and may outlive the session it started in, so where a prompt
is shown is looked up when one is needed: the display variables in the
environment of the user's service manager, which a session keeps current,
over the ones the service started with.

After a resume the store is locked and the screen is too. Unlocking the
screen runs the locker's PAM stack, and the `auth` step above opens the
store with the same password.

Locking when the screen locks or after idle time is not built in. It is one
line for the desktop's idle tool, `vaultctl lock`, for those who want it.

Not locked: a second session of the same user (a console next to the
desktop) keeps the user logged in, so logging out of one of them leaves the
store open.

### 11.3 Planned

FIDO2 keyslots using `hmac-secret` with user verification, and import from
the running Secret Service provider.

## 12. System mode

Off unless root turns it on, for one user at a time: `vaultd-system on
USER`. `vaultd-system off USER` goes back. The store moves between the two
as the files it is.

| Aspect | User mode | System mode |
|---|---|---|
| Core runs as | the user | a system user that is this store's alone (`vaultd-<uid>`), one core for each store owner (`vaultd@<uid>.service`), started by its socket |
| Socket | `/run/user/<uid>/vaultd/core.sock`, in a directory of the user's | `/run/vaultd/<uid>.sock`, in a directory of root's; the socket itself is the owner's, mode 0600 |
| Data | `~/.local/share/vaultd/` | `/var/lib/vaultd/<uid>/`, mode 0700, that system user's |
| Who is answered | the user | the store's owner and nobody else, root included |
| Native clients | `direct` channel | the same |
| Front end | the user's, `relayed` channel | the same |
| Prompter | started by the core | started by the front end, connects to the core (5.5) |
| Protocol, storage format, password | | the same |

### 12.1 Seeing the owner's programs

The core decides by what a caller is: the file it runs, its package, its
sandbox. The kernel shows those things of a process (`/proc/<pid>/exe` and
the rest) to the process's own user, and to nobody else without
`CAP_SYS_PTRACE`. That capability would show the core every process on the
machine, so it is not used.

What the kernel goes by is the reader's file-system identity, and that
belongs to a thread. When the core starts with `--owner`, four threads take
the owner's (`setfsuid`, `setfsgid`), which is the one thing the core needs
`CAP_SETUID` and `CAP_SETGID` for. Those threads inspect callers and read
the files callers run, and do nothing else. Then every thread gives up
every capability and sets `no_new_privs`, before the first request is read.
There is no way back: the test that shows the boundary also shows that no
thread holds or can regain a capability, on threads started later as well.

The rest of the core, the threads that hold keys and talk to clients
included, has nothing of the owner's. A caller is told apart exactly as in
user mode: the same class and the same matcher, so a grant made in one mode
holds in the other.

The unit gives the two capabilities as ambient ones and nothing else, with
a bounding set that holds only them and the one the file capability asks
for. It sets `NoNewPrivileges=`, allows no address family but `AF_UNIX` and
no IP traffic, and has the usual restrictions that work by system call
filter. It has none of the settings that give a service its own view of
files or processes (`ProtectSystem=`, `ProtectHome=`, `PrivateTmp=`,
`ProtectProc=`, `PrivateUsers=`): the core has to see the owner's programs
where the owner runs them.

### 12.2 What it takes away

Of what a program of the user's can do in user mode (section 1):

- **Copy the encrypted store, or the service key.** The files are another
  user's, in a directory it cannot enter. An offline guess at the password
  needs them.
- **Roll the store back, put back an old row, delete it.** The same.
- **Stop, pause or trace the core, or read its memory.** A process of
  another user: no signals, no tracing, nothing of it in `/proc`.
- **Stand in for the core.** The unit is root's. The socket is in
  `/run/vaultd`, where only root makes anything, and once there is a
  store in `/var/lib/vaultd/<uid>` the user's clients and the PAM module
  look at `/run/vaultd/<uid>.sock` and nowhere else, also while that core
  is stopped. So the login password is handed to the system's core or to
  nothing. The user's own units carry a condition and do not start.

### 12.3 What it leaves

- **The password is still everything.** A program that draws a window like
  the prompt and gets the password typed into it can then ask the core for
  whatever it likes. The prompt runs as the user, where the display is,
  and a program of the user's can watch or replace it. This ends when
  consent can be a touch on a hardware key that the core talks to itself.
- **Identity is as good as its source** (4.3). The message bus still names
  whoever opened a connection, a sandbox is still what it says it is, and
  the front end is still a program of the user's that can be started with
  a library preloaded into it.
- **A program that holds a grant can be used.** Another program of the same
  user can trace it, or change what it loads, and ask in its name.
- **The bus name.** The front end can be pushed off
  `org.freedesktop.secrets` and another program can take the name.
- **Denial of service through the protocol.** Wrong guesses on purpose to
  trip the throttle, a full queue of questions, dismissing a question that
  waits (8.7). Not by stopping the core any more.
- **Root.**

### 12.4 A core that was broken into

Suppose a request makes the core do what it was not written to. What that
core has:

- The store it keeps, with the keys if it is open. As in user mode.
- **The owner's files, to read and to write**, through the four threads
  that read as the owner. They are not confined to reading: Landlock, which
  would do it, also forbids a thread to look at any process outside its
  own domain, and looking at other processes is what these threads are
  for. So such a core can do to the owner's files what a program of the
  owner's can, and to the owner's processes what one could through
  `/proc`. That is what the user-mode core has, and no more.
- No capability, no way to one, no network.
- **Nothing of another user's store.** Each store's core runs as a system
  user made for that store (`vaultd-<uid>`, which `vaultd-system on` makes
  and `off` removes). The files of another store are not its to read,
  remove or put back, and the core that keeps them is not its to signal
  or look into. `tests/system-mode.sh` turns the mode on for two users and
  tries each of these as the one core's user against the other's.

### 12.5 Limits

- A caller that runs under another group than the owner's own (`newgrp`,
  `sg`) cannot be looked at and is `opaque`. `--owner-group` names the
  group if it is not the one the user database has.
- A program that runs as another user than the owner, a setuid one
  included, is not answered.
- Tried on Arch (Linux 7.3, systemd 262), in a container that runs the
  machine's own service manager. Not tried: a machine with SELinux
  enforcing, `/proc` mounted with `hidepid=`, a home directory on a
  network file system, and a real desktop session, which is the trial's.

## 13. Keys the core signs with, and helpers

A secret that is released is a copy in another program's memory, and from
there on the store has nothing to say about it. For two kinds of secret
there is something better than releasing.

### 13.1 SSH keys

A private key in `~/.ssh` is read by every program the user runs. The same
key kept as an ordinary item is safe until the first program is allowed to
read it, which then has the key. So the core keeps SSH keys as items of a
type of their own (`application/vnd.vaultd.ssh-key`, in a private collection
with the alias `ssh`) and is an SSH agent itself:

- **The key goes in and does not come out.** `SshGenerate` makes one in the
  core; `ssh-add` hands one over through the agent. `GetSecret` on a key is
  refused whoever asks, with a grant or with the password. `CreateItem` and
  `UpdateItem` can neither make a key nor change one, so no program can
  swap a key for one it knows. A backup holds the keys, encrypted like the
  rest; the plain export holds them in the clear, which is what it is for.
- **The agent is a second socket**, `ssh-agent.sock` beside the core's own
  (`/run/vaultd/<uid>.ssh-agent.sock` in system mode), speaking the
  OpenSSH agent protocol. It serves three requests: list the keys, sign,
  and take a key in. Removing, locking, constraints and extensions are
  answered with a failure. A message over 256 KiB ends the connection.
- **Who is asking** is settled as on the core's socket: from the kernel,
  for the process on the other end, inspected again for each request.
  That is `ssh`, `git`'s `ssh-keygen`, or whatever else opened the socket.
- **Signing is a read of the key's item.** The same grants, policy, prompt,
  lifetimes and log. "Allow until the store locks" for `/usr/bin/ssh` is
  the usual choice; "once" asks for every connection.
- **What the signature is for** is read from what is to be signed, where it
  has a known shape: a login names the user, and a signature made with
  `ssh-keygen -Y sign` (git's commits) names its namespace. The prompt, the
  list of waiting requests and the log say so. It is the requester's own
  bytes, shown as such: cleaned of control characters and cut to a line.
- **A locked store is not a failure** to an agent's client, which would go
  on to the next key or give up. Listing asks for the store to be opened
  and waits; signing asks once for both opening and allowing. A client
  that hangs up withdraws its request.

Ed25519 only. RSA and ECDSA keys are refused when offered: one algorithm
with no parameters to get wrong, and the one current OpenSSH makes by
default. Keys on hardware tokens (`sk-`) are not held either.

What it is worth: a grant to `ssh` is a grant to whoever can run `ssh`, in
the sense of 4.3. Any program of the user's can start `ssh` and be logged
in somewhere, while the grant lasts. It cannot take the key away with it,
it cannot use it once the store is locked, and each use is in the log
with what it was for. A program that connects to the agent itself is its
own subject and is asked.

### 13.2 git's credential helper

`git-credential-vaultd` speaks git's credential protocol to the core on
the direct channel. It is a program of its own because of what it does
not do: it answers only about items it stored, one for each protocol,
host, optional path and user name (`service=git` and those as attributes,
in the default collection). Those items are its own by the creator rule,
so git is not asked about what git stored. `vaultctl`, which hands out
anything to whoever runs it, could not be given that standing.

It is worth what `git-credential-libsecret` through the front end is
worth, without the message bus in between: any program can run git, or
the helper, and be given a password git stored. The passwords are in no
file, the store has to be open, and every read is in the log. Where the
remote takes a key, 13.1 is the stronger thing.

A helper with nothing to say prints nothing and git asks the user: when
the store cannot be reached, holds nothing for the remote, or is locked
and is not opened in the two minutes the helper waits. `store` and
`erase` do nothing on a locked store. `erase` forgets a password only if
it is the one git says was refused.

### 13.3 A command started with secrets

`vaultctl run -e NAME=ITEM -- command` reads the secrets with
`GetSecretFor` and replaces itself with the command, the secrets in its
environment: in no argument, where every program could read them, and in
no file. It is `vaultctl`, so it holds no grant and the password is asked
every time. The log has the command's name as vaultctl gave it. A job
that runs unattended is given a grant for its own program instead.

An environment is readable by the user's other programs through `/proc`
unless the command is closed to them. This keeps a secret off the disk
and out of the shell's history; it does not hide it from a program that
goes looking while the command runs.

## 14. Roadmap

| Stage | Contents | State |
|---|---|---|
| Core and CLI | storage, password and recovery keyslots, protocol, caller inspection, grants, policy, audit, `vaultctl` | done |
| Desktop integration | `vault-prompt`, `vault-session`, PAM unlock, import from other keyrings | done |
| Data safety | backup and restore, check, plain export, format upgrades, crash tests | done |
| Brokers | SSH agent served by the core, git's credential helper, a command started with secrets (section 13); KWallet's own interface (10.3) | done |
| Hardware | FIDO2 keyslots, gesture collections, alarms, notifications | |
| System mode | the core as a system user, per store owner; `vaultd-system` | done; the first run on a real desktop is the trial's |

## 15. Decisions

Questions that were open while designing, and how they were settled.

**Search while locked.** Kept, through the blind index. The alternative, a
locked store that reports no matches, makes clients overwrite credentials.
The index leaks equality of guessed attribute values to someone who has
both the database and the service key, and which items share an attribute
to someone who has the database.

**Metadata visibility.** Private by default (section 7). Lookup by exact
attributes still works for everyone, which is all Secret Service clients need
before they hold a grant; enumeration of labels and attributes does not.

**No click-level consent.** A click proves nothing against input injection.
With the creator rule and package-matched grants, prompts are rare enough
that asking for the password, or a touch once a token is enrolled, is
tolerable.

**Per-caller lock state on D-Bus.** `Locked` is computed per sender. Changes
are signalled to that sender only and never broadcast.

**No grants for scripts.** An interpreter loads code from user-writable
places without any help from the attacker (user site-packages, `NODE_PATH`,
shell startup files), so "this interpreter running this script" is not an
identity. Interpreters are capped at `process` lifetime. Scripts that need
secrets unattended should go through a broker helper.

**Framing.** Length-prefixed CBOR, not Varlink or JSON, so secrets travel as
byte strings and never pass through string types that are hard to zeroize.

**No helper between a program and the system's core.** The first plan for
system mode had native clients go through a setgid helper, which would
have told the core who started it. The kernel already says who wrote each
request (4.1), across users as well, so a program talks to the system's
core over the same socket and is identified the same way. What the core
lacked as another user was sight of the caller, and that is what 12.1 is
about.

**Reading as the owner, not `CAP_SYS_PTRACE`.** The capability would have
let the core look at every process on the machine and trace it, for as
long as it runs. Reading as the owner takes two capabilities for the
first moments only and shows the core nothing the owner's own programs do
not see.

**Hardening checks.** Both assumptions were tested on the development
machine (Linux 7.3, `fs.suid_dumpable=2`, `ptrace_scope=1`): a
file-capability binary is shielded from its own user as described in section
3, and `memfd_secret` is enabled.
