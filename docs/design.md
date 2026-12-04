# vaultd design

This document describes how `vaultd` is built and what it protects
against. It covers the components, caller identity, the core protocol,
consent, grants, policy, storage, the audit log, the Secret Service front
end, unlock, system mode, SSH keys and the helpers.

`vaultd` is a secret store for the Linux desktop. It aims to replace
gnome-keyring, oo7 and KWallet as the Secret Service provider. It adds
what those leave out:

- Attribution. Every release of a secret names the program that asked,
  and the first release to a program needs a decision.
- An audit log of every release.
- In system mode, a store that is out of reach of the user's programs.
- Keys that the core signs with and hands to no program.

Grants and policy rest on that attribution. They do not separate the
programs of one user from each other (section 4.3).

The names `vaultd`, `vault-session`, `vault-prompt` and `vaultctl` are
working names.

## Contents

1. [Summary](#1-summary)
2. [Goals and non-goals](#2-goals-and-non-goals)
3. [Components](#3-components)
4. [Channels and caller identity](#4-channels-and-caller-identity)
5. [Core protocol](#5-core-protocol)
6. [Grants](#6-grants)
7. [Policy](#7-policy)
8. [Storage](#8-storage)
9. [Audit](#9-audit)
10. [Secret Service front end](#10-secret-service-front-end)
11. [Unlock, locking and enrolment](#11-unlock-locking-and-enrolment)
12. [System mode](#12-system-mode)
13. [Signing keys and helpers](#13-signing-keys-and-helpers)
14. [Roadmap](#14-roadmap)
15. [Decisions](#15-decisions)

## 1. Summary

The store is split into two processes.

- The core (`vaultd`) owns storage, keys, policy, grants and the audit
  log. It speaks one private protocol on a unix socket. It has no D-Bus,
  no UI and no user-writable configuration.
- The session front end (`vault-session`) owns `org.freedesktop.secrets`
  on the session bus and translates it to the core protocol. It holds no
  keys and no persistent state.

By default both run as the logged-in user. This is user mode. Root can
have the core for a user run as a separate system user instead. This is
system mode (section 12). The storage format and the protocol are the
same in both modes. The split into two processes exists to make system
mode possible.

### What user mode gives

User mode raises the cost of an attack and makes it visible. It does not
enforce a boundary against other programs of the same user.

- A process that asks for every secret gets nothing without the store
  password.
- Every release of a secret is attributed, logged and optionally
  notified.
- Grants and policy cannot be forged without the master key.

### What user mode does not give

Malware that runs as the same user can still do the following.

- Replace the daemon's autostart with a look-alike and phish the
  password.
- Copy the encrypted database.
- Pause the daemon and take its bus name.
- Roll the database back to an older copy.
- Act through any program that already holds a grant.
- Pass for another program, where the message bus or a sandbox is the
  source of a program's identity (section 4.3).

Section 12 lists which of these system mode removes.

### What holds in both modes

Anything that arrives over the message bus is attribution only, in both
modes. A program can borrow the name the bus gives another program, and
with the name that program's standing grants (section 4.3).

Items that matter belong in a collection with an `ask-always` rule
(section 7). A borrowed grant then releases nothing until the user
answers a prompt.

## 2. Goals and non-goals

Goals:

1. A drop-in replacement for existing Secret Service clients.
2. No silent bulk read. A new (client, secret) pair needs a decision.
3. Rare prompts. Creators can read what they created, and packaged
   programs keep their grants across updates.
4. A storage format with per-collection keys, so one collection can
   require a hardware gesture while another opens at login.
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
| `vaultd` | user, or a system user that belongs to the store (section 12) | yes | `store.db`, `service.key` | implemented |
| `vaultctl` | user | no | none | implemented |
| `git-credential-vaultd` | user | no | none | implemented |
| `vault-session` | user | no | none | implemented |
| `vault-prompt` | user | no | none | implemented |
| `pam_vaultd.so` | whatever logs the user in | no | none | implemented |
| `vaultd-system` | root | no | none | implemented |

### Design rules

System mode rests on four rules. Other sections cite them by number.

1. The core takes its paths from its command line. In system mode the
   command line comes from a root-owned unit. The core acts on no
   environment variables except the socket-activation pair
   `LISTEN_FDS`/`LISTEN_PID`. It reads no user-writable file outside its
   data directory. It hands a fixed list of variables that locate the
   session's display to `vault-prompt` untouched (5.5). In system mode
   the core does not start `vault-prompt` and hands on nothing.
2. The core never draws UI and never connects to a bus.
3. The core treats everything a front end says about a caller as a
   claim. The only caller evidence it accepts is a pidfd.
4. The core builds a prompt from facts it established itself: who is
   asking, for how many items, with which names. `vault-prompt` owns
   every sentence. Clients supply no display strings. The only client
   text a prompt can show is the label of an item the client stored.

### Process hardening

- The packaged binary carries `cap_ipc_lock=ep`. A binary with file
  capabilities starts in secure-execution mode and non-dumpable, before
  its first instruction runs. The owning user cannot read such a
  process's `/proc/<pid>/environ`, `mem`, `fd` or `exe`. This was
  verified on Linux 7.3 with `fs.suid_dumpable=2`.
- The same file capability names `cap_setuid,cap_setgid=ei`. This gives
  nothing to a user who starts the binary. A file's inheritable
  capabilities count only where the process already has them as
  inheritable, and a user's processes have none. The entry exists for
  system mode (12.1). A file capability makes the kernel clear the
  ambient capabilities a unit gave. These two survive because the file
  names them.
- `--require-secure-exec` makes the core exit unless it was started in
  secure-execution mode. Without the option (development runs) the core
  falls back to `prctl(PR_SET_DUMPABLE, 0)`, which leaves a window
  between exec and the call.
- `RLIMIT_CORE=0`.
- Keys live in `memfd_secret` memory. That memory is absent from the
  kernel's direct map and unreachable through ptrace and
  `process_vm_readv`. Where the syscall is unavailable the core falls
  back to locked, non-dumpable anonymous memory.
- Buffers that carry secrets are zeroized on drop.

## 4. Channels and caller identity

### 4.1 Channels

Every connection has a channel, fixed at `Hello`.

| Channel | Meaning | Who the subject is | Trust |
|---|---|---|---|
| `direct` | The peer is the requester. | The process that wrote the request (`SCM_PIDFD`). | Attribution. |
| `relayed` | The peer forwards requests for others. Only the front end installed with the core may. | The process behind the pidfd attached to each request. | Attribution, as good as the front end's source for it (4.3). |

Policy can match on channel.

**The relayed channel**

The core accepts the relayed channel from one program only: the front
end it was installed with.

- That program is the file named by `--front-end`. The default is the
  `vault-session` beside the core.
- It must run as a program the core can identify. An `opaque` subject or
  an interpreter does not qualify.
- The core refuses anyone else who says `relayed`, at `Hello` and again
  on every request.

Without this check any program could attach the pidfd of a program that
holds a grant and be answered as that program.

On a relayed connection:

- A request made for another process carries that process's pidfd.
- A request without a pidfd is made by the relay itself.
- The audit record names the relay.
- The connection cannot `Authenticate` or `Init`, so one password never
  stands in for every program behind the relay.

**One connection, one process**

A connection belongs to the process that wrote its first request.

- The socket has `SO_PASSPIDFD` set. With everything the core reads, the
  kernel supplies a pidfd of the process that wrote those bytes.
- A request from any other process ends the connection.
- The core refuses a request pieced together from two writers.
- The core does not ask which process called `connect()`. That process
  can hand the socket to a child and then turn into a program the store
  trusts.

The option has to be on the listening socket before a client connects,
because a connection inherits the options its listener had at that
moment. The socket unit sets it (`PassCredentials=yes`) and so does the
core.

A process can name another process as the writer only with
`CAP_SYS_ADMIN` over its PID namespace. An unprivileged process has that
only inside a user namespace it created, and a process in such a
namespace is `opaque`.

**One connection, one program**

A connection also belongs to the program that its process ran when the
core greeted it.

The kernel names the process that wrote a request. The core looks at
that process when it handles the request, which can be later. Without a
further check a process could write its requests and then exec a program
that holds a grant, and the core would find that program. A child that
kept the socket would read the answer.

The core prevents this in three steps:

- The reply to `Hello` carries a random value, `token`. The client's
  next request must be `Confirm` with that value. The core handles
  nothing else before it.
- When it greets, the core notes the executable the process runs, by
  device and inode.
- The core ends the connection when a later request finds the process
  running another executable.

A request written ahead cannot contain the value. A program that was
exec'd into does not send it.

Where the core cannot read the executable of a process, it notes that.
The connection ends when a later request finds an executable the core
can read.

One case remains. A program that holds a grant and copies its input to a
descriptor it was handed can be made to write requests. An example is a
program started with the connection as its standard output. This is
acting through a program that holds a grant, which section 1 lists.

**Who is answered**

Every caller has to be a live process of the store's owner. This holds
in system mode as well, where the core itself runs as another user. On
this socket the core does not answer root either.

In system mode the core has one more socket, where it answers root and
nobody else (12.3).

### 4.2 Subject record

For every request that touches a secret the core builds a subject record
from a pidfd. It never accepts a PID.

1. Obtain the pidfd. On the direct channel this is the one the kernel
   attached to the request. On the relayed channel it is the descriptor
   the front end attached.
2. Read pid and credentials with `PIDFD_GET_INFO` (Linux 6.13). On 6.9
   to 6.12 the core reads the pid from the descriptor's `fdinfo`, and
   the user from the process directory after step 3 has confirmed the
   directory. The pidfs inode number is the process instance id. Before
   6.9 every pidfd has the same number, so the core refuses to start on
   such a kernel.
3. Open `/proc/<pid>` as a directory, then check that the pidfd is still
   alive. Every later read uses `openat` on that directory.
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
| `opaque` | Could not be inspected, is being traced, runs a deleted executable, lives in a foreign mount or user namespace, runs a file from a file system that a program serves (FUSE), or has code loaded that is not the system's (see below). | process instance |

**Loaded code**

A `package` or `system` program is the file it was started from and the
libraries of the system. The core reads `/proc/<pid>/maps` and looks at
every file the process has mapped as executable.

| Finding | Flag | Result |
|---|---|---|
| A file that is neither the program nor under a root-owned chain | `injected-file` | `opaque` |
| A deleted file that was not in a root-owned directory | `library-deleted` | `opaque` |
| The list cannot be read, is longer than 4 MiB, or does not show the program | `maps-unreadable` | `opaque` |
| A deleted file that was in a root-owned directory | none | unchanged |

The last row is a system library that an upgrade replaced. Every
long-running program has those after an update.

This catches `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` that point
at the user's files. `whoami` shows the flags.

It is not applied to `sandboxed` subjects, whose paths belong to another
mount namespace. It is not applied to `user-binary` subjects either.
Their identity is the digest of a file the user chose to run, and they
load libraries from beside themselves as a rule.

It does not catch:

- code put in with `ptrace` between two requests and removed again,
- code in anonymous or memfd memory. Every program that compiles as it
  runs has such memory, and so does everything that draws with OpenGL,
- code a program loads from the user's files by its own design, such as
  plugins,
- a library reached through a root-owned path.

**Packages**

The `package` class lets grants survive rolling updates. The match is
package name plus path. The digest is not part of it.

Package ownership comes from the package manager's database, which is
root-owned. The core reads the files directly. It runs no program to
find out who a caller is.

| Package manager | Supported |
|---|---|
| pacman | yes |
| dpkg | yes |
| rpm with a SQLite database (Fedora, RHEL 9 and later) | yes |
| rpm with an `ndb` database (openSUSE) | yes |
| rpm with a Berkeley DB database | no |

Where the core understands no database, an installed program is `system`
and its grants are tied to its digest.

On a system where `/bin`, `/sbin` or `/lib` are links into `/usr`, a
package that names a file under one of them owns the file under either
name.

**Generic tools**

The generic-tool list ships with the core: `python*`, `node`, `bash`,
`awk`, `curl`, `socat`, `secret-tool`, `busctl`, `vaultctl`, the dynamic
loaders `ld-linux*`, and others. Anyone can drive these, so they never
earn an identity.

The list is only a list. A program that runs whatever it is handed and
is missing from the list has an identity until it is added.

**FUSE and AppImage**

On FUSE the contents of a file are whatever the serving program answers
each time it is asked. It can give the kernel one program to run and the
core another to take the digest of. A digest says nothing there.

This makes every AppImage `opaque`, because an AppImage runs from a
mount that its runtime serves.

**Snaps**

The core recognises a snap by the name of its control group
(`snap.<snap>.<app>-<uuid>.scope`), the way snapd tells snaps apart. It
does so only if snapd has a snap of that name installed.

Any program can ask the user's service manager for a scope of that name.
The name says no more than a path does.

**What the record is for**

The subject record is attribution. The core uses it for display,
trust-on-first-use and the audit log. A program that injects into or
scripts the named executable defeats it. This is true in system mode as
well.

### 4.3 What an identity is worth

On the core's socket a program cannot be taken for another (4.1).
Everywhere else the core relies on what another party says. Three of
those sources can be made to say what a program wants.

Anything that arrives over the message bus is therefore attribution
only, in both modes. The record says which program the bus named. A
standing grant for that program is something another program can borrow.
An `ask-always` rule keeps a borrowed grant from releasing anything
without a prompt (section 7).

What applies to all three:

- None of them helps a program that only asks for secrets.
- Each lets a program that sets out to borrow another program's standing
  grant do so.
- None can be closed from user mode.
- System mode closes none of them either. The bus, the sandboxes and the
  front end are where they were.

**The message bus names the process that opened the connection**

The front end asks the bus for the pidfd of each caller
(`GetConnectionCredentials`, `ProcessFD`). The bus took that pidfd when
the connection was opened. D-Bus has nothing that says who wrote a
message.

A program can open a bus connection, fork, and let the parent turn into
an installed program while the child keeps the connection. To the bus
the child is that installed program, and so it is to the front end and
the core. Every Secret Service implementation that tells callers apart
has this weakness.

**A sandbox's identity is self-declared**

The core knows a Flatpak program by the `/.flatpak-info` in its root and
a snap by the name of its control group. Any program can:

- start `bwrap` with a file of that name,
- start an installed Flatpak app's sandbox with a shell in it,
- ask the service manager for a scope with a snap's name.

Flatpak offers nothing a host process can verify. The core therefore
limits what a sandbox identity can do:

- An application id has to have the shape of one.
- The prompt says that the name is the sandbox's claim. It looks the
  name up only in what Flatpak and snapd export.
- Policy rules keyed on a path or a package never match a sandboxed
  subject.

**The front end is a program of the user's**

Someone else can point the installed `vault-session` at a message bus
that someone else runs. It then tells the core whatever it is made to.
A copy started with a library of the user's preloaded into it is
`opaque` (4.2) and is not accepted as a front end. Code put into it by
other means is not seen.

**Control groups and units**

Membership of a control group or a unit proves nothing either. A user's
processes can move between the groups that were delegated to that user.

## 5. Core protocol

### 5.1 Transport

- `AF_UNIX`, `SOCK_STREAM`. The user mode path is
  `/run/user/<uid>/vaultd/core.sock` (directory 0700, socket 0600).
- A frame is a 4-byte little-endian length, then one CBOR map.
- At most one file descriptor per frame, sent with `SCM_RIGHTS` on the
  `sendmsg` that carries the first byte of the frame.
- Secrets are CBOR byte strings, never text.

| Limit | Value |
|---|---|
| Request size | 1 MiB |
| Answer size | 64 MiB |
| Connections at once | 128 |
| Connections from one process | 32, counted by the process that connected |

An answer can be a list of everything in the store, which is why its
limit is higher. The core refuses a longer answer with `invalid`, and
the connection goes on.

```
request   { "id": u64, "method": text, "params": map }
response  { "id": u64, "ok": map }  |  { "id": u64, "err": { "code": text, "msg": text } }
event     { "event": text | { text: map } }
```

The core never delays a response for user interaction. Anything
interactive returns at once and completes through an event.

Request ids start at 1. A response with id 0 means the core is ending
the connection, and it carries the reason:

- too many connections,
- a request from a process the connection does not belong to,
- a greeting that was not confirmed,
- a process that runs another program than the one the core greeted.

### 5.2 Errors

The error codes are `locked`, `needs_consent`, `denied`, `not_found`,
`exists`, `invalid`, `rate_limited`, `unsupported` and `internal`.

A `needs_consent` about a single item names the item. A front end that
gets it from a write then knows which item to ask the user about,
without searching for it first.

### 5.3 Methods

**Handshake**

A connection starts with two requests.

| Step | Request | Reply |
|---|---|---|
| 1 | `Hello { version, channel, client }` | `Hello { version, mode, state, token }` |
| 2 | `Confirm { token }` | `Done` |

- The protocol version is 2. The core refuses a `Hello` with another
  version.
- `token` is a random value. `Confirm` has to carry it back, and the
  core handles no other request before it (4.1).
- The client in `vaultd-proto` does both steps when it connects. A
  program that uses it needs no code for the handshake.

**Requests**

| Method | Purpose | Consent |
|---|---|---|
| `Hello` | Version and channel negotiation. The reply carries `token`. | |
| `Confirm` | Returns the `token` of the greeting. Must be the second request. | |
| `Status` | Store and collection lock state. | |
| `Whoami` | The subject record the core built for the caller. | |
| `Init` | Create the store. Returns the recovery code once. | |
| `Unlock` | Load the master key from a password or recovery code. Counts as `Authenticate` on a direct connection. | |
| `Lock` | Drop all keys. | |
| `Authenticate` | Prove knowledge of the store password on this connection. | |
| `SetPassword` | Replace the password keyslot. | fresh password |
| `ListCollections`, `CreateCollection` | | fresh password to take an alias that is in use |
| `DeleteCollection`, `SetAlias` | | fresh password |
| `Search` | Find items by attributes. | |
| `ListItems`, `GetItem` | Item references and metadata. | |
| `CreateItem` | Store a secret. The creator receives a grant. | |
| `UpdateItem`, `DeleteItem` | | grant with the operation |
| `RequestAccess` | Turn a consent into a grant. | per policy |
| `GetSecret` | Release a secret. Never a key the core signs with (section 13). | grant or per policy |
| `GetSecretFor` | `GetSecret`, with the name of the command the caller is about to start with the secret. The audit log records the name as the caller's claim. | grant or per policy |
| `SshGenerate` | Have the core make an SSH key. Returns its public half. | fresh password |
| `SshList` | The SSH keys the core holds: label, public half, fingerprint. | |
| `ListGrants`, `RevokeGrant` | | fresh password |
| `AddGrant` | Let a program, named by the path of its executable, use an item or a collection without being asked. Direct channel only. | fresh password, and root in system mode (12.3) |
| `GetPolicy` | | fresh password |
| `SetPolicy` | | fresh password, and root in system mode (12.3) |
| `AuditTail`, `AuditVerify` | Read the audit log. Check its chain. | |
| `Check` | Read every row back and list what does not hold up. Changes nothing. | fresh password |
| `Export` | Write a backup, or everything in the clear, into the file whose descriptor comes with the request. Direct channel only. | fresh password, and root in system mode (12.3) |
| `Import` | Add what a backup holds and the store does not, from the file whose descriptor comes with the request. The file is an encrypted backup with its passphrase, or the same contents in the clear. Direct channel only. | fresh password, and root in system mode (12.3) |
| `Subscribe` | Receive store events on this connection. | |
| `StartConsent` | Ask the user to unlock the store, or for access to items. Returns a ticket at once. | |
| `GetConsent` | A ticket's state, while it waits and for a minute after. | |
| `CancelConsent` | Withdraw a request, on the connection that made it. | |
| `ListConsents` | Every request waiting for the user. | |
| `AnswerConsent` | Answer a waiting request from a terminal. Direct channel only. | the password |

**Fresh password**

"Fresh password" means a successful `Authenticate` or `Unlock` on the
same connection within the last 60 seconds. A lock ends it on every
connection.

**Password throttle**

Five wrong passwords or recovery codes within five minutes block further
attempts until the oldest one ages out.

Password checks run outside the core's lock, so a slow KDF never stalls
other connections.

**Events**

| Event | Sent to |
|---|---|
| `ConsentCompleted` | The connection that made the request, always. |
| `Locked`, `Unlocked` | Connections that sent `Subscribe`. |
| `ItemCreated`, `ItemChanged`, `ItemDeleted` | Connections that sent `Subscribe`. |
| `CollectionCreated`, `CollectionChanged`, `CollectionDeleted` | Connections that sent `Subscribe`. |

The core queues events per connection. Each connection's thread writes
its events between responses, so a client that stops reading holds up
nobody else. The core closes a connection that falls 256 events behind.
The client learns from that that its picture of the store is stale.

### 5.4 Access states

`Search`, `ListItems` and `GetItem` report one state per item, for the
calling subject.

| State | Meaning | Secret Service mapping |
|---|---|---|
| `granted` | A grant or allow rule covers it. | unlocked |
| `ask` | A decision is needed. | locked. `Unlock` returns a prompt |
| `denied` | A deny rule matches. | locked. The prompt completes as dismissed |
| `locked` | The collection key is not loaded. | locked. `Unlock` returns a prompt |

The core never hides an item. A client that sees no match assumes the
secret does not exist and may overwrite it.

### 5.5 Consent

**Levels**

There are two consent levels. There is no bare "click to allow".

| Level | How the core checks it | State |
|---|---|---|
| `password` | The core verifies the bytes by unwrapping the password keyslot. Failed attempts are rate limited. | implemented |
| `touch` | The core talks to a FIDO2 token itself and requires user verification. | planned |

A click can be produced by input injection on every current compositor.
It proves nothing, so the core does not offer it.

**Delivery**

A consent reaches the core in one of two ways.

Inline (implemented): a client with a terminal calls `Authenticate` with
the password. For the next 60 seconds that connection satisfies
password-level consent. This is sound in user mode because a program
that knows the password can already decrypt the database. In system mode
the password alone does less (12.3, 12.4).

Prompted: a client calls `StartConsent` and gets a ticket back at once.
The core queues the request and starts `vault-prompt` with one end of a
socket pair. The password typed there goes to the core, and the core
checks it. The core shows one prompt at a time. The others wait their
turn.

**Ticket states**

A ticket ends in exactly one of three states. `ConsentCompleted`
announces the state.

| State | When |
|---|---|
| `granted` | The password was right. The grants exist, at the lifetime the user picked. |
| `denied` | Policy rules the request out, or the requester became another program while the user was asked. Asking again will not help. |
| `dismissed` | Everything else. The user said no, did not answer in two minutes, or typed three wrong passwords. The requester withdrew, disconnected or exited. The store was locked. `vault-prompt` crashed. |

**Lifetimes on offer**

The prompt offers every lifetime up to the shortest of these three:

- what the client asked for,
- what policy allows for the items,
- what the requester's class can hold.

For a packaged, system or sandboxed program the prompt preselects "until
the store locks". For anything else it preselects the shortest choice.

For an item under an `ask-always` rule the prompt offers `once` and
nothing longer (section 7).

**Requests on a locked store**

The core queues a request for items as it is while the store is locked.
The password that answers the request opens the store and gives the
access. The user is asked once.

Policy is sealed with the store, so the core applies it when the store
opens. Until then the prompt has no item names to show, and it says so.

**The requester is checked again**

The core inspects the requester again when the password arrives. The
grant goes to what the process is at that moment. The core gives it only
if that is still the program the prompt named.

**Limits and back-off**

| Limit | Value |
|---|---|
| Requests waiting at once | 16 |
| Requests waiting per process | 4 |
| Time to answer a prompt | two minutes |
| Wrong passwords at one prompt | three |
| Wait after a refused request | 5 seconds, doubling each time up to 5 minutes |

- The wait applies after a request that reached the screen ends without
  a grant. It applies to the same program (class and executable). A
  grant resets it.
- Asking for the same thing twice returns the same ticket.
- Wrong passwords at the prompt count towards the password throttle
  (5.3).

**No prompt program, or no display**

If the core cannot start `vault-prompt`, or `vault-prompt` reports that
it has nowhere to put a window, the request stays waiting. You answer it
from a terminal with the password, on the direct channel:

```
vaultctl consent list
vaultctl consent allow
vaultctl consent deny
```

This also works while a prompt is up. The prompt then closes.

**Which display**

`vault-prompt` gets a fixed list of variables from the core's
environment (`WAYLAND_DISPLAY`, `DISPLAY`, `XDG_RUNTIME_DIR` and the
like) and nothing else.

The core uses a display the requester named only when it knows no
display at all, because it was started before the session. Then it
accepts only a Wayland socket name or a local X display number, never a
path or a host.

**The prompt program**

- `vault-prompt` inherits its socket and no other descriptor.
- It never holds keys and never touches the store.
- The core starts the binary installed next to `vaultd`, never one found
  through `PATH`.

**The prompt in system mode**

In system mode the core runs as another user and cannot reach the
owner's display. The front end starts the prompt instead.

1. The core tells its subscribers that a prompt is wanted
   (`PromptWanted`).
2. The front end, which runs in the session, starts
   `vault-prompt --attach <socket>`.
3. The prompt connects to the core like any client and says
   `ShowConsent`.
4. If a request is waiting, the connection belongs to the prompt from
   then on. It carries what the socket pair carries in user mode.

The core accepts `ShowConsent` only from the program it would have
started itself. This keeps other programs from holding up the queue. It
is no defence. A program of the user's can start that same binary, and
can draw its own prompt in any case.

If no prompt connects within ten seconds, the request waits for
`vaultctl consent`, as it does with no prompt program at all. A prompt
with nowhere to show a window says so on the connection, with the same
result.

**Where the prompt is shown**

On a compositor with the layer shell the prompt is a surface of the
overlay layer that asks for exclusive keyboard focus. A window that
opens while the prompt is up does not get what is typed.

On any other compositor the prompt is a window, and the compositor
decides which window that is.

The overlay makes the real prompt dependable. It is no defence, because
any program can put up its own overlay.

**What consent does not solve**

Any program of the same user can draw an identical window and ask for
the password. It can also start its own core and point that core at a
display of its choosing. This stays true until consent can be a hardware
touch.

## 6. Grants

A grant says that a subject may perform certain operations on an object.

| Field | Values |
|---|---|
| subject | `package{name, path}`, `digest{sha256, path}`, `sandbox{engine, app_id}`, `instance(id)` |
| object | `item(id)`, `collection(id)` |
| ops | any of `read`, `write`, `delete` |
| level | consent level that produced it |
| lifetime | `once`, `process`, `session`, `persistent` |
| origin | `creator`, `consent`, `admin` |

### Rules

1. A grant never names a PID. `process` and `once` grants are bound to
   the pidfs instance id and die with the process.
2. The class of the subject sets the longest lifetime.

   | Class | Longest lifetime |
   |---|---|
   | `package`, `sandboxed` | `persistent` |
   | `system`, `user-binary` | `persistent`, pinned to the digest |
   | `interpreter` | `process` |
   | `opaque` | `once` |

3. The creator owns. The subject that creates an item receives a grant
   for it with all three operations, at the longest lifetime its class
   allows. This keeps prompts rare. A program that reads back what it
   stored never asks.
4. A `once` grant is consumed by the next `GetSecret` from that
   instance. A `once` grant that does not cover reading is consumed by
   its first use instead. A one-time consent to change or delete an item
   is therefore good for one change.
5. `session` and shorter grants live in memory only and end when the
   store locks. `persistent` grants are stored encrypted, one row each.
6. An item brought over from another keyring has no creator, and so no
   grant. Each program asks once for the items it used to own.
7. The password can name a program. `AddGrant` takes the path of an
   executable and gives the program found there a `persistent` grant of
   origin `admin`.
   - Where a package owns the file, the grant goes to that package.
   - Otherwise the grant goes to that exact file, by its digest.
   - The core refuses it for a script and for a program that runs
     whatever it is handed, for the same reason that such programs never
     keep a grant (section 15).
   - A second `AddGrant` for the same program and object widens the
     grant the first one made.
   - In system mode the core accepts `AddGrant` from root only (12.3).

## 7. Policy

Policy decides what happens when no grant matches. It is an ordered list
of rules. Two actions, `deny` and `ask-always`, come before grants.

### Evaluation

For an operation on an item, the core takes the first step that applies:

1. A matching rule with `action = "deny"` gives `denied`. Any matching
   deny rule counts, wherever it stands in the list.
2. A matching rule with `action = "ask-always"` gives `ask`. Any
   matching `ask-always` rule counts, wherever it stands in the list. A
   rule above it that allows does not get around it. No standing grant
   counts (see [Asking every time](#asking-every-time)).
3. A matching grant gives `granted`.
4. The first matching rule gives its action.
5. The built-in default is `ask` at `password` level, longest lifetime
   `once`.

### Default policy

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

### Match keys and actions

| Match key | Notes |
|---|---|
| `subject.class` | |
| `subject.package` | Never matches an `opaque` or `sandboxed` subject. |
| `subject.exe` | Glob. Never matches an `opaque` or `sandboxed` subject. |
| `subject.app_id` | Never matches an `opaque` subject. |
| `object.collection` | Takes ids and aliases. |
| `op` | |
| `channel` | |

Actions are `allow`, `ask`, `ask-always` and `deny`.

Identity keys and `opaque` subjects:

- `subject.package`, `subject.exe` and `subject.app_id` name an
  identity. They never match an `opaque` subject. The executable path of
  an `opaque` subject is whatever its mount namespace says, and an
  `allow` rule keyed on a path must not be satisfiable that way.
- For the same reason `subject.package` and `subject.exe` never match a
  `sandboxed` subject.
- The same applies to `deny`. A `deny` rule keyed on an identity does
  not apply to an `opaque` subject. Write a rule that must keep
  something out on class, collection or operation.

Other notes:

- Any program that builds a sandbox with the right name satisfies
  `subject.app_id` (section 4.3). An `allow` rule on it allows every
  program that takes that trouble.
- While the store is unlocked, the core reads which collection has an
  alias from the collections' sealed descriptions. It does not use the
  copy that the database keeps in the clear for a locked store.
- The core rejects `level = "touch"` until FIDO2 keyslots exist.
- Storing a new item needs no consent, because it discloses nothing. A
  `deny` rule on `write` still applies.

The policy is stored inside the database as an authenticated blob. It is
edited only through the core. In system mode the core accepts a new
policy from root only (12.3).

### Asking every time

Anything that arrives over the message bus is attributed to the program
the bus names, and a program can borrow that name (section 4.3). A
standing grant is therefore something a program can borrow. Every item
has one, for the program that stored it.

Under a rule with `action = "ask-always"` no standing grant counts,
including the grant of the program that stored the item. The core allows
an operation in two cases only:

- A prompt was answered for it. The answer leaves a `once` grant for
  that process, and the next use consumes it.
- The caller gave the store password on the same direct connection, as
  `vaultctl` does.

The prompt offers `once` and nothing longer. The rule's `max_lifetime`
has no effect.

Everything in the collection with the alias `bank` asks every time:

```toml
[[rule]]
object.collection = ["bank"]
action = "ask-always"
```

The same for requests that arrive through the front end only. A program
that talks to the core itself keeps its grants:

```toml
[[rule]]
object.collection = ["bank"]
channel = ["relayed"]
action = "ask-always"
```

Limits:

- Every read costs a prompt. A program that reads its secret at every
  start, such as a browser or a mail client, prompts at every start.
- The prompt names the program the bus names. A borrowed name shows in
  the prompt as the program it was borrowed from.
- Whoever has the store password can answer the prompt, or read the item
  over a direct connection (12.4).

### Metadata

Each collection is `private` (the default) or `open`.

| Collection | What a same-user caller without a grant can do |
|---|---|
| `private` | Find an item by presenting its exact attributes, and learn its id and access state. It cannot read the label or the attributes, so it cannot enumerate which sites and accounts are stored. |
| `open` | Read labels and attributes, as in today's keyrings. |

## 8. Storage

The store is one SQLite database in WAL mode at `<data-dir>/store.db`,
mode 0600, and the file `<data-dir>/service.key`. The core encrypts
every sensitive column before it reaches SQLite.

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

| Key | Name | What it is |
|---|---|---|
| MK | master key | 32 random bytes, unwrapped at unlock. |
| CK | collection key | 32 random bytes per collection. |
| SK | service key | 32 random bytes available before unlock, kept in `service.key`. |

A collection's protection decides which keyslots can unwrap its CK:

| Protection | CK is wrapped under | State |
|---|---|---|
| `login` | MK | implemented |
| `gesture` | a hardware keyslot only | planned |

SK protects no secrets. It lets the core match attributes and write
audit records while the store is locked.

Primitives:

- XChaCha20-Poly1305 with random 24-byte nonces.
- HKDF-SHA256.
- HMAC-SHA256.
- Argon2id, calibrated at setup to about half a second, with a floor of
  64 MiB.

Every ciphertext binds the store id, a table tag and the row id as
associated data. A row cannot be moved to another row or another store.

The descriptions of collections and items also bind the row's version,
which is stored beside them. That catches a ciphertext put under another
version. It does not catch an older row put back whole (section 8.7).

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
transaction. An item, its search tags, the creator's grant and the audit
record of all three are kept together or not at all. The same goes for:

- deleting a collection with its items and their grants,
- moving an alias,
- changing the password,
- an import.

The core writes the audit record inside the transaction, so there is no
change without its record.

If such a request fails after rows were written, the core takes the rows
back and locks the store. What it holds in memory (grants, collection
keys, the policy) may be ahead of the file, and the next unlock reads
the file again.

The database runs with `synchronous=FULL`, so a change that was answered
is on disk. A crash test starts the core as a process, kills it with
SIGKILL at random moments and checks what it left (see Tests in the
README).

### 8.5 Formats and upgrades

`meta.format` holds the format of the store. The core reads it before
anything else when it opens the file, before it sets the journal mode or
creates a table.

- The core refuses a format newer than the code and leaves the file as
  it was.
- The core brings an older format up one step at a time. It first
  checkpoints the file and copies it to `store.db.format-N`. Every step
  and the new format number are then one transaction. A step that fails
  leaves the store in its old format.
- A step, once released, is never changed.

Format 1 is the only format. Backup files and their contents have
separate version numbers, checked the same way.

### 8.6 Backups

The core writes and reads backups itself. The client opens a regular
file and passes its descriptor with the request.

- The core reads the store in one piece under its lock. It makes the key
  and writes the file after it releases the lock, so a slow disk holds
  up nobody.
- An encrypted backup is never in the clear outside the core.
- For the plain export the core writes CBOR into a memory file, and
  `vaultctl` turns that into JSON.

An import adds collections and items by id and changes none that exist.
It adds a grant from the backup when the object of the grant exists and
the store has no grant for the same program and object. All of it is one
transaction.

[backup.md](backup.md) describes both files field by field.

### 8.7 Known limits

**Rollback**

In user mode a same-user process can replace the database with an older
copy, which undoes a revocation. It can also put back one older row. A
secret, a grant, a keyslot or the policy as the store once wrote it
still verifies. In system mode the user cannot touch the files, and this
limit is gone.

**Deletion**

In user mode a same-user process can delete rows or the file. This is
denial of service and discloses nothing. Deleting the stored policy
brings back the default rules, which allow nothing without the password.
Grants are separate rows and are not affected.

**Lockout**

A same-user process can keep the password throttle tripped by guessing
wrong on purpose. This is denial of service. Restarting the core clears
it.

**Blind index**

Someone who holds the database and `service.key` can test guesses of
attribute values offline. They learn nothing about labels or secrets.
Two items with the same attribute have the same tag, so the database
alone shows which items share an attribute, though not which attribute.

**Consent requests**

Any program of the user's can dismiss a waiting consent request without
the password. Several processes together can fill the queue (16 waiting,
4 from one process) or take every connection. This is denial of service.
The same program can stop the core outright.

**Who answers**

A client does not check what is listening on the core's socket. In user
mode the socket is in the user's runtime directory. Whatever a program
of the user's puts there receives what the client sends, including the
login password from the PAM module. In system mode the socket is in a
directory owned by root, and clients look nowhere else once the system
keeps the store (12.2).

**Copies in memory**

The core keeps keys and secrets in memory that is wiped and, where the
kernel allows, hidden. Two kinds of intermediate copy are not wiped:
what the CBOR decoder buffers for a message with flattened fields, and
the big integers of the front end's key exchange.

## 9. Audit

### What is recorded

The core writes an audit record for:

- every release or refusal of a secret,
- every change to an item, collection, alias, grant, policy or password,
- every unlock or authentication attempt, successful or not.

The core does not log searches and metadata reads.

A record holds time, event, subject (class, package, executable, digest,
instance, parent chain), object ids, operation, outcome, consent level,
grant id and channel. Records never contain labels or secrets.

The core releases a secret only after it has written the record.

### The chain and the journal

- Records form an HMAC chain under AK, so edits and gaps are detectable.
  AK comes from SK, so the core can write the audit log while the store
  is locked.
- The core also sends each record to the journal. The user cannot write
  journal files, so truncating the database log does not erase the copy.
- In user mode SK is a file the user can read. The chain catches
  accidents and careless edits. It does not catch a same-user program
  that sets out to forge it. The journal copy is the stronger record
  there.
- `AuditVerify` checks the records that are present. It cannot tell that
  records were cut off the end, or that the starting point in
  `meta.audit_base` was moved forward. Detecting that takes a comparison
  of the audit log with the journal.

### Notification

`notify` on a rule marks the record. Nothing is shown on the desktop
yet.

### Retention

The core removes records older than a year. It does so when it starts
and about daily after that.

```
vaultd --audit-keep-days <days>
```

A value of 0 keeps everything.

The core keeps the number and chain value of the last record removed in
`meta.audit_base`, so the rest still verifies. It appends a record of
the removal.

### Planned

- Alarms for decoy items.
- Alarms for sweeps (many distinct secrets read by one subject in a
  short time).
- Desktop notifications.

## 10. Secret Service front end

`vault-session` owns `org.freedesktop.secrets` on the session bus. It
implements `org.freedesktop.Secret.Service`, `.Collection`, `.Item`,
`.Session` and `.Prompt`, with both the `plain` and
`dh-ietf1024-sha256-aes128-cbc-pkcs7` session algorithms.

The front end holds no keys and makes no decisions. It passes each call
to the core on the relayed channel together with the caller's process,
and the core decides for that process.

### Caller identity

For every sender the front end asks the bus for
`GetConnectionCredentials` and takes the `ProcessFD` from the answer.
That is a pidfd the bus obtained from the client's socket. It names the
process that connected and cannot be a reused PID.

The front end keeps the pidfd for as long as the sender is on the bus.
It refuses a sender for which the bus gives no pidfd.

### No object tree

The front end keeps nothing about the store. A call names a path, the
path says what the call is about, and the front end builds the answer
from what the core says at that moment for that caller.

Dispatch is by hand, without the D-Bus library's object server, because
the same object has to answer differently to different callers.

### Paths

| Object | Path |
|---|---|
| Collection | `/org/freedesktop/secrets/collection/<id>` |
| Item | `<collection>/<item id>` |
| Collection by alias | `aliases/<alias>` |
| Default collection | also `collection/login`, which some clients hard-code |

Ids are lower-case hex. The paths the front end hands out are always the
ones made from ids.

### Lock state per caller

A collection is locked when the store is. An item is locked for a caller
when that caller has no grant to read it. Two clients can therefore see
different values of `Item.Locked` for one item.

The front end sends a change of an item's lock state only to the client
it is true for, as `PropertiesChanged` carrying the new value. It never
sends an invalidation, because libsecret keeps reading its cached value
after one.

### Calls

| D-Bus call | Core call | Notes |
|---|---|---|
| `Service.SearchItems`, `Collection.SearchItems` | `Search` | `granted` → unlocked, everything else → locked. Works on a locked store. |
| `Item.GetSecret`, `Service.GetSecrets` | `GetSecret` | No grant or a locked store → `IsLocked`, at once. `GetSecrets` leaves such items out. |
| `Service.Unlock` | `StartConsent` | Read access to the items named, or opening the store, or both in one request. Returns a prompt unless everything named is open already. |
| `Service.Lock` | `Lock` | Naming any collection locks the store. Items alone change nothing. |
| `Collection.CreateItem` | `CreateItem` | The creator's grant makes the item readable at once. |
| `Item.SetSecret`, setting `Label`, `Attributes`, `Type` | `UpdateItem` | |
| `Item.Delete` | `DeleteItem` | Without a grant: a prompt for consent to delete, once. |
| `Service.CreateCollection` | `CreateCollection` | Only the alias `default` may be asked for, and a collection that has it is returned as it is. On a locked store: a prompt. |
| `Prompt.Prompt` | `StartConsent` | The core shows its own prompt. The window id is ignored. |
| `Prompt.Dismiss`, a client leaving the bus | `CancelConsent` | |

### Held writes

The front end holds the reply to a write that needs consent. This
applies to:

- `CreateItem` with `replace` that hits an item the caller may not
  write,
- `SetSecret`,
- setting a property.

The front end does not answer these with an error or a prompt object.
The reply waits while the core asks the user for consent to write that
one item. It then carries the result, or `IsLocked` if the user said no.

The reasons:

- `SetSecret` and `Properties.Set` have no way to return a prompt.
- Of the clients that get a prompt from `CreateItem`, python's
  secretstorage ignores it and reports success.

The front end does not hold reads. Clients are written to get `IsLocked`
and then unlock, and a client that lists everything would otherwise
raise a prompt per item.

### Not available on the bus

These calls answer `NotSupported`:

- `Collection.Delete`,
- moving an alias with `SetAlias`,
- renaming a collection.

In the core they need a password presented on the same connection, which
a relayed connection cannot do. They also change what every other client
sees. Use `vaultctl` for them.

### Errors

| Core error | D-Bus error |
|---|---|
| `locked`, `needs_consent` | `org.freedesktop.Secret.Error.IsLocked` |
| `not_found` | `NoSuchObject` |
| `denied` | `org.freedesktop.DBus.Error.AccessDenied` |
| `invalid` (also the answer of a store that was never set up) | `InvalidArgs` |
| `rate_limited` | `LimitsExceeded` |
| `unsupported` | `NotSupported` |
| anything else, and a core that cannot be reached | `Failed` |

### Limits

| Limit | Value |
|---|---|
| Sessions per client | 32 |
| Unanswered requests per client | 8 |
| Items per call | 256 |
| Calls waiting in all | 512 |
| Lifetime of a prompt object nobody starts | five minutes |

### Requirements from clients

These come from reading and running clients.

1. Reply to every method call at once, except the held writes above and
   the wait for `Prompt.Completed`. Chromium gives up on a call after a
   few seconds.
2. The `locked` array contains true matches only. libsecret unlocks the
   first entry and reads it.
3. Never hide an item.
4. `Completed` is the first signal a client receives after it starts a
   prompt. go-keyring takes whatever signal arrives first as the
   prompt's result, so the front end sends the notice that an item's
   lock state changed after it.
5. Keep attributes byte-identical on import. Chromium finds its storage
   key by schema and attributes.

### 10.1 The portal for sandboxed programs

A Flatpak app without access to the Secret Service keeps its secrets in
a file that it encrypts with a key from the desktop portal. The portal
asks a backend for that key. `vault-session` is such a backend.

| | |
|---|---|
| Bus name | `org.freedesktop.impl.portal.desktop.vaultd` |
| Object path | `/org/freedesktop/portal/desktop` |
| Method | `org.freedesktop.impl.portal.Secret.RetrieveSecret` |

The key is an ordinary item in the default collection. It is 64 random
bytes and carries the attributes GNOME's keyring uses for the same
purpose (`xdg:schema=org.freedesktop.portal.Secret`, `app_id=<id>`).

The front end trusts no caller for being the portal.

- The key is created for the caller, and so belongs to the caller. In
  normal use that is the portal.
- A program that calls the backend itself gets a key made for it under
  its own identity. It can read the portal's key only through a prompt,
  like any other item.
- Among the items that match, the backend uses only one the caller can
  already read. An item planted under the same attributes is never
  handed to an app as its key.

While the store is locked the request waits. All waiting requests of one
caller share a single unlock prompt. The portal can withdraw a request
by closing its handle.

The attacker can reach the session bus, so everything that arrives on
this path is attribution only, in both modes. Secrets that need more
belong in a collection with an `ask-always` rule (section 7).
Collections that need a hardware gesture are planned (8.1).

### 10.2 Reading another keyring

```
vaultctl import --from-secret-service
```

This command uses the Secret Service interface from the client side. It
talks to whatever owns `org.freedesktop.secrets` at that moment.

What it does:

1. Opens a session. The session is encrypted where the keyring offers
   that, and plain where it does not.
2. Asks the keyring to unlock what is locked and waits for its prompt.
3. Reads every collection and item.
4. Sends what it read to the core as the contents of a backup, in the
   clear, in a memory file. That is one `Import`, so one transaction.

The importer leaves out the collection a keyring keeps for one login
(`session`). It lists what it cannot read and carries on with the rest.
It refuses a keyring that is vaultd's own front end.

**Differences from a restore**

- The importer computes ids. An item's id is a hash of its collection,
  label, attributes and creation time. A collection's id is a hash of
  its object path. Reading the same keyring again therefore adds only
  what is new in it. Changing a secret in the other keyring does not
  change the item in the store.
- The keyring's default collection becomes the store's default
  collection. Programs look for their items there. Other collections
  come over under their labels.
- The importer skips an item when the store already holds another item
  with exactly the same attributes. That item was stored after the
  switch, and a program that finds its item by attributes must not find
  the old one next to it.

**Grants for imported items**

Nothing that comes over carries a grant. The importer offers one
exception and does not apply it unasked. The exception is for items that
are keys to something their program encrypted itself, because such a
program does not wait to be let in.

| Item | Recognised by | What happens without a grant |
|---|---|---|
| The key a Chromium-family browser encrypts its profile with | schema and `application` attribute | The browser is refused, carries on without the key and destroys what it cannot decrypt ([compat.md](compat.md)). |
| The keys of sandboxed programs | schema `org.freedesktop.portal.Secret` | The portal backend hands out only a key its caller can already read (10.1). The portal gets a new key, which does not open the keyring file the program encrypted under the old one. |

For these items the importer offers an `AddGrant` for the installed
executable of the browser or of the desktop portal.

### 10.3 KWallet's interface

KDE's programs, and Chromium and python-keyring on Plasma, do not speak
the Secret Service. They call `org.kde.KWallet` on `org.kde.kwalletd6`
(or `5`).

From Frameworks 6.14 KDE's daemon passes entries on to whoever provides
the Secret Service. Before that version, and where KDE's daemon is not
installed, nobody answers those calls.

```
vault-session --kwallet
```

With this option the front end takes both bus names and serves the
interface at `/modules/kwalletd6` and `/modules/kwalletd5`. It never
takes a name from a daemon that holds it.

**Entries and wallets**

An entry is an item. Its layout matches what KDE's daemon writes when it
stores through the Secret Service, so each can read what the other
wrote.

| Item field | KWallet meaning |
|---|---|
| attribute `server` | the folder |
| attribute `user` | the key |
| attribute `type` | one of `plaintext`, `map` (a JSON object of strings) and `base64` |
| schema | `org.qt.keychain` |

A wallet is a collection. The wallet KDE calls the network wallet,
`kdewallet`, is the default collection.

**Access**

The front end identifies the caller the way it identifies a Secret
Service caller, and the rules are the same.

- A program reads and changes the entries it stored without a prompt.
- For anything else the user is asked, while the call waits.
- Calls that return many entries at once never ask. They return what the
  caller may already use.
- A handle belongs to the bus connection that opened the wallet. It ends
  with that connection, and when the store locks.

**Not served**

- Changing a wallet's password and deleting a wallet. These are store
  operations, done with `vaultctl`.
- Wallets in files (`openPath`).

## 11. Unlock, locking and enrolment

```
vaultctl init
```

This creates the store, a password keyslot and a recovery keyslot. It
shows the recovery code once.

```
vaultctl unlock --recovery
vaultctl passwd
```

The first command opens the store with the recovery code. The second
then sets a new password.

### 11.1 Unlock at login

The store password is meant to be the login password, as with
gnome-keyring. `pam_vaultd.so` carries the login password to the store.

| PAM step | What the module does |
|---|---|
| `auth` | Takes the password PAM already has. If the user's core socket exists (a screen being unlocked, or any login in system mode, where the socket is there from boot), opens the store with it now. Otherwise keeps it for the next step, in memory that is wiped when PAM is done. |
| `session` | Waits up to two seconds for the socket, which appears with the user's service manager, and opens the store with the kept password. |
| `password` | After the login password has been changed, changes the store's from the old one to the new one. Without both (root setting a password) it does nothing, and the store keeps its old password. |

The module runs inside the login manager, usually as root. It is built
so that nothing it does can break a login.

- It never speaks the core protocol. It starts `vaultctl` in a child
  process.
- The child first gives up every privilege (groups, gid, uid of the user
  being logged in), closes every descriptor it inherited and keeps an
  environment of one variable.
- The password goes down a pipe to the child's standard input and
  nowhere else.
- The child gets a deadline (five seconds unless configured) and is
  killed when it passes.
- Every entry point returns `PAM_IGNORE`. A wrong password, a missing
  core, a hung helper and a store that was never created all end the
  same way. The login goes on and the store stays locked. A prompt opens
  it on first use.
- The module runs `vaultctl unlock --if-locked`. A store that is already
  open is left alone, and a mistyped screen-lock password is not counted
  against the store.
- It is written not to panic. The lints that forbid unwrapping, indexing
  and unchecked arithmetic are errors in that crate. The release profile
  aborts on a panic, and an abort would take the login manager with it.

A login without a password (autologin, a fingerprint) gives the module
nothing to carry. The store stays locked until first use.

### 11.2 Locking

The core locks when told to and when it stops. It learns of no session
event itself, because rule 2 (section 3) keeps it off every bus.

`vault-session` tells the core to lock. It uses a separate connection to
the core for this, so locking works whatever else the front end is busy
with. It gives the core three seconds to answer.

| When | How it is noticed |
|---|---|
| Before suspend or hibernate | logind's `PrepareForSleep`. The front end holds a delay lock so the machine waits until the keys are gone, then lets go. |
| Logout | logind's `SessionRemoved`, when the user is left with no session (state `lingering`, `closing` or `offline`). On most machines logging out also stops the user's services and the core with them. This case is for users whose services are kept running. In system mode the core's unit is stopped once the user's service manager has stopped (`PartOf=`, `Before=user@<uid>.service`). |
| The front end is stopped | `SIGTERM`, `SIGINT` or `SIGHUP`, which is what the service manager sends when a graphical session ends. |
| The session bus goes away | The front end's connection closes. |

Another service that takes the bus name does not lock the store. That is
a replacement and the session has not ended.

| Option | Effect |
|---|---|
| `--keep-open-on-sleep` | Turns off the lock before suspend or hibernate. |
| `--keep-open-on-exit` | Turns off the other three. |

**When the front end starts**

The front end locks the store before sleep, so it is started with the
user's services and not on first use. It may then be running before any
display exists, and it may outlive the session it started in.

The front end therefore looks up where to show a prompt when one is
needed. It prefers the display variables in the environment of the
user's service manager, which a session keeps current, over the ones it
started with.

**After a resume**

After a resume the store is locked and so is the screen. Unlocking the
screen runs the locker's PAM stack, and the `auth` step (11.1) opens the
store with the same password.

**Screen lock and idle**

Locking when the screen locks or after idle time is not built in. If you
want it, have the desktop's idle tool run one command:

```
vaultctl lock
```

**Not locked**

A second session of the same user (a console next to the desktop) keeps
the user logged in. Logging out of one of them leaves the store open.

### 11.3 Planned

FIDO2 keyslots using `hmac-secret` with user verification.

## 12. System mode

System mode is off unless root turns it on, for one user at a time.

```
vaultd-system on USER
vaultd-system off USER
```

The second command goes back to user mode. The store moves between the
two modes as plain files.

| Aspect | User mode | System mode |
|---|---|---|
| Core runs as | the user | a system user that belongs to this store alone (`vaultd-<uid>`), one core for each store owner (`vaultd@<uid>.service`), started by its socket |
| Socket | `/run/user/<uid>/vaultd/core.sock`, in a directory owned by the user | `/run/vaultd/<uid>.sock`, in a directory owned by root. The socket itself is owned by the store's owner, mode 0600 |
| Socket for root | none | `/run/vaultd/<uid>.admin.sock` (12.3) |
| Data | `~/.local/share/vaultd/` | `/var/lib/vaultd/<uid>/`, mode 0700, owned by that system user |
| Who is answered | the user | the store's owner and nobody else, root included. On the socket for root, root and nobody else |
| Native clients | `direct` channel | the same |
| Front end | the user's, `relayed` channel | the same |
| Prompt program | started by the core | started by the front end, connects to the core (5.5) |
| Protocol, storage format, password | | the same |

### 12.1 Seeing the owner's programs

The core decides by what a caller is: the file it runs, its package, its
sandbox. The kernel shows those things of a process (`/proc/<pid>/exe`
and the rest) to the process's own user, and to nobody else without
`CAP_SYS_PTRACE`. That capability would show the core every process on
the machine, so the core does not use it.

**Reading as the owner**

The kernel checks the reader's file-system identity, and that identity
belongs to a thread.

1. The core starts with `--owner`.
2. Four threads take the owner's file-system identity (`setfsuid`,
   `setfsgid`). This is the only thing the core needs `CAP_SETUID` and
   `CAP_SETGID` for.
3. Those threads inspect callers and read the files callers run. They do
   nothing else.
4. Every thread then gives up every capability and sets `no_new_privs`,
   before the core reads the first request.

There is no way back. The test that shows the boundary also shows that
no thread holds or can regain a capability, including threads started
later.

The rest of the core has nothing of the owner's. That includes the
threads that hold keys and talk to clients.

The core tells a caller apart exactly as in user mode, with the same
class and the same matcher. A grant made in one mode holds in the other.

**The unit**

- It gives the two capabilities as ambient ones and nothing else.
- Its bounding set holds only those two and the one the file capability
  asks for.
- It sets `NoNewPrivileges=`.
- It allows no address family but `AF_UNIX` and no IP traffic.
- It has the usual restrictions that work by system call filter.

The unit has none of the settings that give a service a separate view of
files or processes (`ProtectSystem=`, `ProtectHome=`, `PrivateTmp=`,
`ProtectProc=`, `PrivateUsers=`). The core has to see the owner's
programs where the owner runs them.

### 12.2 What it takes away

System mode removes the following from what a program of the user's can
do in user mode (section 1).

| What the program could do | Why it no longer can |
|---|---|
| Copy the encrypted store, or the service key | The files belong to another user, in a directory the program cannot enter. An offline guess at the password needs them. |
| With the store password, take a copy of the store, give a program a standing grant, or change the policy | The core accepts these requests from root only (12.3). |
| Roll the store back, put back an old row, delete the store | The same. |
| Stop, pause or trace the core, or read its memory | The core is a process of another user. The program can send it no signals, cannot trace it and sees nothing of it in `/proc`. |
| Stand in for the core | See below. |

A program cannot stand in for the core for these reasons:

- The unit belongs to root.
- The socket is in `/run/vaultd`, where only root creates anything.
- Once there is a store in `/var/lib/vaultd/<uid>`, the user's clients
  and the PAM module look at `/run/vaultd/<uid>.sock` and nowhere else.
  This holds while that core is stopped as well. The login password is
  therefore handed to the system's core or to nothing.
- The units in the user's service manager carry a condition and do not
  start.

### 12.3 What takes root

The store password is what a look-alike of the prompt collects. In
system mode four requests take root as well as the password. The core
refuses them unless they come from root, on a socket made for that.

| Request | Command | What it leaves behind |
|---|---|---|
| `AddGrant` | `vaultctl grant add` | a standing grant for a program named by path |
| `SetPolicy` | `vaultctl policy set` | a changed policy |
| `Export` | `vaultctl export`, encrypted or with `--plain` | a copy of the store, SSH keys included |
| `Import` | `vaultctl import`, from a backup or from another keyring | items, and grants from a backup |

The socket is `/run/vaultd/<uid>.admin.sock`. The socket unit lists it,
and a core started without the unit makes it. The core checks who
connects and answers only uid 0 there. Root still has to give the store
password. Both are needed.

```sh
sudo vaultctl --owner alice export /root/alice.vaultd
sudo vaultctl --owner alice policy set policy.toml
```

Anywhere else the core answers these requests with `denied` and this
message:

```
this store is in system mode, so this must be run as root: sudo vaultctl --owner USER ...
```

User mode has no such socket, and the password is enough there.

### 12.4 What it leaves

- The password. A program that draws a window like the prompt and gets
  the password typed into it can still do the following.
  - Read the secrets the store holds, through a direct connection that
    authenticates with the password, while the store is unlocked. The
    password also unlocks the store.
  - Answer a prompt in the user's place with `AnswerConsent`. That
    includes a request the program made for itself. What such an answer
    gives ends when the store locks: `AnswerConsent` gives no lifetime
    longer than `session` unless it comes in on root's socket. The
    prompt itself can still give `persistent`, and it runs where a
    program of the user's can reach it.

  It cannot take a copy of the store, give a program a standing grant by
  path, or change the policy (12.3). The prompt runs as the user, where
  the display is, and a program of the user's can watch or replace it.
  This ends when consent can be a touch on a hardware key that the core
  talks to itself.
- Identity is as good as its source (4.3). The message bus still names
  whoever opened a connection. A sandbox's identity is still
  self-declared. The front end is still a program of the user's that can
  be pointed at another bus. Anything that arrives
  over the message bus is attribution only.
- A program that holds a grant can be used. Another program of the same
  user can trace it, or change what it loads, and ask in its name.
- The bus name. The front end can be pushed off
  `org.freedesktop.secrets`, and another program can take the name.
- Denial of service through the protocol. This covers wrong guesses on
  purpose to trip the throttle, a full queue of consent requests, and
  dismissing a waiting consent request (8.7). Stopping the core is no
  longer possible.
- Root.

### 12.5 A core that was broken into

Suppose a request makes the core do what it was not written to do. Such
a core has the following.

- The store it keeps, with the keys if the store is open. This is the
  same as in user mode.
- The owner's files, to read and to write, through the four threads that
  read as the owner. See below.
- No capability, no way to get one, and no network.
- Nothing of another user's store. See below.

**The owner's files**

The four threads are not confined to reading. Landlock could confine
them, but it also forbids a thread to look at any process outside its
domain, and looking at other processes is the purpose of these threads.

A core that was broken into can therefore do to the owner's files what a
program of the owner's can, and to the owner's processes what such a
program could through `/proc`. The user-mode core has the same, and no
more.

**Other stores**

Each store's core runs as a system user made for that store
(`vaultd-<uid>`). `vaultd-system on` creates the user and `off` removes
it.

- The core cannot read, remove or put back the files of another store.
- The core cannot signal or look into the core that keeps another store.

`tests/system-mode.sh` turns the mode on for two users and tries each of
these as one core's user against the other's.

### 12.6 Limits

- The core cannot inspect a caller that runs under a group other than
  the owner's group (`newgrp`, `sg`). Such a caller is `opaque`.
  `--owner-group` names the group if it is not the one in the user
  database.
- The core does not answer a program that runs as a user other than the
  owner. This includes a setuid program. The one exception is root on
  the socket for root (12.3).
- System mode is tested on Arch (Linux 7.3, systemd 262). It is untested
  on a machine with SELinux enforcing, with `/proc` mounted with
  `hidepid=`, and with a home directory on a network file system.

## 13. Signing keys and helpers

A secret that is released is a copy in another program's memory. From
then on the store has no say over it. An SSH key does not have to be
released: the core signs with it (13.1). The two helpers do release
secrets, each to one narrow use (13.2, 13.3).

### 13.1 SSH keys

Every program the user runs can read a private key in `~/.ssh`. The same
key kept as an ordinary item is safe until the first program is allowed
to read it. That program then has the key.

The core therefore keeps SSH keys as items of a separate type and acts
as an SSH agent itself.

| | |
|---|---|
| Item type | `application/vnd.vaultd.ssh-key` |
| Collection | private, with the alias `ssh` |
| Algorithm | Ed25519 only |

**The key goes in and does not come out**

- `SshGenerate` makes a key in the core. `ssh-add` hands one over
  through the agent.
- The core refuses `GetSecret` on a key for every caller, with a grant
  or with the password.
- `CreateItem` and `UpdateItem` can neither make a key nor change one,
  so no program can swap a key for one it knows.
- A backup holds the keys, encrypted like the rest. The plain export
  holds them in the clear, as a plain export is meant to.

**The agent socket**

The agent is a second socket that speaks the OpenSSH agent protocol.

| Mode | Path |
|---|---|
| User mode | `ssh-agent.sock` beside the core's socket |
| System mode | `/run/vaultd/<uid>.ssh-agent.sock` |

- It serves three requests: list the keys, sign, and take a key in.
- It answers removing, locking, constraints and extensions with a
  failure.
- A message over 256 KiB ends the connection.

**Caller identity**

The core identifies the caller as on its own socket. The kernel names
the process on the other end, and the core inspects it again for each
request. That process is `ssh`, `git`'s `ssh-keygen`, or whatever else
opened the socket.

A connection belongs to one program here too. The agent protocol has
nothing that a client sends back, so there is no greeting to confirm.
The core notes the program when it reads the first message of a
connection, and ends the connection when the program changes.

One gap remains. A process that writes its first message and becomes
another program before the core reads it is taken for that program. The
window is short and a client cannot stretch it, because the agent's
answers are small and the core writes them with a time limit.

**Signing**

Signing is a read of the key's item. The same grants, policy, prompt,
lifetimes and audit log apply. "Allow until the store locks" for
`/usr/bin/ssh` is the usual choice. "Once" asks for every connection.

The core reads the purpose of the signature from the data to be signed,
where that data has a known shape:

- a login names the user,
- a signature made with `ssh-keygen -Y sign` (git's commits) names its
  namespace.

The prompt, the list of waiting requests and the audit log show the
purpose. It comes from the requester's bytes and is shown as such, with
control characters removed and cut to one line.

**A locked store**

A locked store is not a failure to an agent's client. A failure would
make the client go on to the next key or give up.

- Listing asks for the store to be opened and waits.
- Signing asks once for both opening and allowing.
- A client that hangs up withdraws its request.

**Key types**

The agent holds Ed25519 keys only. It refuses RSA and ECDSA keys when
they are offered. Ed25519 is one algorithm with no parameters to get
wrong, and current OpenSSH makes it by default. The agent does not hold
keys on hardware tokens (`sk-`) either.

**What it is worth**

A grant to `ssh` is a grant to whoever can run `ssh`, in the sense of
4.3. Any program of the user's can start `ssh` and be logged in
somewhere, while the grant lasts.

Such a program cannot take the key away with it. It cannot use the key
once the store is locked. Each use is in the audit log with its purpose.

A program that connects to the agent itself is a separate subject and is
asked.

### 13.2 git's credential helper

`git-credential-vaultd` speaks git's credential protocol to the core on
the direct channel.

The helper answers only about items it stored. It stores one item for
each protocol, host, optional path and user name, in the default
collection, with `service=git` and those four as attributes. The creator
rule makes those items the helper's, so git is not asked about what git
stored.

This narrow scope is why the helper is a separate program. `vaultctl`
hands out anything to whoever runs it, so it could not be given that
standing.

**What it is worth**

The helper is worth what `git-credential-libsecret` through the front
end is worth, without the message bus in between. Any program can run
git, or the helper, and be given a password git stored.

What it does give: the passwords are in no file, the store has to be
open, and every read is in the audit log. Where the remote takes a key,
13.1 is stronger.

**When the helper has no answer**

A helper with nothing to say prints nothing, and git asks the user. This
happens when:

- the store cannot be reached,
- the store holds nothing for the remote,
- the store is locked and is not opened in the two minutes the helper
  waits.

`store` and `erase` do nothing on a locked store. `erase` forgets a
password only if it is the one git says was refused.

### 13.3 A command started with secrets

```
vaultctl run -e NAME=ITEM -- command
```

`vaultctl run` reads the secrets with `GetSecretFor` and replaces itself
with the command, with the secrets in its environment.

- The secrets are in no argument, where every program could read them,
  and in no file.
- The caller is `vaultctl`, so it holds no grant and the password is
  asked every time.
- The audit log has the command's name as `vaultctl` gave it.
- A job that runs unattended is given a grant for its own program
  instead.

The user's other programs can read an environment through `/proc` unless
the command is closed to them. `vaultctl run` keeps a secret off the
disk and out of the shell's history. It does not hide the secret from a
program that goes looking while the command runs.

## 14. Roadmap

What is done and what is planned is in [roadmap.md](roadmap.md).

## 15. Decisions

Questions that were open during design, and how they were settled.

### Search while locked

Kept, through the blind index. The alternative is a locked store that
reports no matches, and that makes clients overwrite credentials.

The index leaks equality of guessed attribute values to someone who has
both the database and the service key. It leaks which items share an
attribute to someone who has the database.

### Metadata visibility

Private by default (section 7). Lookup by exact attributes still works
for everyone, which is all Secret Service clients need before they hold
a grant. Enumeration of labels and attributes does not work without a
grant.

### No click-level consent

A click proves nothing against input injection. With the creator rule
and package-matched grants, prompts are rare enough that asking for the
password is tolerable. The same goes for a touch, once a token is
enrolled.

### Per-caller lock state on D-Bus

`Locked` is computed per sender. Changes are signalled to that sender
only and never broadcast.

### No grants for scripts

An interpreter loads code from user-writable places without any help
from the attacker (user site-packages, `NODE_PATH`, shell startup
files). "This interpreter running this script" is therefore no identity.

Interpreters are capped at `process` lifetime. Scripts that need secrets
unattended should go through a broker helper.

### Framing

Length-prefixed CBOR. Varlink and JSON were rejected. With CBOR, secrets
travel as byte strings and never pass through string types that are hard
to zeroize.

### No helper between a program and the system's core

A setgid helper for native clients was considered for system mode. It
would have told the core who started it.

The kernel already says who wrote each request (4.1), across users as
well. A program therefore talks to the system's core over the same
socket and is identified the same way. What the core lacked as another
user was sight of the caller, and 12.1 provides that.

### Reading as the owner, without `CAP_SYS_PTRACE`

The capability would have let the core look at every process on the
machine and trace it, for as long as the core runs.

Reading as the owner takes two capabilities for the first moments only.
It shows the core nothing that the owner's programs do not see.

### Hardening checks

Two assumptions were verified on Linux 7.3 with `fs.suid_dumpable=2` and
`ptrace_scope=1`:

- a file-capability binary is shielded from its own user as described in
  section 3,
- `memfd_secret` is enabled.
