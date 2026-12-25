# vaultd design

This is the specification of `vaultd`: how it is built, what it protects
against and what it leaves open. Read it if you want to check the
security claims before you rely on them, or before you change the code.
Code comments and the other documents cite its sections by number.

`vaultd` is a secret store for the Linux desktop. It aims to replace
gnome-keyring, oo7 and KWallet as the Secret Service provider, and it
adds four things those leave out:

- Attribution. Every release of a secret names the program that asked
  for it, and the first release to a program needs a decision from the
  user.
- An audit log of every release.
- In system mode, a store that is out of reach of the user's programs.
- Signing keys that the core uses itself and hands to no program.

Grants and policy are built on that attribution. They do not separate
the programs of one user from each other, and section 4.3 explains why.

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

The store is split into two processes. The core, `vaultd`, owns
storage, keys, policy, grants and the audit log. It speaks one private
protocol on a unix socket and has no D-Bus, no UI and no user-writable
configuration. The session front end, `vault-session`, owns
`org.freedesktop.secrets` on the session bus and translates Secret
Service calls into the core protocol. It holds no keys and no persistent
state.

By default both processes run as the logged-in user, which is called
user mode. Root can instead have a user's core run as a separate system
user, which is system mode (section 12). The storage format and the
protocol are the same in both modes. The split into two processes exists
so that system mode is possible at all.

### What user mode gives

User mode makes an attack more expensive and makes it visible, but it
does not enforce a boundary between programs of the same user. What it
does give is this:

- A process that asks for every secret gets nothing without the store
  password.
- Every release of a secret is attributed to a program, logged, and
  optionally marked for notification.
- Grants and policy cannot be forged without the master key.

### What user mode does not give

Malware that runs as the same user can still:

- replace the daemon's autostart with a look-alike and phish the
  password,
- copy the encrypted database,
- pause the daemon and take over its bus name,
- roll the database back to an older copy,
- act through any program that already holds a grant,
- pass itself off as another program wherever the message bus or a
  sandbox is the source of a program's identity (section 4.3).

Section 12 lists which of these system mode removes.

### What holds in both modes

In both modes, anything that arrives over the message bus is attribution
only. A program can borrow the name the bus gives another program, and
with that name it borrows the other program's standing grants (section
4.3).

Items that matter therefore belong in a collection with an `ask-always`
rule (section 7). A borrowed grant then releases nothing until the user
answers a prompt.

## 2. Goals and non-goals

Goals:

1. A drop-in replacement for existing Secret Service clients.
2. No silent bulk read: a new (client, secret) pair needs a decision.
3. Rare prompts. Creators can read what they created, and packaged
   programs keep their grants across updates.
4. A storage format with per-collection keys, so that one collection can
   require a hardware gesture while another opens at login.
5. A core that makes no assumption about running as the user.

Non-goals:

- Protecting against root.
- Protecting a secret after it has been released to a client.
- Tamper-resistant identity for browsers, Electron apps or interpreters.
- A trusted prompt path. No Linux compositor offers one.

## 3. Components

Secret Service clients such as libsecret and Chromium reach the core
through `vault-session` on the relayed channel. Native clients such as
`vaultctl` and the helpers connect to the core directly. In user mode
the core starts `vault-prompt` over a socket pair when it needs to ask
the user.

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
| `docker-credential-vaultd` | user | no | none | implemented |
| `vault-session` | user | no | none | implemented |
| `vault-prompt` | user | no | none | implemented |
| `vault-token` | as the core | no | none | implemented |
| `vault-polkit-agent` | user | no | none | implemented |
| `pam_vaultd.so` | whatever logs the user in | no | none | implemented |
| `vaultd-system` | root | no | none | implemented |

### Design rules

System mode rests on four rules, and other sections cite them by number.

1. The core takes its paths from its command line, which in system mode
   comes from a root-owned unit. It acts on no environment variable
   except the socket-activation pair `LISTEN_FDS`/`LISTEN_PID`, and it
   reads no user-writable file outside its data directory. It passes a
   fixed list of variables that locate the session's display on to
   `vault-prompt` untouched (5.5). In system mode the core does not
   start `vault-prompt` and passes nothing on.
2. The core never draws UI and never connects to a bus.
3. The core treats everything a front end says about a caller as a
   claim. The only evidence about a caller that it accepts is a pidfd.
4. The core builds a prompt only from facts it established itself: who
   is asking, for how many items, and with which names. `vault-prompt`
   writes every sentence, and clients supply no display strings. The
   only client text a prompt can show is the label of an item that the
   client stored.

### Process hardening

- The packaged binary carries the file capability `cap_ipc_lock=ep`. A
  binary with file capabilities starts in secure-execution mode and
  non-dumpable, before its first instruction runs, so the user who owns
  the process cannot read its `/proc/<pid>/environ`, `mem`, `fd` or
  `exe`. This was verified on Linux 7.3 with `fs.suid_dumpable=2`.
- The same file capability names `cap_setuid,cap_setgid=ei`, which gives
  nothing to a user who starts the binary: a file's inheritable
  capabilities count only where the process already has them as
  inheritable, and a user's processes have none. The entry exists for
  system mode (12.1). When a file carries capabilities, the kernel
  clears the ambient capabilities a unit gave the process, and these two
  survive because the file names them.
- With `--require-secure-exec` the core exits unless it was started in
  secure-execution mode. Without the option, as in development runs, it
  falls back to `prctl(PR_SET_DUMPABLE, 0)`, which leaves a window
  between exec and that call.
- `RLIMIT_CORE=0`.
- Keys live in `memfd_secret` memory, which is absent from the kernel's
  direct map and cannot be reached through ptrace or
  `process_vm_readv`. Where the syscall is unavailable, the core falls
  back to locked, non-dumpable anonymous memory.
- Buffers that carry secrets are zeroized when they are dropped.

## 4. Channels and caller identity

### 4.1 Channels

Every connection has a channel, which is fixed by `Hello`.

| Channel | Meaning | Who the subject is | Trust |
|---|---|---|---|
| `direct` | The peer is the requester. | The process that wrote the request (`SCM_PIDFD`). | Attribution. |
| `relayed` | The peer forwards requests for others. Only the front end installed with the core may. | The process behind the pidfd attached to each request. | Attribution, as good as the front end's source for it (4.3). |

Policy can match on the channel.

**The relayed channel**

Only one program may use the relayed channel: the front end the core
was installed with. That program is the file named by `--front-end`, by
default the `vault-session` beside the core. It must run as a program
the core can identify, so an `opaque` subject or an interpreter does not
qualify. The core refuses anyone else who says `relayed`, both at
`Hello` and again on every request. Without this check, any program
could attach the pidfd of a program that holds a grant and be answered
as that program.

On a relayed connection, a request made for another process carries
that process's pidfd, and a request without a pidfd is one the relay
makes for itself. The audit record names the relay. The connection
cannot `Authenticate` or `Init`, so one password never stands in for
every program behind the relay.

**One connection, one process**

A connection belongs to the process that wrote its first request. The
socket has `SO_PASSPIDFD` set, so with everything the core reads, the
kernel supplies a pidfd of the process that wrote those bytes. A request
from any other process ends the connection, and the core refuses a
request pieced together from two writers.

The core does not ask which process called `connect()`, because that
process can hand the socket to a child and then turn into a program the
store trusts.

The option has to be on the listening socket before a client connects,
because a connection inherits the options its listener had at that
moment. Both the socket unit (`PassCredentials=yes`) and the core set
it.

A process can name another process as the writer only with
`CAP_SYS_ADMIN` over its PID namespace. An unprivileged process has that
only inside a user namespace it created, and a process in such a
namespace is `opaque`.

**One connection, one program**

A connection also belongs to the program that its process was running
when the core greeted it.

The kernel names the process that wrote a request, but the core looks at
that process when it handles the request, which can be later. Without a
further check, a process could write its requests and then exec a
program that holds a grant. The core would find that program, and a
child that kept the socket would read the answer. The core prevents this
in three steps:

- The reply to `Hello` carries a random value, `token`, and the
  client's next request must be `Confirm` with that value. The core
  handles nothing else before it.
- When it greets the process, the core notes the executable it runs, by
  device and inode.
- The core ends the connection when a later request finds the process
  running another executable.

A request written ahead of time cannot contain the token, and a program
that was exec'd into does not send it.

Where the core cannot read a process's executable, it notes that
instead, and the connection ends when a later request finds an
executable the core can read.

One case remains. A program that holds a grant and copies its input to
a descriptor it was handed can be made to write requests, for example a
program started with the connection as its standard output. That is
acting through a program that holds a grant, which section 1 already
lists.

**Who is answered**

Every caller has to be a live process of the store's owner. This holds
in system mode as well, where the core itself runs as another user, and
on this socket the core does not answer root either. In system mode the
core has one more socket, where it answers root and nobody else (12.3).

### 4.2 Subject record

For every request that touches a secret, the core builds a subject
record from a pidfd. It never accepts a PID.

1. Obtain the pidfd. On the direct channel this is the one the kernel
   attached to the request. On the relayed channel it is the descriptor
   the front end attached.
2. Read the pid and credentials with `PIDFD_GET_INFO` (Linux 6.13). On
   6.9 to 6.12 the core reads the pid from the descriptor's `fdinfo`,
   and the user from the process directory once step 3 has confirmed
   that directory. The pidfs inode number is the process instance id.
   Before 6.9 every pidfd has the same number, so the core refuses to
   start on such a kernel.
3. Open `/proc/<pid>` as a directory, then check that the pidfd is still
   alive. Every later read uses `openat` on that directory.
4. Read `exe` (path, device, inode, owner, mode, SHA-256), `status`,
   `cgroup`, the mount and user namespaces, and the parent chain.
5. Classify the subject by the table below.

| Class | Condition | Matcher for grants |
|---|---|---|
| `package` | Executable and every parent directory are root-owned and not group- or world-writable, a package owns the file, and it is not a generic tool. | package name + path |
| `system` | Root-owned chain, no owning package. | digest + path |
| `sandboxed` | Runs inside a Flatpak instance, or in the unit snapd starts an installed snap's programs in. | engine + app id |
| `user-binary` | Executable under a path the user can write. | digest + path |
| `interpreter` | Interpreter, shell or generic secret/bus tool. | process instance |
| `opaque` | Could not be inspected, is being traced, runs a deleted executable, lives in a foreign mount or user namespace, runs a file from a file system that a program serves (FUSE), or has code loaded that is not the system's (see below). | process instance |

**Loaded code**

A `package` or `system` program is taken to be the file it was started
from, running with the system's libraries. To check that, the core reads
`/proc/<pid>/maps` and looks at every file the process has mapped as
executable.

| Finding | Flag | Result |
|---|---|---|
| A file that is neither the program nor under a root-owned chain | `injected-file` | `opaque` |
| A deleted file that was not in a root-owned directory | `library-deleted` | `opaque` |
| The list cannot be read, is longer than 4 MiB, or does not show the program | `maps-unreadable` | `opaque` |
| A deleted file that was in a root-owned directory | none | unchanged |
| The start-up environment has an entry in `LD_PRELOAD` or `LD_AUDIT` that is a path and not a plain file under a root-owned chain | `preload` | `opaque` |

The last row covers a system library that an upgrade replaced, which
every long-running program has after an update.

The check catches `LD_PRELOAD`, `LD_LIBRARY_PATH` and `LD_AUDIT` that
point at the user's files, and `whoami` shows the flags it sets.

The last row is for a library that is no file on disk. A program can
be started with `LD_PRELOAD=/proc/self/fd/N`, where the descriptor is a
file made in memory (memfd). The mappings do not tell such a library
from what a program compiles for itself, so the core reads
`/proc/PID/environ` as well. A bare library name in the variable is
fine: the loader looks for it among the system's libraries. This holds
against whoever starts the program and stops there: code loaded this
way runs inside the process and can write over the environment it was
started with, after which nothing shows. It raises what the attack
takes and does not close it.

It is not applied to `sandboxed` subjects, whose paths belong to another
mount namespace, and not to `user-binary` subjects either. A user
binary's identity is the digest of a file the user chose to run, and
such programs load libraries from beside themselves as a rule.

It does not catch:

- code put in with `ptrace` between two requests and removed again,
- code in anonymous or memfd memory, which every program that compiles
  as it runs has, and so does everything that draws with OpenGL. This
  includes a library preloaded from a memfd once it has erased the
  variable that named it,
- code a program loads from the user's files by its own design, such as
  plugins,
- a library reached through a root-owned path.

**Packages**

The `package` class exists so that grants survive rolling updates. The
match is package name plus path, and the digest is not part of it.

Package ownership comes from the package manager's database, which is
root-owned. The core reads the database files directly and runs no
program to find out who a caller is.

| Package manager | Supported |
|---|---|
| pacman | yes |
| dpkg | yes |
| rpm with a SQLite database (Fedora, RHEL 9 and later) | yes |
| rpm with an `ndb` database (openSUSE) | yes |
| rpm with a Berkeley DB database | no |

Where the core understands no database, an installed program is
`system` and its grants are tied to its digest.

On a system where `/bin`, `/sbin` or `/lib` are links into `/usr`, a
package that names a file under one of them owns the file under either
name.

**Generic tools**

The list of generic tools ships with the core: `python*`, `node`,
`bash`, `awk`, `curl`, `socat`, `secret-tool`, `busctl`, `vaultctl`, the
dynamic loaders `ld-linux*`, and others. Anyone can drive these, so they
never earn an identity.

The list is only a list. A program that runs whatever it is handed but
is missing from the list has an identity until it is added.

**FUSE and AppImage**

On FUSE, the contents of a file are whatever the serving program answers
each time it is asked. It can give the kernel one program to run and the
core another to take the digest of, so a digest says nothing there.

This makes every AppImage `opaque`, because an AppImage runs from a
mount that its own runtime serves.

**Snaps**

The core recognises a snap by the name of its control group
(`snap.<snap>.<app>-<uuid>.scope`), which is how snapd tells snaps
apart, and only if snapd has a snap of that name installed.

Any program can ask the user's service manager for a scope with that
name, so the name says no more than a path does.

**What the record is for**

The subject record is attribution. The core uses it for display, for
trust on first use and for the audit log. A program that injects code
into the named executable, or scripts it, defeats the record, and this
is true in system mode as well.

### 4.3 What an identity is worth

On the core's own socket a program cannot be taken for another (4.1).
Everywhere else the core relies on what another party says, and three of
those parties can be made to say what a program wants: the message bus,
a sandbox, and the front end.

That is why anything that arrives over the message bus is attribution
only, in both modes. The record says which program the bus named, and a
standing grant for that program is something another program can
borrow. An `ask-always` rule keeps a borrowed grant from releasing
anything without a prompt (section 7).

All three sources have this in common:

- None of them helps a program that only asks for secrets.
- Each lets a program that sets out to borrow another program's standing
  grant do so.
- None can be closed from user mode.
- System mode closes none of them either, because the bus, the
  sandboxes and the front end stay where they were.

**The message bus names the process that opened the connection**

The front end asks the bus for each caller's pidfd
(`GetConnectionCredentials`, `ProcessFD`). The bus took that pidfd when
the connection was opened, and D-Bus has nothing that says who wrote a
given message.

A program can therefore open a bus connection, fork, and let the parent
turn into an installed program while the child keeps the connection. To
the bus the child is that installed program, and so it is to the front
end and the core. Every Secret Service implementation that tells callers
apart has this weakness.

**A sandbox's identity is self-declared**

The core knows a Flatpak program by the `/.flatpak-info` in its root,
and a snap by the name of its control group. Any program can:

- start `bwrap` with a file of that name,
- start an installed Flatpak app's sandbox with a shell in it,
- ask the service manager for a scope with a snap's name.

Flatpak offers nothing a host process can verify, so the core limits
what a sandbox identity can do:

- An application id has to have the shape of one.
- The prompt says that the name is the sandbox's claim, and it looks the
  name up only in what Flatpak and snapd export.
- Policy rules keyed on a path or a package never match a sandboxed
  subject.

**The front end is a program of the user's**

Another program can point the installed `vault-session` at a message bus
that it runs, and the front end then tells the core whatever it is made
to. A copy started with one of the user's libraries preloaded into it is
`opaque` (4.2) and is not accepted as a front end, but code put into it
by other means goes unseen.

**Control groups and units**

Membership of a control group or a unit proves nothing either, because a
user's processes can move between the groups that were delegated to that
user.

## 5. Core protocol

### 5.1 Transport

- `AF_UNIX`, `SOCK_STREAM`. The user-mode path is
  `/run/user/<uid>/vaultd/core.sock` (directory 0700, socket 0600).
- A frame is a 4-byte little-endian length followed by one CBOR map.
- A frame carries at most one file descriptor, sent with `SCM_RIGHTS` on
  the `sendmsg` that carries the first byte of the frame.
- Secrets are CBOR byte strings, never text.

| Limit | Value |
|---|---|
| Request size | 1 MiB |
| Answer size | 64 MiB |
| Connections at once | 128 |
| Connections from one process | 32, counted by the process that connected |

An answer can list everything in the store, which is why its limit is
higher. The core refuses a longer answer with `invalid`, and the
connection carries on.

```
request   { "id": u64, "method": text, "params": map }
response  { "id": u64, "ok": map }  |  { "id": u64, "err": { "code": text, "msg": text } }
event     { "event": text | { text: map } }
```

The core never delays a response to wait for the user. Anything
interactive returns at once and completes later through an event.

Request ids start at 1. A response with id 0 means the core is ending
the connection, and it carries one of these reasons:

- too many connections,
- a request from a process the connection does not belong to,
- a greeting that was not confirmed,
- a process that runs another program than the one the core greeted.

### 5.2 Errors

The error codes are `locked`, `needs_consent`, `denied`, `not_found`,
`exists`, `invalid`, `rate_limited`, `unsupported` and `internal`.

A `needs_consent` error about a single item names the item, so a front
end that gets it from a write knows which item to ask the user about
without searching for it first.

### 5.3 Methods

**Handshake**

A connection starts with two requests.

| Step | Request | Reply |
|---|---|---|
| 1 | `Hello { version, channel, client }` | `Hello { version, mode, state, token }` |
| 2 | `Confirm { token }` | `Done` |

- The protocol version is 8, and the core refuses a `Hello` with any
  other version.
- `token` is a random value that `Confirm` has to carry back. The core
  handles no other request before it (4.1).
- The client in `vaultd-proto` does both steps when it connects, so a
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
| `NewRecoveryCode` | Replace the recovery keyslot. Returns the new code once; the one before opens nothing. | fresh password |
| `ListCollections`, `CreateCollection` | | fresh password to take an alias that is in use |
| `DeleteCollection`, `SetAlias` | | fresh password |
| `Search` | Find items by attributes. | |
| `ListItems`, `GetItem` | Item references and metadata. | |
| `CreateItem` | Store a secret. The creator receives a grant. | |
| `CreatePersonal`, `EditPersonal` | Create or edit a personal credential. Direct channel only. | fresh proof, and root in system mode to keep grants on replacement |
| `RevealPersonal`, `DeletePersonal` | Read or delete a reviewed personal item through the normal authorization and audit paths. Direct channel only. | fresh proof and current revision |
| `Lookup` | Observe unmatched searches and manage connections (section 10). Direct channel only. | fresh proof, and root in system mode to issue grants |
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

"Fresh password" in the table means a successful `Authenticate` or
`Unlock` on the same connection within the last 60 seconds. A lock ends
it on every connection.

**Desktop sessions**

A non-admin direct connection can exchange its credential proof for a
limited desktop session. The daemon consumes the general proof. While
the session is active, the connection can inspect metadata, maintain
personal item names and attributes, create personal items and observe
lookups. The allowlist excludes generic reads, backup operations, key
management and changes to access policy. Normal policy denials, revisions,
ownership checks and system-mode administrator checks still apply.

The default inactivity deadline is five minutes. Focused input is coalesced
and reported with its age. The daemon checks expiry before processing the
report and caps the session at eight hours. Input reports are client
assertions. A client with a session can keep its own limited access alive
until the cap. A report never supplies proof for sensitive work.

By default, a reveal, a change to an existing value, a connection or grant,
revocation, deletion or a settings change requires a new credential. The
result authorizes one matching purpose on the same connection. For reveals
and sharing separately, the user can choose to reuse proof for 60 seconds.
Settings are sealed in the vault and changes are committed with an audit
record. A change retires other desktop sessions. A vault lock invalidates
all sessions through the lock epoch.

**Password throttle**

Five wrong passwords or recovery codes within five minutes block further
attempts until the oldest of them ages out.

Password checks run outside the core's lock, so a slow KDF never stalls
other connections.

**Events**

| Event | Sent to |
|---|---|
| `ConsentCompleted` | The connection that made the request, always. |
| `Locked`, `Unlocked` | Connections that sent `Subscribe`. |
| `ItemCreated`, `ItemChanged`, `ItemDeleted` | Connections that sent `Subscribe`. |
| `CollectionCreated`, `CollectionChanged`, `CollectionDeleted` | Connections that sent `Subscribe`. |
| `PromptWanted` | Connections that sent `Subscribe`, when the core cannot start a prompt itself. |
| `Alert` | Connections that sent `Subscribe`. A record to show the user now, with the labels that may be shown (section 9). |

The core queues events per connection, and each connection's thread
writes its events between responses, so a client that stops reading
holds up nobody else. The core closes a connection that falls 256 events
behind, and the closed connection tells the client that its picture of
the store is stale.

### 5.4 Access states

`Search`, `ListItems` and `GetItem` report one state per item, for the
calling subject.

| State | Meaning | Secret Service mapping |
|---|---|---|
| `granted` | A grant or allow rule covers it. | unlocked |
| `ask` | A decision is needed. | locked. `Unlock` returns a prompt |
| `denied` | A deny rule matches or a private key belongs to a different application. | locked. The prompt completes as dismissed |
| `locked` | The collection key is not loaded. | locked. `Unlock` returns a prompt |

The core keeps ordinary matches discoverable. Clients may assume that
a missing item needs to be created. Private keys have separate owners,
so a different app can safely create a key with identical attributes.
The core rechecks the owner when creating or replacing a key (section 10).

### 5.5 Consent

**Levels**

There are two consent levels, and neither of them is a bare "click to
allow".

| Level | How the core checks it | State |
|---|---|---|
| `password` | The core verifies the bytes by unwrapping the password keyslot. Failed attempts are rate limited. | implemented |
| `touch` | A FIDO2 key signs a challenge the core just made, with user presence and user verification. The core checks the signature against the public key it sealed when the key was added. | implemented |

Input injection can produce a click on every current compositor. A click
therefore proves nothing, and the core does not offer it.

**Delivery**

A consent reaches the core in one of two ways.

Inline (implemented): a client with a terminal calls `Authenticate` with
the password, and for the next 60 seconds that connection satisfies
password-level consent. In user mode this is sound, because a program
that knows the password can already decrypt the database. In system
mode the password alone does less (12.3, 12.4).

Prompted: a client calls `StartConsent` and gets a ticket back at once.
The core queues the request and starts `vault-prompt` with one end of a
socket pair. The password typed into the prompt goes to the core, which
checks it. The core shows one prompt at a time, and the other requests
wait their turn.

**Ticket states**

A ticket ends in exactly one of three states, and `ConsentCompleted`
announces which.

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
the store locks", and for anything else it preselects the shortest
choice.

For an item under an `ask-always` rule the prompt offers `once` and
nothing longer (section 7).

**Requests on a locked store**

While the store is locked, the core queues a request for items as it
stands. The password that answers the request both opens the store and
gives the access, so the user is asked once.

Policy is sealed with the store, so the core applies it only when the
store opens. Until then the prompt has no item names to show, and it
says so.

**The requester is checked again**

When the password arrives, the core inspects the requester again. The
grant goes to what the process is at that moment, and the core gives it
only if that is still the program the prompt named.

**Limits and back-off**

| Limit | Value |
|---|---|
| Requests waiting at once | 16 |
| Requests waiting per process | 4 |
| Time to answer a prompt | two minutes |
| Wrong passwords at one prompt | three |
| Wait after a refused request | 5 seconds, doubling each time up to 5 minutes |

- The wait applies after a request that reached the screen ends without
  a grant, and it applies to the same program (class and executable). A
  grant resets it.
- Asking for the same thing twice returns the same ticket.
- Wrong passwords typed at the prompt count towards the password
  throttle (5.3).

**No prompt program, or no display**

If the core cannot start `vault-prompt`, or `vault-prompt` reports that
it has nowhere to put a window, the request stays waiting. You then
answer it from a terminal with the password, on the direct channel:

```
vaultctl consent list
vaultctl consent allow
vaultctl consent deny
```

This also works while a prompt is up, and the prompt then closes.

**Which display**

`vault-prompt` gets a fixed list of variables from the core's
environment (`WAYLAND_DISPLAY`, `DISPLAY`, `XDG_RUNTIME_DIR` and the
like) and nothing else.

The core uses a display the requester named only when it knows of no
display at all, because it was started before the session. Even then it
accepts only a Wayland socket name or a local X display number, never a
path or a host.

**The prompt program**

- `vault-prompt` inherits its socket and no other descriptor.
- It never holds keys and never touches the store.
- The core starts the binary installed next to `vaultd`, never one found
  through `PATH`.

**The prompt in system mode**

In system mode the core runs as another user and cannot reach the
owner's display, so the front end starts the prompt instead:

1. The core tells its subscribers that a prompt is wanted
   (`PromptWanted`).
2. The front end, which runs in the session, starts
   `vault-prompt --attach <socket>`.
3. The prompt connects to the core like any client and says
   `ShowConsent`.
4. If a request is waiting, the connection belongs to the prompt from
   then on, and it carries what the socket pair carries in user mode.

The core accepts `ShowConsent` only from the program it would have
started itself, which keeps other programs from holding up the queue.
This is no defence: a program of the user's can start that same binary,
and can draw its own prompt in any case.

If no prompt connects within ten seconds, the request waits for
`vaultctl consent`, as it does when there is no prompt program at all. A
prompt with nowhere to show a window says so on the connection, with the
same result.

**Where the prompt is shown**

On a compositor with the layer shell, the prompt is a surface of the
overlay layer that asks for exclusive keyboard focus, so a window that
opens while the prompt is up does not get what is typed.

On any other compositor the prompt is an ordinary window, and the
compositor decides which window gets what is typed.

The overlay makes the real prompt dependable, but it is no defence,
because any program can put up its own overlay.

**What consent does not solve**

Any program of the same user can draw an identical window and ask for
the password. It can also start its own core and point that core at a
display of its choosing. Both stay possible until consent can be a
hardware touch, for a store that takes one (section 11.3).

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
2. The class of the subject sets the longest lifetime a grant can have.

   | Class | Longest lifetime |
   |---|---|
   | `package`, `sandboxed` | `persistent` |
   | `system`, `user-binary` | `persistent`, pinned to the digest |
   | `interpreter` | `process` |
   | `opaque` | `once` |

3. The creator owns what it creates. The subject that creates an item
   receives a grant for it with all three operations, at the longest
   lifetime its class allows. This keeps prompts rare, because a program
   that reads back what it stored never has to ask.
4. The next `GetSecret` from that instance consumes a `once` grant. A
   `once` grant that does not cover reading is consumed by its first use
   instead, so a one-time consent to change or delete an item is good
   for one change.
5. `session` and shorter grants live in memory only and end when the
   store locks. `persistent` grants are stored encrypted, one row each.
6. An item brought over from another keyring has no creator and so no
   grant. Each program asks once for the items it used to own.
7. The password can name a program: `AddGrant` takes the path of an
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
8. A grant for an item is good for the secret that was there when it was
   given. Each item notes the program that last wrote its secret. When
   another program writes one, with the user's consent, the item is that
   program's from then on:
   - Every grant given before, the creator's and those given at a prompt
     or by `AddGrant` alike, stops counting for that item, to read it, to
     change it or to delete it. A grant for a whole collection goes on
     counting for the collection's other items.
   - The program that wrote may read the item, as a creator may. It gets
     nothing else beyond what the consent gave it.
   - Grants given afterwards count as before.

   Without this rule a program could leave an item where another program
   will store its secret. The other program replaces what it finds, the
   user is asked about a change to an item, and the first program reads
   the secret with the grant it got for creating the item.

   A program that writes its own item again changes nothing. A backup
   carries the note with each item and the order of its grants, so a
   restored store decides as the original did. An item from another
   keyring is nobody's until a program writes it, and every grant counts
   for it.

## 7. Policy

Policy decides what happens when no grant matches. It is an ordered list
of rules, and two of its actions, `deny` and `ask-always`, take
precedence over grants.

### Evaluation

For an operation on an item, the core takes the first step that applies:

1. A matching rule with `action = "deny"` gives `denied`. Any matching
   deny rule counts, wherever it stands in the list.
2. A matching rule with `action = "ask-always"` gives `ask`. Any
   matching `ask-always` rule counts, wherever it stands in the list, so
   a rule above it that allows does not get around it. No standing grant
   counts either (see [Asking every time](#asking-every-time)).
3. A matching grant gives `granted`.
4. The first matching rule gives its action.
5. The built-in default is `ask` at `password` level, with a longest
   lifetime of `once`.

### Default policy

The default policy asks for the password for every class of subject. Its
rules differ only in the longest lifetime they allow and in `notify`.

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

The actions are `allow`, `ask`, `ask-always` and `deny`.

`subject.package`, `subject.exe` and `subject.app_id` name an identity,
and none of them ever matches an `opaque` subject. The executable path
of an `opaque` subject is whatever its mount namespace says, and an
`allow` rule keyed on a path must not be satisfiable that way. For the
same reason `subject.package` and `subject.exe` never match a
`sandboxed` subject.

The same applies to `deny`: a `deny` rule keyed on an identity does not
apply to an `opaque` subject. Write a rule that must keep something out
on class, collection or operation instead.

Other notes:

- Any program that builds a sandbox with the right name satisfies
  `subject.app_id` (section 4.3), so an `allow` rule on it allows every
  program that takes that trouble.
- While the store is unlocked, the core reads which collection has an
  alias from the collections' sealed descriptions. It does not use the
  copy that the database keeps in the clear for a locked store.
- The core rejects `level = "touch"` in a store without a security key.
  A store that takes a key for consent (11.3) raises every rule to
  `touch`.
- Storing a new item needs no consent, because it discloses nothing. A
  `deny` rule on `write` still applies.

The policy is stored inside the database as an authenticated blob and
is edited only through the core. In system mode the core accepts a new
policy from root only (12.3).

### Asking every time

Anything that arrives over the message bus is attributed to the program
the bus names, and a program can borrow that name (section 4.3). A
standing grant can therefore be borrowed too, and every item has one:
the grant of the program that stored it.

Under a rule with `action = "ask-always"` no standing grant counts, not
even that of the program that stored the item. The core allows an
operation in two cases only:

- A prompt was answered for it. The answer leaves a `once` grant for
  that process, and the next use consumes it.
- The caller gave the store password on the same direct connection, as
  `vaultctl` does.

The prompt offers `once` and nothing longer, and the rule's
`max_lifetime` has no effect.

This rule makes everything in the collection with the alias `bank` ask
every time:

```toml
[[rule]]
object.collection = ["bank"]
action = "ask-always"
```

This one does the same only for requests that arrive through the front
end, so a program that talks to the core itself keeps its grants:

```toml
[[rule]]
object.collection = ["bank"]
channel = ["relayed"]
action = "ask-always"
```

The rule has limits:

- Every read costs a prompt. A program that reads its secret at every
  start, such as a browser or a mail client, prompts at every start.
- The prompt names the program the bus names, so a borrowed name shows
  in the prompt as the program it was borrowed from.
- Whoever has the store password can answer the prompt, or read the item
  over a direct connection (12.4).

### Metadata

Each collection is either `private`, the default, or `open`.

| Collection | What a same-user caller without a grant can do |
|---|---|
| `private` | Find an item by presenting its exact attributes, and learn its id and access state. It cannot read the label or the attributes, so it cannot enumerate which sites and accounts are stored. |
| `open` | Read labels and attributes, as in today's keyrings. |

## 8. Storage

The store is one SQLite database in WAL mode at `<data-dir>/store.db`,
mode 0600, plus the file `<data-dir>/service.key`. The core encrypts
every sensitive column before it reaches SQLite.

### 8.1 Key hierarchy

```
password ──Argon2id──▶ KEK ──unwrap──▶ MK                    (password keyslot)
recovery code ──HKDF──▶ KEK ──unwrap──▶ MK                   (recovery keyslot)
FIDO2 hmac-secret ──HKDF──▶ KEK ──unwrap──▶ MK                (key keyslot)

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
| `gesture` | a security key only | planned |

SK protects no secrets. It exists so that the core can match attributes
and write audit records while the store is locked.

The primitives are:

- XChaCha20-Poly1305 with random 24-byte nonces,
- HKDF-SHA256,
- HMAC-SHA256,
- Argon2id, calibrated at setup to about half a second, with a floor of
  64 MiB.

Every ciphertext binds the store id, a table tag and the row id as
associated data, so a row cannot be moved to another row or another
store.

The descriptions of collections and items also bind the row's version,
which is stored beside them. That catches a ciphertext put under another
version, but not an older row put back whole (section 8.7).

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
record of all three are written together or not at all. The same goes
for:

- deleting a collection with its items and their grants,
- moving an alias,
- changing the password,
- an import.

Because the core writes the audit record inside the transaction, there
is no change without its record.

If such a request fails after rows were written, the core rolls the rows
back and locks the store. What it holds in memory (grants, collection
keys, the policy) may by then be ahead of the file, and the next unlock
reads the file again.

The database runs with `synchronous=FULL`, so a change that was answered
is on disk. A crash test starts the core as a process, kills it with
SIGKILL at random moments and checks what it left behind (see Tests in
the README).

### 8.5 Formats and upgrades

`meta.format` holds the format of the store. When the core opens the
file, it reads this before anything else, before it sets the journal
mode or creates a table.

- The core refuses a format newer than the code and leaves the file as
  it was.
- The core brings an older format up one step at a time. It first
  checkpoints the file and copies it to `store.db.format-N`. Each step,
  together with the new format number, is then one transaction, so a
  step that fails leaves the store in its old format.
- Once a step has been released, it is never changed.

| Format | What it added |
|---|---|
| 1 | The first. |
| 2 | Each item notes the program that last wrote its secret, and grants are numbered in the order they were given (section 6, rule 8). No row changes when a store is brought up from format 1: an item without the note is one that every earlier grant still counts for. |
| 3 | Records application owner and creator separately from the last writer. Existing entries have no assigned owner. The new version prevents an older daemon from ignoring that boundary. |

Backup files and their contents have
separate version numbers, which are checked the same way.

### 8.6 Backups

The core writes and reads backups itself. The client opens a regular
file and passes its descriptor with the request.

- The core reads the store in one piece under its lock. It makes the key
  and writes the file after it has released the lock, so a slow disk
  holds up nobody.
- An encrypted backup is never in the clear outside the core.
- For the plain export the core writes CBOR into a memory file, and
  `vaultctl` turns that into JSON.

An import adds collections and items by id and changes none that exist.
It adds a grant from the backup when the grant's object exists and the
store has no grant for the same program and object. The whole import is
one transaction.

[backup.md](backup.md) describes both files field by field.

### 8.7 Known limits

**Rollback**

In user mode a same-user process can replace the database with an older
copy, which undoes a revocation. It can also put back a single older
row: a secret, a grant, a keyslot or the policy as the store once wrote
it still verifies. In system mode the user cannot touch the files, and
this limit is gone.

**Deletion**

In user mode a same-user process can delete rows or the whole file. That
is denial of service and discloses nothing. Deleting the stored policy
brings back the default rules, which allow nothing without the password.
Grants are separate rows and are not affected.

**Lockout**

A same-user process can keep the password throttle tripped by guessing
wrong on purpose. This is denial of service, and restarting the core
clears it.

**Blind index**

Someone who holds the database and `service.key` can test guesses of
attribute values offline, though they learn nothing about labels or
secrets. Two items with the same attribute have the same tag, so the
database alone shows which items share an attribute, though not which
attribute it is.

**Consent requests**

Any program of the user's can dismiss a waiting consent request without
the password. Several processes together can fill the queue (16
waiting, 4 from one process) or take every connection. All of this is
denial of service, and the same program can stop the core outright.

**Who answers**

A client does not check what is listening on the core's socket. In user
mode the socket is in the user's runtime directory, and whatever a
program of the user's puts there receives what the client sends,
including the login password from the PAM module. In system mode the
socket is in a directory owned by root, and once the system keeps the
store, clients look nowhere else (12.2).

**Copies in memory**

The core keeps keys and secrets in memory that is wiped and, where the
kernel allows, hidden. Two kinds of intermediate copy are not wiped:
what the CBOR decoder buffers for a message with flattened fields, and
the big integers of the front end's key exchange.

The cipher, the hashes and Argon2 are built with their `zeroize`
features, so the key schedules, the hash states and the memory Argon2
fills while it works are overwritten when they are dropped, like the
core's own buffers. That memory is ordinary memory until then: it is not
locked, and Argon2's is as large as the cost setting makes it.

## 9. Audit

### What is recorded

The core writes an audit record for:

- every release or refusal of a secret,
- every change to an item, collection, alias, grant, policy or password,
- every unlock or authentication attempt, successful or not.

It does not log searches or metadata reads.

A refusal that repeats is written down five times in a minute, counted
by the process, what it tried, the item and the outcome. The fifth
record says that more of the same are counted and not recorded, and the
next one written after the minute says how many there were. A program
that asks in a loop cannot fill the log, or the disk under it, this way.

The record of a consent that gave grants is written in the transaction
that gives them: if the record cannot be written, the grants are not
given.

A record holds the time, the event, the subject (class, package,
executable, digest, instance, parent chain), the object ids, the
operation, the outcome, the consent level, the grant id and the channel.
Records never contain labels or secrets.

The core releases a secret only after it has written the record.

### The chain and the journal

Records form an HMAC chain under AK, so edits and gaps can be detected.
AK comes from SK, which is why the core can write the audit log while
the store is locked.

The core also sends each record to the journal. The user cannot write
journal files, so truncating the log in the database does not erase that
copy.

In user mode SK is a file the user can read. The chain therefore catches
accidents and careless edits, but not a same-user program that sets out
to forge it, and there the journal copy is the stronger record.

`AuditVerify` checks the records that are present. It cannot tell that
records were cut off the end, or that the starting point in
`meta.audit_base` was moved forward.

The journal copy of a record the chain kept carries its number,
`VAULTD_SEQ`, and the store's id, `VAULTD_STORE`. `AuditVerify` also
returns the number of the newest record, or of the last one removed when
none are left, and the store's id. `vaultctl audit verify --with-journal`
asks journalctl for the highest number the journal holds for the store.
A number beyond the end of the log is a record that was cut from it.
A journal that ends earlier lost records, or was not running, and
proves nothing either way. A starting point moved forward still does
not show.

In system mode the journal copy is written by the core's own user, so
only root and members of `systemd-journal` can read it.

### Notification

`notify` on a rule marks the record, and the core sends the record to
the connections that subscribed, as an `Alert` event. `vault-session`
shows it through `org.freedesktop.Notifications`, without waiting for a
reply, so a slow or missing notification daemon holds nothing up.

The same alert, meaning the same program, event, outcome and items, is
not sent again within ten minutes. A script under a `notify` rule that
reads its secret every minute gives one notification.

An alert carries the labels of its items and collection only where they
are plain text in the store, in an `open` collection. A desktop keeps
its notifications in a history that no key protects. Other items are
named by their short id.

### Sweeps

A program that reads many different secrets in a short time is
collecting them, whether or not each read was allowed. When one program
is released 10 distinct items within 60 seconds, the core writes a
`Sweep` record with outcome `alarm`, naming those items, and sends it as
an alert, marked critical. The same program raises no second alarm
until a minute has passed without one.

A program is known here by its app id when it has one, and by its
executable otherwise, so a script that starts a new `secret-tool` for
each read is still one program. The core follows at most 256 programs
at a time and forgets those idle for a minute first.

### Retention

The core removes records older than a year, when it starts and about
daily after that. The period is set in days:

```
vaultd --audit-keep-days <days>
```

A value of 0 keeps everything.

The core keeps the number and chain value of the last record removed in
`meta.audit_base`, so the remaining records still verify, and it appends
a record of the removal.

### Planned

- Alarms for decoy items.

## 10. Secret Service front end

`vault-session` owns `org.freedesktop.secrets` on the session bus. It
implements `org.freedesktop.Secret.Service`, `.Collection`, `.Item`,
`.Session` and `.Prompt`, with both the `plain` and
`dh-ietf1024-sha256-aes128-cbc-pkcs7` session algorithms.

The front end holds no keys and makes no decisions. It passes each call
to the core on the relayed channel together with the caller's process,
and the core decides for that process.

### Personal credentials and connected searches

Protocol 5 supports `CreatePersonal`, `EditPersonal`, `RevealPersonal`,
`DeletePersonal` and `Lookup` for direct clients with fresh proof. A personal item has a recorded writer. The
manager receives no creator grant. A replacement invalidates item grants
and reissues only the selected, still valid read grants in one transaction.

A freshly verified manager receives the row revision with each readable
item. An edit, reveal, deletion, new lookup or new lookup grant must name
the ID and revision the user reviewed. The core compares them under the
same state lock as the operation. This check also covers two edits in the
same second. It changes neither the store format nor the backup format.

The desktop subscribes before reading the inventory. Events invalidate its
cache and a periodic full read reconciles missed changes. A poll can be
superseded by a foreground action. Its reply cannot finish that action.
Lock retires the old worker connection immediately and sends the request on
another connection. A failed lock leaves the window closed to inspection
and reports that the daemon's lock state is unconfirmed. The desktop uses
the remaining verification time in `Status` to expire its own workspace
even when the daemon has stopped answering.

New audit subject summaries include the sandbox engine. Records without an
engine remain in the audit history but cannot identify one specific sandbox.

The core resolves the selected executable using the same identity rules as
an advance grant. It listens for 60 seconds and keeps up to 16 distinct
unmatched relayed searches for review until five minutes from the start.
The observation IDs belong to one manager connection. Stop, disconnect
or lock discards them. Empty searches, private key schemas and portal
callers are excluded. Search attributes can include account names. The
management audit records refer to IDs and omit the search attributes.

Connect checks the observed search again for conflicts. The encrypted
`lookup-connections-v1` record holds up to 256 connections. Each maps
one subject, optional collection and complete attribute map to an item
ID. The core leaves the item's attributes unchanged. It refuses to route
an ambiguous search if a stored item now matches. Only an unlocked vault
resolves these connections. Deleting the target removes its connections.

The resulting item still passes through ordinary authorization on read.
An optional advance grant covers the item across all access paths for
that subject. System mode reserves advance grants for root. To show a
release, the core correlates a successful read with the most recent match
for that process and item within 60 seconds. These counters are advisory
and reset on lock or replacement. The audit log records the actual read.

### Caller identity

For every sender, the front end calls the bus's
`GetConnectionCredentials` and takes the `ProcessFD` from the answer.
That is a pidfd the bus obtained from the client's socket. It names the
process that connected and cannot be a reused PID.

The front end keeps the pidfd for as long as the sender is on the bus,
and it refuses a sender for which the bus gives no pidfd.

### No object tree

The front end keeps nothing about the store. A call names a path, the
path says what the call is about, and the front end builds the answer
from what the core says at that moment for that caller.

Dispatch is done by hand, without the D-Bus library's object server,
because the same object has to answer differently to different callers.

### Paths

| Object | Path |
|---|---|
| Collection | `/org/freedesktop/secrets/collection/<id>` |
| Item | `<collection>/<item id>` |
| Collection by alias | `aliases/<alias>` |
| Default collection | also `collection/login`, which some clients hard-code |

Collection and item IDs use lower-case hex. The front end returns paths
built from these IDs even when the caller used an alias.

A session at `/org/freedesktop/secrets/session/<name>` belongs to the bus
connection that opened it. A prompt at
`/org/freedesktop/secrets/prompt/<name>` belongs to the connection that
received it. Only that connection can list or introspect the object.
Introspection by another connection returns `NoSuchObject`, as it does
after the session closes or the prompt completes. Deferred calls that
never returned a prompt path do not appear in the prompt folder.

### Lock state per caller

A collection is locked when the store is. An item is locked for a caller
when that caller has no grant to read it, so two clients can see
different values of `Item.Locked` for the same item.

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

When one of these writes needs consent, the front end holds its reply:

- `CreateItem` with `replace` that hits an item the caller may not
  write,
- `SetSecret`,
- setting a property.

It answers them with neither an error nor a prompt object. The reply
waits while the core asks the user for consent to write that one item,
and then carries the result, or `IsLocked` if the user said no.

There are two reasons for this. `SetSecret` and `Properties.Set` have no
way to return a prompt. And of the clients that get a prompt from
`CreateItem`, python's secretstorage ignores it and reports success.

The front end does not hold reads. Clients are written to get `IsLocked`
and then unlock, and a client that lists everything would otherwise
raise one prompt per item.

### Not available on the bus

These calls answer `NotSupported`:

- `Collection.Delete`,
- moving an alias with `SetAlias`,
- renaming a collection.

In the core they need a password presented on the same connection, which
a relayed connection cannot do, and they change what every other client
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

These requirements come from reading and running real clients.

1. Reply to every method call at once, except for the held writes above
   and the wait for `Prompt.Completed`. Chromium gives up on a call
   after a few seconds.
2. The `locked` array contains true matches only, because libsecret
   unlocks the first entry and reads it.
3. Keep ordinary credentials discoverable. Restrict application-private
   keys to their owner's searches, including the locked array.
4. `Completed` is the first signal a client receives after it starts a
   prompt. go-keyring takes whatever signal arrives first as the
   prompt's result, so the front end sends the notice that an item's
   lock state changed after `Completed`.
5. Keep attributes byte-identical on import, because Chromium finds its
   storage key by schema and attributes.

### Application ownership

Sealed item metadata records the original creator, the application owner,
and the latest secret writer with its grant cutoff. A durable subject
matcher identifies the owner. Items created by a generic tool have no
durable application owner. Older stores without ownership records remain
unassigned. A grant authorizes operations, and a writer change can make
an earlier grant stale without changing the owner.

The core recognizes the Chromium libsecret v1 and v2 schemas and the
Secret portal schema. It scopes discovery and replacement by owner.
While locked, a blind index tag locates the owner's keys. Once unlocked
the sealed metadata decides. The same check applies by ID, before a broad
allow rule, grant or prompt can open another application's key. Fresh
direct maintenance may read or delete by ID subject to policy. Private
key attributes cannot be changed in place. Ordinary items still support
cross-application access.

A new digest at an existing executable path requires review. A direct
`ApproveUpdate` compares the recorded owner and the new executable digest,
keeps the key and provenance, replaces item grants with read access for the
new build and audits the change in one transaction. See the
[interface report](application-experience.md) for limitations.

### 10.1 The portal for sandboxed programs

A Flatpak app without access to the Secret Service keeps its secrets in
a file that it encrypts with a key from the desktop portal. The portal
asks a backend for that key, and `vault-session` is such a backend.

| | |
|---|---|
| Bus name | `org.freedesktop.impl.portal.desktop.vaultd` |
| Object path | `/org/freedesktop/portal/desktop` |
| Method | `org.freedesktop.impl.portal.Secret.RetrieveSecret` |

The key is an application-private item in the default collection, 64 random bytes
with the attributes GNOME's keyring uses for the same purpose
(`xdg:schema=org.freedesktop.portal.Secret`, `app_id=<id>`).

The front end does not trust any caller to be the portal:

- The key is created for the caller and so belongs to the caller. In
  normal use that is the portal.
- A program that calls the backend itself gets a key made for it under
  its own stable identity. The portal's key stays private to the portal.
  A temporarily unidentifiable caller is refused.
- Among the items that match, the backend uses only one the caller can
  already read, so an item planted under the same attributes is never
  handed to an app as its key.

While the store is locked the request waits, and all waiting requests of
one caller share a single unlock prompt. The portal can withdraw a
request by closing its handle.

An attacker can reach the session bus, so everything that arrives on
this path is attribution only, in both modes. Secrets that need more
belong in a collection with an `ask-always` rule (section 7), and
collections that need a hardware gesture are planned (8.1).

### 10.2 Reading another keyring

```
vaultctl import --from-secret-service
```

This command uses the Secret Service interface from the client side and
talks to whatever owns `org.freedesktop.secrets` at that moment. It:

1. opens a session, encrypted where the keyring offers that and plain
   where it does not,
2. asks the keyring to unlock what is locked and waits for its prompt,
3. reads every collection and item,
4. sends what it read to the core as the contents of a backup, in the
   clear, in a memory file. That is one `Import`, and so one
   transaction.

The importer leaves out the collection a keyring keeps for a single
login (`session`). It lists what it cannot read and carries on with the
rest, and it refuses a keyring that is vaultd's own front end.

**Differences from a restore**

- The importer computes ids. An item's id is a hash of its collection,
  label, attributes and creation time, and a collection's id is a hash
  of its object path. Reading the same keyring again therefore adds only
  what is new in it, and changing a secret in the other keyring does not
  change the item in the store.
- The keyring's default collection becomes the store's default
  collection, because programs look for their items there. Other
  collections come over under their labels.
- The importer skips an item when the store already holds another item
  with exactly the same attributes. That item was stored after the
  switch, and a program that finds its item by attributes must not find
  the old one next to it.

**Grants for imported items**

Nothing that comes over carries a grant. The importer offers one
exception, and does not apply it unasked: items that are keys to
something their program encrypted itself, because such a program does
not wait to be let in.

| Item | Recognised by | What happens without a grant |
|---|---|---|
| The key a Chromium-family browser encrypts its profile with | schema and `application` attribute | The browser is refused, carries on without the key and destroys what it cannot decrypt ([compat.md](compat.md)). |
| The keys of sandboxed programs | schema `org.freedesktop.portal.Secret` | The portal backend hands out only a key its caller can already read (10.1). The backend refuses an unavailable or unassigned key and preserves it. |

For these items the importer offers an `AddGrant` for the installed
executable of the browser or of the desktop portal.

### 10.3 KWallet's interface

KDE's programs, and Chromium and python-keyring on Plasma, do not speak
the Secret Service. They call `org.kde.KWallet` on `org.kde.kwalletd6`
(or `5`).

From Frameworks 6.14, KDE's daemon passes entries on to whoever provides
the Secret Service. Before that version, and wherever KDE's daemon is
not installed, nobody answers those calls. The front end can answer them
itself:

```
vault-session --kwallet
```

With this option the front end takes both bus names and serves the
interface at `/modules/kwalletd6` and `/modules/kwalletd5`. It never
takes a name from a daemon that holds it.

**Entries and wallets**

An entry is an item, laid out the way KDE's daemon writes it when it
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
Service caller, and the same rules apply:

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

This creates the store with a password keyslot and a recovery keyslot,
and shows the recovery code once. Without the password, the recovery
code opens the store, and a new password can then be set:

```
vaultctl unlock --recovery
vaultctl passwd
```

### 11.1 Unlock at login

The store password is meant to be the login password, as with
gnome-keyring, and `pam_vaultd.so` carries the login password to the
store.

| PAM step | What the module does |
|---|---|
| `auth` | Takes the password PAM already has. If the user's core socket exists (a screen being unlocked, or any login in system mode, where the socket is there from boot), opens the store with it now. Otherwise keeps it for the next step, in memory that is wiped when PAM is done. |
| `session` | Waits up to two seconds for the socket, which appears with the user's service manager, and opens the store with the kept password. |
| `password` | After the login password has been changed, changes the store's from the old one to the new one. Without both (root setting a password) it does nothing, and the store keeps its old password. |

With `key`, the auth step probes for a security key and runs
`vaultctl key auth` to verify the user and unlock the vault. With
`key verify_only` it runs `vaultctl key verify` instead.
A privileged helper uses the system vault's root-only socket. A
nonprivileged screen locker uses the user's socket. Successful key
authentication returns `PAM_SUCCESS`. Configure this step as
`sufficient` before password authentication to retain password fallback.

The ordinary password integration runs inside the login manager,
usually as root. The following applies to password handling.

- It never speaks the core protocol itself. It starts `vaultctl` in a
  child process.
- The child first gives up every privilege: it drops its supplementary
  groups and takes the gid and uid of the user being logged in. It then
  closes every descriptor it inherited and keeps an environment of one
  variable.
- The password goes down a pipe to the child's standard input and
  nowhere else.
- The child gets a deadline, five seconds unless configured otherwise,
  and is killed when it passes.
- The password integration returns `PAM_IGNORE`. A wrong password, a missing
  core, a hung helper and a store that was never created all end the
  same way: the login goes on, the store stays locked, and a prompt
  opens it on first use.
- The module runs `vaultctl unlock --if-locked`, so a store that is
  already open is left alone, and a mistyped screen-lock password is not
  counted against the store.
- It is written not to panic. The lints that forbid unwrapping, indexing
  and unchecked arithmetic are errors in that crate. The release profile
  aborts on a panic, and an abort would take the login manager with it.

A login without a password, such as autologin or a fingerprint, gives
the module nothing to carry, and the store stays locked until first
use.

### 11.2 Locking

The core locks when it is told to and when it stops. It learns of no
session event itself, because rule 2 (section 3) keeps it off every bus.

`vault-session` tells the core when to lock. It uses a separate
connection to the core for this, so that locking works whatever else the
front end is busy with, and it gives the core three seconds to answer.

| When | How it is noticed |
|---|---|
| Before suspend or hibernate | logind's `PrepareForSleep`. The front end holds a delay lock so the machine waits until the keys are gone, then lets go. |
| Logout | logind's `SessionRemoved`, when the user is left with no session (state `lingering`, `closing` or `offline`). On most machines logging out also stops the user's services and the core with them. This case is for users whose services are kept running. In system mode the core's unit is stopped once the user's service manager has stopped (`PartOf=`, `Before=user@<uid>.service`). |
| The front end is stopped | `SIGTERM`, `SIGINT` or `SIGHUP`, which is what the service manager sends when a graphical session ends. |
| The session bus goes away | The front end's connection closes. |

Another service that takes the bus name does not lock the store, because
that is a replacement and the session has not ended.

| Option | Effect |
|---|---|
| `--keep-open-on-sleep` | Turns off the lock before suspend or hibernate. |
| `--keep-open-on-exit` | Turns off the other three. |

**When the front end starts**

Because the front end locks the store before sleep, it is started with
the user's services and not on first use. It may then be running before
any display exists, and it may outlive the session it started in.

The front end therefore looks up where to show a prompt at the moment
one is needed. It prefers the display variables in the environment of
the user's service manager, which a session keeps current, over the ones
it started with.

**After a resume**

After a resume both the store and the screen are locked. Unlocking the
screen runs the locker's PAM stack, and its `auth` step (11.1) opens the
store with the same password.

**Screen lock and idle**

Vault Desktop closes its own connection on inactivity and, by default,
on logind lock, LockedHint, sleep, screensaver activation or an explicit
lock signal from a custom locker. The notification can only end a session.
For a vault-wide lock, have the desktop's idle tool run this command:

```
vaultctl lock
```

**Not locked**

A second session of the same user, such as a console next to the
desktop, keeps the user logged in, so logging out of one of the sessions
leaves the store open.

### 11.3 Security keys

```
vaultctl key add
vaultctl key consent on
```

A security key is a FIDO2 credential the core makes for the store: ES256,
not discoverable, usable only with user verification (credProtect 3),
with the `hmac-secret` extension. The relying party is `vaultd:` and the
store id in hex. Adding one takes a fresh password and two touches: one
makes the credential, one gets its `hmac-secret` output for the store's
unlock salt, SHA-256 of `vaultd unlock` and the store id. That output,
through HKDF, wraps MK in a keyslot of the key's own (8.1). The
credential id, the public key, the signature counter and the key's name
go into a sealed record.

The key is used in three ways.

- To unlock, the core asks for the `hmac-secret` output and unwraps MK
  with it. An authenticator gives a different output without user
  verification, so a touch alone opens nothing.
- For consent and freshness, the core makes up a challenge and the key
  signs it. The core checks the relying party, the user-present and
  user-verified flags, the signature against the sealed public key, and
  that the counter moved forward.
- For PAM `verify_only`, the core checks a fresh assertion without
  requesting `hmac-secret`, opening the store or granting a session proof.
  A copy of credential IDs, public keys, counters, last-use times and routing hints
  is encrypted under a separate subkey of the service key. It is bound
  to the sealed enrollment and updated in the same transaction. An
  ordinary unlock seeds this copy for existing stores and merges newer
  counters from verification while locked. Enrollment always comes from
  the sealed records. Protect the database and service key from writes
  by the authenticating user. The system service provides that isolation.

The core reaches keys through `vault-token`, a helper it starts for each
request with a socket pair, as it does the prompt. The helper links
libfido2 and chooses one device before starting verification. An explicit
selector wins. Otherwise it ranks attached devices by the most recent
enrollment or successful use of matching models. Duplicate credentials do not
create duplicate devices. Unknown models, identical devices and tied
timestamps may require an explicit choice. Labels have no effect on
routing. The proof still has to verify and the derived output has to
open the requested slot.

For known enrollments, the first device list uses udev metadata and the
saved verification method. This lets the user switch before a busy key
answers. The helper checks the selection against a fresh libfido2 manifest
and reads the method from the selected device. Discovery and switching
never authorize an operation.

The consent prompt selects on its existing connection. The desktop and
polkit use a second connection scoped by a random ticket. Only the
installed prompter can discover a single active system polkit ticket.
It registers before hardening hides its executable and before reading
the polkit cookie. The hardened worker must present the registration
nonce from the same process while the original connection stays open.
Overlapping prompts cannot discover a ticket. Device presence can
suggest starting key verification. Only the live selection determines
which key and verification method the prompt displays.
A switch stops the pending helper and discards its reply. The next
request uses a fresh challenge. No PIN crosses a switch. A ticket
provides no access to the result or the proof.

With `vaultctl key consent on` the store takes a key for consent. The
setting is in the sealed record, so it is known only while the store is
unlocked. Then:

- The password unlocks the store and gives nothing else. `Authenticate`
  with it is refused with `needs_consent` at level `touch`, and an
  unlock with it leaves the connection not fresh.
- `AuthenticateKey` makes a connection fresh, and so does the recovery
  code, which stands in for a lost key.
- A prompt asks for a touch only. A prompt for a locked store offers the
  password or a key: the password opens the store and the prompt then
  asks for the touch, and a key does both at once.
- Grants made by a touch have level `touch`.

Removing the last key turns the setting off. An active policy requiring
touch prevents removal of the last key. Changing keys or the
setting takes what a change to the policy takes (12.3).

Collections that take a touch for every read (`gesture`, 8.1) are
planned.

### 11.4 polkit

`vault-polkit-agent` is a polkit authentication agent with the prompt's
look. It has nothing to do with the store: it does not talk to the core,
and the store's password and keys play no part in it.

The agent registers for the user's logind session. Started as a service
of the user, outside any session, it takes the user's graphical session
from logind (`User.Display`). For each `BeginAuthentication` it starts
`vault-prompt --polkit` with one end of a socket pair and sends it the
request: polkit's message, the program that asked, the user to
authenticate as, and the cookie. The prompt runs the PAM conversation
with polkit's helper itself, through `/run/polkit/agent-helper.socket` or
the setuid `polkit-agent-helper-1`, and the helper reports the outcome to
polkitd. What the user types or touches goes to PAM and never through
the agent, and the agent learns only whether the prompt ended
authenticated or dismissed.

What the prompt shows follows what PAM asks for. A text message that
asks for a touch or a finger (pam_u2f's cue, pam_fprintd's) shows the
fingerprint; a question shows a field, for a password or a key's PIN.

The prompt always shows polkit's message and the action's id. The
message comes from the action's policy, with words of the asking
program's in it, such as a unit's name; the id is what polkit decides
by. Everything that is shown has its control characters and its hidden
and reordering characters replaced, as the core does for the labels and
paths of a consent prompt, so a request cannot write lines of its own
into the prompt.

The program that asked goes by the name and icon of its desktop entry
only where its file is root's and for nobody else to write. The agent
checks this on the file the process runs (`/proc/PID/exe`), not on its
path. Any other program is shown by its path under the plain heading: a
file in the user's home named after an installed application is not
shown as that application.

For `pkexec`, polkit's message cuts a command longer than 80 characters
to its two ends. The agent reads the whole command from the arguments
of the process polkit names as the caller, and passes it only when the
action is `org.freedesktop.policykit.exec` and that process is called
pkexec and runs with an effective uid of 0: a process of the user's
could call itself pkexec, but only root could lie about what root will
run. Under any other action the prompt shows that action and its
message and no command. A command of up to ten lines is shown whole. A
longer one keeps its first lines and its last three, and a line between
them says how many characters are left out. Nothing in the prompt
scrolls.

One prompt is up at a time; further requests wait their turn. A request
polkit takes back ends its prompt, or never gets one if it was still
waiting. When polkit is started again, which an upgrade of it does, it
has forgotten its agents: the agent sees the bus name change hands,
ends the prompts of the old requests and registers again.

The agent answers only calls that come from polkit's bus name. Any
program of the user's can register an agent of its own in its place,
as with every polkit agent; polkit serves one agent per session.

## 12. System mode

System mode is off unless root turns it on, and root turns it on for one
user at a time:

```
vaultd-system on USER
vaultd-system off USER
```

`off` goes back to user mode. The store moves between the two modes as
plain files.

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
sandbox. The kernel shows those things about a process (`/proc/<pid>/exe`
and the rest) to the process's own user, and to nobody else without
`CAP_SYS_PTRACE`. That capability would show the core every process on
the machine, so the core does not use it.

**Reading as the owner**

The kernel checks the reader's file-system identity, and that identity
belongs to a single thread. The core uses this:

1. The core starts with `--owner`.
2. Four threads take the owner's file-system identity (`setfsuid`,
   `setfsgid`). This is the only thing the core needs `CAP_SETUID` and
   `CAP_SETGID` for.
3. Those threads inspect callers and read the files callers run, and do
   nothing else.
4. Every thread then gives up every capability and sets `no_new_privs`,
   before the core reads the first request.

There is no way back. The test that shows the boundary also shows that
no thread holds or can regain a capability, including threads started
later.

The rest of the core, including the threads that hold keys and talk to
clients, has nothing of the owner's.

The core tells callers apart exactly as in user mode, with the same
class and the same matcher, so a grant made in one mode holds in the
other.

**The unit**

The core's unit:

- gives the two capabilities as ambient ones and nothing else,
- has a bounding set that holds only those two and the one the file
  capability asks for,
- sets `NoNewPrivileges=`,
- allows no address family but `AF_UNIX`, and no IP traffic,
- has the usual restrictions that work by system call filter.

It has none of the settings that give a service a separate view of files
or processes (`ProtectSystem=`, `ProtectHome=`, `PrivateTmp=`,
`ProtectProc=`, `PrivateUsers=`), because the core has to see the
owner's programs where the owner runs them.

### 12.2 What it takes away

System mode takes the following away from what a program of the user's
can do in user mode (section 1).

| What the program could do | Why it no longer can |
|---|---|
| Copy the encrypted store, or the service key | The files belong to another user, in a directory the program cannot enter. An offline guess at the password needs them. |
| With the store password, take a copy of the store, give a program a standing grant, or change the policy | The core accepts these requests from root only (12.3). |
| Roll the store back, put back an old row, delete the store | The same. |
| Stop, pause or trace the core, or read its memory | The core is a process of another user. The program can send it no signals, cannot trace it and sees nothing of it in `/proc`. |
| Stand in for the core | See below. |

A program cannot stand in for the core, for these reasons:

- The unit belongs to root.
- The socket is in `/run/vaultd`, where only root creates anything.
- Once there is a store in `/var/lib/vaultd/<uid>`, the user's clients
  and the PAM module look at `/run/vaultd/<uid>.sock` and nowhere else.
  This holds while that core is stopped as well, so the login password
  is handed to the system's core or to nothing.
- The units in the user's service manager carry a condition and do not
  start.

### 12.3 What takes root

The store password is what a look-alike of the prompt collects. In
system mode the following changes require root and fresh authentication,
and the core refuses them unless they come from root, on a socket made
for that.

| Request | Command | What it leaves behind |
|---|---|---|
| `AddGrant` | `vaultctl grant add` | a standing grant for a program named by path |
| `ApproveUpdate` | `vaultctl app approve-update` | a private key assigned to a reviewed build |
| `KeyAdd`, `KeyRemove`, `SetKeyConsent` | `vaultctl key add`, `rm`, `consent` | security keys and consent mode |
| `SetPolicy` | `vaultctl policy set` | a changed policy |
| `Export` | `vaultctl export`, encrypted or with `--plain` | a copy of the store, SSH keys included |
| `Import` | `vaultctl import`, from a backup or from another keyring | items, and grants from a backup |

The socket is `/run/vaultd/<uid>.admin.sock`. The socket unit lists it,
and a core started without the unit makes it itself. The core checks who
connects and answers only uid 0 there. Root still has to authenticate
to the store.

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

System mode does not change the following.

- The password. A program that draws a window like the prompt and gets
  the password typed into it can still:
  - read the secrets the store holds while the store is unlocked,
    through a direct connection that authenticates with the password.
    The password also unlocks the store.
  - answer a prompt in the user's place with `AnswerConsent`, including
    a request the program made for itself. What such an answer gives
    ends when the store locks, because `AnswerConsent` gives no lifetime
    longer than `session` unless it comes in on root's socket. The
    prompt itself can still give `persistent`, and it runs where a
    program of the user's can reach it.

  It cannot take a copy of the store, give a program a standing grant by
  path, or change the policy (12.3). The prompt runs as the user, where
  the display is, and a program of the user's can watch or replace it.
  With a security key for consent (11.3) the password only unlocks the
  store: reading, answering and every change take a touch, which a
  look-alike window cannot fake. The core's user is put in the group
  `vaultd-keys`, which a udev rule gives the keys to.
- Identity is as good as its source (4.3). The message bus still names
  whoever opened a connection, a sandbox's identity is still
  self-declared, and the front end is still a program of the user's that
  can be pointed at another bus. Anything that arrives over the message
  bus is attribution only.
- A program that holds a grant can still be used. Another program of the
  same user can trace it, or change what it loads, and ask in its name.
- The bus name. The front end can be pushed off
  `org.freedesktop.secrets`, and another program can take the name.
- Denial of service through the protocol: wrong guesses on purpose to
  trip the throttle, a full queue of consent requests, and dismissing a
  waiting consent request (8.7). Stopping the core is no longer
  possible.
- Root.

### 12.5 A core that was broken into

Suppose a request makes the core do something it was not written to do.
A core broken into this way has:

- the store it keeps, with the keys if the store is open, the same as in
  user mode,
- the owner's files, to read and to write, through the four threads that
  read as the owner (see below),
- no capability, no way to get one, and no network,
- nothing of another user's store (see below).

**The owner's files**

The four threads are not confined to reading. Landlock could confine
them, but it also forbids a thread to look at any process outside its
domain, and looking at other processes is what these threads are for.

A core that was broken into can therefore do to the owner's files what a
program of the owner's can, and to the owner's processes what such a
program could through `/proc`. The user-mode core has the same, and no
more.

**Other stores**

Each store's core runs as a system user made for that store
(`vaultd-<uid>`). `vaultd-system on` creates the user and `off` removes
it. As a result:

- the core cannot read, remove or put back the files of another store,
- the core cannot signal or look into the core that keeps another store.

`tests/system-mode.sh` turns the mode on for two users and tries each of
these as one core's user against the other's.

### 12.6 Limits

- The core cannot inspect a caller that runs under a group other than
  the owner's group (`newgrp`, `sg`), so such a caller is `opaque`.
  `--owner-group` names the group if it is not the one in the user
  database.
- The core does not answer a program that runs as a user other than the
  owner, and that includes a setuid program. The one exception is root
  on the socket for root (12.3).
- System mode is tested on Arch (Linux 7.3, systemd 262). It is untested
  on a machine with SELinux enforcing, with `/proc` mounted with
  `hidepid=`, and with a home directory on a network file system.

## 13. Signing keys and helpers

A secret that has been released is a copy in another program's memory,
and from then on the store has no say over it. An SSH key does not have
to be released, because the core can sign with it (13.1). The two
helpers do release secrets, each for one narrow use (13.2, 13.3), and
so does a command started with them (13.4).

### 13.1 SSH keys

Every program the user runs can read a private key in `~/.ssh`. The same
key kept as an ordinary item is safe only until the first program is
allowed to read it, and that program then has the key.

The core therefore keeps SSH keys as items of a separate type and acts
as an SSH agent itself.

| | |
|---|---|
| Item type | `application/vnd.vaultd.ssh-key` |
| Collection | private, with the alias `ssh` |
| Algorithm | Ed25519 only |

**The key goes in and does not come out**

- `SshGenerate` makes a key in the core, and `ssh-add` hands one over
  through the agent.
- The core refuses `GetSecret` on a key for every caller, whether it has
  a grant or the password.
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

The core identifies the caller as it does on its own socket. The kernel
names the process on the other end, and the core inspects it again for
each request. That process is `ssh`, the `ssh-keygen` that git runs, or
whatever else opened the socket.

A connection belongs to one program here too. The agent protocol has
nothing that a client sends back, so there is no greeting to confirm.
Instead the core notes the program when it reads the first message of a
connection, and ends the connection when the program changes.

One gap remains. A process that writes its first message and becomes
another program before the core reads it is taken for that program. The
window is short, and a client cannot stretch it, because the agent's
answers are small and the core writes them with a time limit.

**Signing**

Signing is a read of the key's item, so the same grants, policy, prompt,
lifetimes and audit log apply. "Allow until the store locks" for
`/usr/bin/ssh` is the usual choice, and "Once" asks for every
connection.

Where the data to be signed has a known shape, the core reads the
purpose of the signature from it:

- a login names the user,
- a signature made with `ssh-keygen -Y sign`, as for git's commits,
  names its namespace.

The prompt, the list of waiting requests and the audit log show this
purpose. It comes from the requester's bytes and is shown as coming from
the requester, with control characters removed and cut to one line.

**A locked store**

To an agent's client, a locked store must not look like a failure,
because a failure would make the client go on to the next key or give
up. So:

- listing asks for the store to be opened, and waits,
- signing asks once for both opening and allowing,
- a client that hangs up withdraws its request.

**Key types**

The agent holds Ed25519 keys only and refuses RSA and ECDSA keys when
they are offered. Ed25519 is one algorithm with no parameters to get
wrong, and current OpenSSH makes it by default. The agent does not hold
keys on hardware tokens (`sk-`) either.

**What it is worth**

A grant to `ssh` is a grant to whoever can run `ssh`, in the sense of
4.3: any program of the user's can start `ssh` and be logged in
somewhere while the grant lasts.

Such a program cannot take the key away with it, and it cannot use the
key once the store is locked. Each use is in the audit log with its
purpose.

A program that connects to the agent itself is a separate subject and is
asked.

### 13.2 git's credential helper

`git-credential-vaultd` speaks git's credential protocol and talks to
the core on the direct channel.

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

### 13.3 Docker's credential helper

`docker-credential-vaultd` speaks the protocol of Docker's credential
helpers, which Podman, Buildah and Skopeo share, on the direct channel.
It is built the way the git helper is: it answers only about items it
stored, one for each registry, in the default collection, with
`service=docker`, `server` and `username` as attributes. Storing a login
removes the helper's earlier one for the same registry.

It differs from the git helper where Docker differs from git. Docker
has no other place to put a login and no way to ask the user, so
`store`, `get` and `erase` ask for a locked store to be unlocked, where
git's `store` gives up. `list` does not: tools run it unasked.

It is worth what the git helper is worth.

What the helper does give is that the passwords are in no file, the
store has to be open, and every read is in the audit log. Where the
remote takes a key, 13.1 is stronger.

**When the helper has no answer**

A helper with nothing to say prints nothing, and git then asks the user.
That happens when:

- the store cannot be reached,
- the store holds nothing for the remote,
- the store is locked and is not opened in the two minutes the helper
  waits.

`store` and `erase` do nothing on a locked store, and `erase` forgets a
password only if it is the one git says was refused.

### 13.4 A command started with secrets

```
vaultctl run -e NAME=ITEM -- command
```

`vaultctl run` reads the secrets with `GetSecretFor` and then replaces
itself with the command, with the secrets in its environment.

- The secrets are in no argument, where every program could read them,
  and in no file.
- The caller is `vaultctl`, so it holds no grant and the password is
  asked every time.
- The audit log has the command's name as `vaultctl` gave it.
- A job that runs unattended should be given a grant for its own program
  instead.

The user's other programs can read a process's environment through
`/proc` unless the command is closed to them. `vaultctl run` keeps a
secret off the disk and out of the shell's history, but it does not hide
the secret from a program that goes looking while the command runs.

## 14. Roadmap

What is done and what is planned is in [roadmap.md](roadmap.md).

## 15. Decisions

These are questions that were open during the design, and how they were
settled.

### Search while locked

Kept, through the blind index. The alternative is a locked store that
reports no matches, which makes clients overwrite credentials.

The index leaks equality of guessed attribute values to someone who has
both the database and the service key, and it leaks which items share
an attribute to someone who has the database.

### Metadata visibility

Private by default (section 7). Lookup by exact attributes still works
for everyone, which is all Secret Service clients need before they hold
a grant, but labels and attributes cannot be enumerated without a grant.

### No click-level consent

A click proves nothing against input injection. With the creator rule
and package-matched grants, prompts are rare enough that asking for the
password is tolerable, and the same goes for a touch of a security
key.

### Per-caller lock state on D-Bus

`Locked` is computed per sender. Changes are signalled to that sender
only and never broadcast.

### No grants for scripts

An interpreter loads code from user-writable places without any help
from the attacker (user site-packages, `NODE_PATH`, shell startup
files), so "this interpreter running this script" is no identity.

Interpreters are capped at `process` lifetime. Scripts that need secrets
unattended should go through a broker helper.

### Framing

Length-prefixed CBOR, with Varlink and JSON rejected. With CBOR, secrets
travel as byte strings and never pass through string types that are hard
to zeroize.

### No helper between a program and the system's core

A setgid helper for native clients was considered for system mode. It
would have told the core who started it.

The kernel already says who wrote each request (4.1), across users as
well, so a program talks to the system's core over the same socket and
is identified the same way. What the core lacked as another user was
sight of the caller, and 12.1 provides that.

### Reading as the owner, without `CAP_SYS_PTRACE`

The capability would have let the core look at and trace every process
on the machine, for as long as the core runs.

Reading as the owner takes two capabilities, and only for the first
moments. It shows the core nothing that the owner's programs do not see.

### Hardening checks

Two assumptions were verified on Linux 7.3 with `fs.suid_dumpable=2` and
`ptrace_scope=1`:

- a file-capability binary is shielded from its own user as described in
  section 3,
- `memfd_secret` is enabled.
