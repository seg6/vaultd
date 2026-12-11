# Security model

What vaultd promises, and what a program running as you can still do.
[design.md](design.md) has the full threat model.

vaultd gives you four things:

- attribution: it knows which program asked for a secret
- an audit log of every release
- in system mode, a store that is out of reach of your programs
- SSH keys that are used without being handed out

Permissions are built on attribution, and they do not wall your programs
off from each other.

## What vaultd guarantees

Each of these guarantees has a test named after it in
[crates/vaultd/tests/claims.rs](../crates/vaultd/tests/claims.rs).

1. A program that asks for every secret gets nothing without the store
   password.
2. Every release of a secret is attributed to a program and logged before
   the secret leaves the core. If the record cannot be written, the
   secret is not released.
3. Permissions and policy cannot be forged, altered or moved in from
   another store without the store's master key.

## What it does not protect against

By default the core runs as your user, and so do the programs it guards
against. You give consent by typing the store password into a window,
and any program running as you can draw a window that looks the same.
vaultd cannot stop you from typing the password into the wrong one.

The table lists what else a program running as you can do. The last
column is for system mode, where the core runs as a separate system user
(`sudo vaultd-system on "$USER"`).

| A program running as you can | User mode | System mode |
|---|---|---|
| show a window that looks like the prompt | yes | yes |
| start a look-alike in the core's place, or listen where clients look | yes | no |
| take `vault-session`'s name on the message bus | yes | yes |
| pass for another program over the bus or with a sandbox | yes | yes |
| act through a program that has permission | yes | yes |
| use a secret once a program has it | yes | yes |
| put an older copy of the database back, or delete it | yes | no |
| copy the database and guess the password offline | yes | no |
| with the store password, export the store, give a program a permission by path, or change the policy | yes | no |
| with the store password, read secrets or answer a prompt | yes | yes |
| rewrite the audit log in the database | yes | no |
| lock you out with wrong guesses, or dismiss prompts | yes | yes |
| stop the core | yes | no |
| read the core's memory | only if the core lacks its file capability | no |

Some rows need more explanation than fits in a table.

On X11, a program does not even need a fake prompt: it can read the keys
you type into the real one.

A look-alike core is easy to set up in user mode. A program can change
the units and the bus service file in your home directory, or stop
`vault-session` and take its bus name. Programs then hand their secrets
to whatever answers.

Passing for another program depends on how the request arrives. On
vaultd's own socket the kernel ties every request to the process that
wrote it. Over the message bus, which most programs use, the bus names
the process that opened the connection, so a program can open a
connection and then exec an installed program while a child keeps
talking. A Flatpak or Snap app is identified by its sandbox, and any
program can build a sandbox that claims any name; the prompt marks such
names. In both cases the program gets only what the other program was
already allowed, never anything that still needs your password. This is
why anything that arrives over the message bus counts as attribution
only, in both modes.

Acting through a program that has permission takes several forms. A
program can attach to it, start it with different settings, or run as
its extension. For this reason vaultd asks shells, Python and Node every
time. It does not do that for browsers or Electron apps. When a packaged
program has a library from a directory you can write to loaded into it,
as with `LD_PRELOAD`, it loses its identity and is asked every time. The
same goes for a program started with `LD_PRELOAD` or `LD_AUDIT` set to
something that is not a file of the system, such as a library held only
in memory, for as long as that setting still shows in the environment
the program was started with. A library loaded that way can erase the
setting, and vaultd then sees a packaged program with nothing wrong
with it. Code put into a running program by other means is not seen
either. A packaged program's permission is therefore only as good as
what can start that program with settings of its own, which is every
program you run. And `vault-session`
on a private bus speaks for any program it is told to.

Putting back an older copy of the database undoes a revocation or a
policy change. Deleting the stored policy brings back the default rules,
which allow nothing without the password.

The store password is what a look-alike of the prompt collects, so it
matters what the password alone allows. In system mode,
`vaultctl export`, `vaultctl import`, `vaultctl grant add` and
`vaultctl policy set` take root as well, so the password alone gives no
copy of the store. In both modes, the password alone reads the secrets
the store holds through a direct connection while the store is unlocked,
and it can answer a prompt in your place. In user mode that answer can
leave a permission that lasts. In system mode the permission lasts until
the store locks, and anything longer is given at the prompt or by root.

With a security key for consent (`vaultctl key consent on`), the
password only unlocks the store. Reading a secret, answering a prompt
and every change take a touch of the key, which a look-alike window
cannot fake. What a program running as you can still do then: in user
mode, copy the database and open it with a password it caught; in both
modes, ask for a touch at the moment you expect one, which wins it one
answer.

Offline guessing runs at the speed Argon2id allows. A program with the
database and `service.key` can also test guesses of an item's
attributes, which reveals nothing about secrets.

The key that chains the audit records is a file you can read. The copy
of the log in the systemd journal is the one such a program cannot
change, and `vaultctl audit verify --with-journal` compares the two.

`vaultctl doctor` tests whether another program can read the core's
memory, and reports the result. A program you do not trust can be run
where it reaches neither the core nor the session bus; the guide has a
[recipe](guide.md#run-a-program-away-from-the-store).

Also out of scope are attacks by root or the kernel, and telling apart
two programs inside one sandbox or one interpreter. A secret released
under a `notify` rule shows a desktop notification, as does a program
that reads many secrets in a short time.

## Secrets that matter

Put them in a collection with an `ask-always` rule. vaultd then asks for
every read, and a borrowed permission releases nothing until you answer
a prompt.

```toml
[[rule]]
object.collection = ["bank"]
action = "ask-always"
```

The cost is a prompt for every read. The guide shows how to
[set it up](guide.md#ask-every-time).
