# Backups, the check and the plain export

This document is for anyone who wants a copy of their vaultd store to
keep somewhere else, wants to confirm that the store is intact, or wants
to take their secrets out of vaultd. It covers making a backup, restoring
it, checking the store and writing everything out in the clear. The file
formats are described at the end.

vaultd can write two kinds of file from a store:

| File | What it is |
|---|---|
| Backup | Encrypted, and complete enough to restore from. Only vaultd reads it. |
| Plain export | Everything in the clear, as JSON that any tool can read. Use it to leave vaultd or to look at what the store holds. |

These four commands do all of the work:

```sh
vaultctl export backup.vaultd            # encrypted backup
vaultctl import backup.vaultd            # into a store that exists
vaultctl export --plain everything.json  # every secret in the clear
vaultctl check                           # read everything back
```

Each of them asks for the store password first, even when the program
running it already has permissions in the store. A backup holds every
secret of every program, and an import can bring back permissions.

On a machine where vaultd runs in system mode, `export` and `import` have
to be run by root. [Backups in system mode](#backups-in-system-mode)
explains how.

## What the files hold

| | Backup | Plain export |
|---|---|---|
| Collections: id, label, aliases, times | yes | yes |
| Items: id, label, attributes, secret, content type, times | yes | yes |
| The policy, if one was set | yes | yes |
| Standing permissions (which program may read what without asking) | yes | yes, to read |
| Saved application lookup connections | no | no |
| The audit log | no | no |
| Passwords, the recovery code, keys | no | no |

Neither file carries the audit log, because the log is the history of one
installation and stays with it. You can still read it there with
`vaultctl audit`. Passwords and the recovery code are left out as well: a
restored store gets a new password and a new recovery code from
`vaultctl init`.

Personal items are included. After restoring to a new vault, review any
restored read grants and [connect the lookups again](guide.md#connect-a-personal-secret).

## Recover from a damaged lookup table

An integrity check reads the same saved connections as unlock. It names
the subsystem without printing the lookup attributes. If a check reports
damaged connections while the store is still open, export an encrypted
backup before locking it. A locked store with an invalid table refuses to
unlock. Use a known good backup in that case.

Keep the original store directory, including its service key and any
SQLite side files. Restore to a new directory first. For example, in
user mode, run a separate core in a terminal and keep it open.

```sh
umask 077
recovery=$(mktemp -d "$HOME/vault-recovery.XXXXXXXX")
printf '%s\n' "$recovery"
vaultd --data-dir "$recovery/data" --socket "$recovery/core.sock" --no-prompter --no-ssh-agent
```

In another terminal set `recovery` to the printed directory and run
the following commands. Save the new recovery code privately.

```sh
vaultctl --socket "$recovery/core.sock" init
vaultctl --socket "$recovery/core.sock" import backup.vaultd
vaultctl --socket "$recovery/core.sock" check
vaultctl --socket "$recovery/core.sock" apps
```

Review the restored items and permissions before switching over. Reconnect
the lookups you still want. No command above changes the original store.
A restored backup only includes changes made before the export.

## Make a backup

```sh
vaultctl export backup.vaultd
```

`export` asks for the store password, writes the file and prints nothing
when it succeeds. The audit records when the core starts the export and whether its write
succeeds. The core limits the complete file to 256 MiB so the importer
can read it. When consent takes a security key, the default encrypted
export checks the password used to encrypt the backup as well as asking
for touch. With `--passphrase` or `--plain`, an unlocked store requires
only the configured proof of consent in addition to any backup passphrase.

The backup preserves recorded owners, creators and last writers. Restoring
without permissions retains ownership and omits the grants. For example,
restore the portal's permission before restarting a sandboxed app. An
unassigned private key from an earlier store needs explicit assignment.
See [application ownership](guide.md#check-application-ownership).

The backup is encrypted under the store password as it was at the moment
you made it. If you change the store password later, the old password
still opens the old backup.

If you want the backup encrypted under a passphrase of its own, pass
`--passphrase`. This suits a backup that you keep somewhere the store
password should not be able to open.

```sh
vaultctl export --passphrase backup.vaultd
```

A few properties of `export` that you can rely on:

- It writes to a file under another name next to the destination and
  moves that file into place only when it is complete. A backup that
  could not be finished therefore never replaces a finished one.
- Only the owner of the file can read it.
- The export reads the store once, as it stands at one moment. If a
  program stores an item while `export` runs, that item is either in the
  backup completely or not in it at all.

## Backups in system mode

In system mode the core refuses `export` and `import` unless root runs
them. This applies to every form of the two commands: the encrypted
backup, `--passphrase`, `--plain` and `import --from-secret-service`.
`check` is not affected.

Run the commands with `sudo` and pass `--owner` with the user name or
number of the user whose store it is:

```sh
sudo vaultctl --owner alice export /root/alice.vaultd
sudo vaultctl --owner alice import /root/alice.vaultd
sudo vaultctl --owner alice export --plain /root/alice.json
```

`vaultctl` still asks for the store password, so it takes both root and
the password to make or restore a backup. The file it writes belongs to
root.

If you run one of these commands without root, the core answers:

```
this store is in system mode, so this must be run as root: sudo vaultctl --owner USER ...
```

The reason for the extra step is that the store password is exactly what
a fake copy of the prompt would collect. A backup holds every secret and
the SSH keys, so in system mode someone who has only the password cannot
take one.

Nothing changes in user mode. There you make and restore backups as
yourself.

## Restore a backup

1. On a machine that has no store yet, create one. It gets a new
   password and a new recovery code.

   ```sh
   vaultctl init
   ```

2. Import the backup.

   ```sh
   vaultctl import backup.vaultd
   ```

`import` first tries the store password on the backup. If that does not
open it, `import` asks for the backup's passphrase. With `--passphrase`
it asks for the passphrase straight away.

When it is done, `import` prints what it added, what it skipped and what
else it changed, for example:

```
added:   1 collection, 5 items, 2 grants
skipped: 3 items already in the store
removed: 1 empty collection
policy:  restored
```

When the store already has everything in the backup, it prints:

```
added:   nothing
```

### What import changes

`import` adds what the store does not have and leaves everything the
store already has as it is.

- Collections and items are matched by id, so importing the same backup
  a second time does nothing.
- You can import a backup into a store that has changed since the backup
  was made. Items that were deleted in the meantime come back, and items
  that were changed keep their changes.
- The import happens as a whole or not at all. If it fails halfway, the
  store is left as it was.
- Aliases move to the collections from the backup. In a store that was
  only just created, this leaves the collection that `init` made empty
  and without a name, and `import` removes it. The restored store then
  has the same collections as the original and no others.
- The policy is restored only into a store that has no policy set.

### Permissions in a backup

`import` also restores standing permissions. A program that read its
secrets without a prompt before the backup was made can still do so
afterwards, and that includes permissions you revoked after making the
backup.

To leave the permissions out, pass `--no-permissions`:

```sh
vaultctl import --no-permissions backup.vaultd
```

The owner stays recorded even when the grant is omitted. Review the
grant before starting apps that need existing private keys. Existing
collection grants and policy can also affect access.

Use `--no-permissions` for a backup that someone else made. A backup
states which programs may read what, and the store accepts what it
states.

To see which permissions are in force after an import:

```sh
vaultctl grant list
```

## Check the store

```sh
vaultctl check
```

`check` reads every row of the store the same way a request would, and
changes nothing. This is what it looks at:

| What it checks | How |
|---|---|
| Collections and items | decrypts every one |
| The search index | compares it with the attributes it was made from |
| Aliases | compares them with the collections that carry them |
| Standing permissions | compares each with the item it is for |
| The audit log | walks the chain from its start |
| The database file | runs SQLite's own check |

When everything holds, `check` prints a single line of counts:

```
format 3, 2 collections, 8 items, 3 grants, 46 audit records
```

When something does not hold, it prints one line for each problem it
found and exits with a failure, for example:

```
problem  item 2c0d37f0dca9 fails authentication
problem  audit record 17 does not match the chain
vaultctl: 2 problems
```

## Write a plain export

```sh
vaultctl export --plain everything.json
```

Give `-` as the file name to write to standard output instead:

```sh
vaultctl export --plain - | jq '.collections[].items[].label'
```

The file holds every secret in the clear. `export` writes it with mode
0600, but you should still keep it only as long as you need it.

vaultd does not read this file back. To restore a store, use a backup.

### Put a plain export into another keyring

To move your items into another keyring, store each one with that
keyring's own tools. The recipe below does this with `secret-tool` and
`jq` in bash, and handles the items whose secrets are text.

```bash
jq -c '.collections[].items[] | select(.secret != null)' everything.json |
while read -r item; do
    label=$(jq -r .label <<<"$item")
    mapfile -t attrs < <(jq -r '.attributes | to_entries[] | .key, .value' <<<"$item")
    jq -j .secret <<<"$item" | secret-tool store --label "$label" "${attrs[@]}"
done
```

`secret-tool` refuses to store an item that has no attributes. You have
to move such items by hand, along with any item whose secret is not text.

## Backup file format

```
"VAULTD-BACKUP\n"        14 bytes
version                  1 byte, 1
header length            4 bytes, little endian
header                   CBOR map
body                     the rest of the file
```

The header holds what is needed to derive the key and nothing about the
content:

| Field | Meaning |
|---|---|
| `salt` | 16 random bytes |
| `m_kib`, `t`, `p` | Argon2id memory in KiB, passes and lanes |
| `created` | when the backup was made, seconds since 1970 |

The key is derived with Argon2id from the passphrase, using the
parameters in the header. The body is encrypted with XChaCha20-Poly1305
under that key and consists of a 24-byte nonce, the ciphertext and the
tag. Everything in the file before the body is authenticated along with
it, so a header that was edited fails in the same way as a wrong
passphrase.

The decrypted body is CBOR and carries its own format number, separate
from the file version. This build writes contents format 2, including
application ownership, and accepts contents formats 1 and 2.

Limits and compatibility:

- vaultd refuses a file version or a format it does not know, before it
  changes anything.
- Each new format gets a new number.
- Every released vaultd reads the backups of every earlier release.
- A backup is at most 256 MiB.

## Plain export format

The plain export is one JSON object. Times are in seconds since 1970, and
ids are 32 hex digits. Items include `owner`, `creator` and `last_writer`
when known. Each uses the subject format of a permission. A historical
process can also have the kind `instance` and a numeric `instance` field.

```json
{
  "format": "vaultd-export",
  "version": 1,
  "created": 1796353200,
  "collections": [
    {
      "id": "5f0c…",
      "label": "Default",
      "aliases": ["default"],
      "metadata": "private",
      "created": 1790000000,
      "modified": 1790000000,
      "items": [
        {
          "id": "9a41…",
          "label": "Mail",
          "attributes": {"service": "mail", "user": "ada"},
          "content_type": "text/plain",
          "created": 1790000000,
          "modified": 1790000000,
          "secret": "hunter2"
        }
      ]
    }
  ],
  "policy": null,
  "permissions": [
    {
      "id": "c3d2…",
      "subject": {"kind": "package", "name": "git", "exe": "/usr/bin/git"},
      "object": {"item": "9a41…"},
      "operations": ["read", "write", "delete"],
      "origin": "creator",
      "created": 1790000000
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `secret` | The secret, when it is text. |
| `secret_base64` | The secret, when it is not valid UTF-8. The item then has no `secret` field. |
| `policy` | `null` when the store uses the built-in rules. Otherwise the rules that `vaultctl policy show` prints, as JSON. |
| `permissions[].subject` | The program. Its `kind` is `package`, `digest` or `sandbox`. |
| `permissions[].object` | An `item` or a `collection`. |

The kinds of `subject`:

| `kind` | Other fields | Meaning |
|---|---|---|
| `package` | `name`, `exe` | a program installed by a package |
| `digest` | `sha256`, `exe` | one exact build of a program |
| `sandbox` | `engine`, `app_id` | a program inside a sandbox |
