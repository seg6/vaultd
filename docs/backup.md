# Backups, the check and the plain export

This document shows how to back up a vaultd store, restore it, check it,
and write its contents out in the clear. The file formats are at the
end.

You can make two files from a store:

| File | What it is |
|---|---|
| Backup | Encrypted, and complete enough to restore from. Only vaultd reads it. |
| Plain export | Everything in the clear, as JSON that any tool can read. Use it to leave vaultd or to look at what the store holds. |

```sh
vaultctl export backup.vaultd            # encrypted backup
vaultctl import backup.vaultd            # into a store that exists
vaultctl export --plain everything.json  # every secret in the clear
vaultctl check                           # read everything back
```

All four commands ask for the store password first, whatever
permissions the caller already has. A backup holds every secret of every
program, and an import can bring back permissions.

In system mode root runs `export` and `import`. See
[Backups in system mode](#backups-in-system-mode).

## What the files hold

| | Backup | Plain export |
|---|---|---|
| Collections: id, label, aliases, times | yes | yes |
| Items: id, label, attributes, secret, content type, times | yes | yes |
| The policy, if one was set | yes | yes |
| Standing permissions (which program may read what without asking) | yes | yes, to read |
| The audit log | no | no |
| Passwords, the recovery code, keys | no | no |

The audit log is the history of one installation and stays with it. Read
it with `vaultctl audit`. A restored store gets a new password and a new
recovery code from `vaultctl init`.

## Make a backup

```sh
vaultctl export backup.vaultd
```

`export` asks for the store password and prints what it wrote and where.

The backup is encrypted under the store password as it is at that
moment. If you change the store password later, the old password still
opens the old backup.

To encrypt the backup under a separate passphrase, pass `--passphrase`.
Use it for a backup that you keep somewhere the store password should
not open.

```sh
vaultctl export --passphrase backup.vaultd
```

What you can rely on:

- `export` writes the file under another name next to its destination
  and moves it into place when it is complete. A backup that could not
  be finished never replaces a finished one.
- Only the file's owner can read it.
- The export is one reading of the store. If a program stores an item
  while `export` runs, that item is in the backup completely or not at
  all.

## Backups in system mode

In system mode the core refuses `export` and `import` unless root runs
them. This covers every form: the encrypted backup, `--passphrase`,
`--plain` and `import --from-secret-service`. `check` is not affected.

Run the commands with `sudo` and `--owner`, which takes the user name or
number of the store's owner:

```sh
sudo vaultctl --owner alice export /root/alice.vaultd
sudo vaultctl --owner alice import /root/alice.vaultd
sudo vaultctl --owner alice export --plain /root/alice.json
```

`vaultctl` still asks for the store password. Root and the password are
both needed. The file belongs to root.

Without root the core answers:

```
the system keeps this store, and this is done as root: sudo vaultctl --owner USER ...
```

The store password is what a look-alike of the prompt collects. A backup
holds every secret and the SSH keys, so in system mode the password
alone does not get one.

User mode is unchanged. You make backups as yourself.

## Restore a backup

1. On a machine without a store, create one. It gets a new password and
   a new recovery code.

   ```sh
   vaultctl init
   ```

2. Import the backup.

   ```sh
   vaultctl import backup.vaultd
   ```

`import` tries the store password on the backup. If that does not open
it, `import` asks for the backup's passphrase. `--passphrase` makes it
ask for the passphrase right away.

`import` prints what it added and what it left alone, for example:

```
Added 2 collections, 41 items and 12 standing permissions.
```

When the store already has everything, it prints `Nothing to add: the
store already has everything in the backup.`

### What import changes

`import` adds what the store does not have and changes nothing the store
has.

- It matches collections and items by id. Importing the same backup
  twice does nothing the second time.
- You can import a backup into a store that has changed since. Items
  that were deleted come back. Items that were changed stay changed.
- It is all or nothing. An import that fails halfway leaves the store as
  it was.
- Aliases move to the collections of the backup. In a store that was
  created a moment ago, this leaves the collection that `init` made
  empty and without a name, and `import` removes it. The restored store
  then has the collections the original had and no others.
- The policy is restored only into a store that has no policy set.

### Permissions in a backup

`import` restores standing permissions too. A program that read its
secrets without a prompt before the backup still does. This includes
permissions that you revoked after the backup was made.

`--no-permissions` leaves them out.

```sh
vaultctl import --no-permissions backup.vaultd
```

Every program then asks once. An item that comes back belongs to no
program until you allow one to read it.

Use `--no-permissions` for a backup that someone else made. A backup
says which programs may read what, and the store accepts what it says.

To see the permissions in force:

```sh
vaultctl grant list
```

## Check the store

```sh
vaultctl check
```

`check` reads every row of the store the way a request would. It changes
nothing.

| What it checks | How |
|---|---|
| Collections and items | decrypts every one |
| The search index | compares it with the attributes it was made from |
| Aliases | compares them with the collections that carry them |
| Standing permissions | compares each with the item it is for |
| The audit log | walks the chain from its start |
| The database file | runs SQLite's own check |

When everything holds, `check` prints a count and this line:

```
everything reads back and the audit log is intact
```

Otherwise it prints one line for each thing that does not hold up, and
exits with a failure.

## Write a plain export

```sh
vaultctl export --plain everything.json
```

To write to standard output, give `-` as the file.

```sh
vaultctl export --plain - | jq '.collections[].items[].label'
```

The file holds every secret in the clear. `export` writes it with mode
0600. Keep it only as long as you need it.

vaultd does not read this file back. To restore a store, use a backup.

### Put a plain export into another keyring

Store each item with the other keyring's tools. This recipe uses
`secret-tool` and `jq` in bash. It handles the items whose secrets are
text.

```bash
jq -c '.collections[].items[] | select(.secret != null)' everything.json |
while read -r item; do
    label=$(jq -r .label <<<"$item")
    mapfile -t attrs < <(jq -r '.attributes | to_entries[] | .key, .value' <<<"$item")
    jq -j .secret <<<"$item" | secret-tool store --label "$label" "${attrs[@]}"
done
```

`secret-tool` refuses an item without attributes. Move such an item by
hand, and also any item whose secret is not text.

## Backup file format

```
"VAULTD-BACKUP\n"        14 bytes
version                  1 byte, 1
header length            4 bytes, little endian
header                   CBOR map
body                     the rest of the file
```

The header holds what is needed to make the key, and nothing about the
content.

| Field | Meaning |
|---|---|
| `salt` | 16 random bytes |
| `m_kib`, `t`, `p` | Argon2id memory in KiB, passes and lanes |
| `created` | when the backup was made, seconds since 1970 |

Encryption:

- The key is Argon2id over the passphrase with those parameters.
- The body is XChaCha20-Poly1305 under that key: a 24-byte nonce, the
  ciphertext and the tag.
- Everything in the file before the body is authenticated with it. A
  header that was edited fails the same way a wrong passphrase does.

The plaintext is CBOR and carries a separate format number.

Limits and compatibility:

- vaultd refuses a file version or a format it does not know, before it
  changes anything.
- Each new format gets a new number.
- Every released vaultd reads the backups of every earlier release.
- A backup is at most 256 MiB.

## Plain export format

The plain export is one JSON object. Times are seconds since 1970. Ids
are 32 hex digits.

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
