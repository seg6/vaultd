# Backups, the check, and the way out

Two files can be made from a store. One is a backup: encrypted, complete
enough to restore from, and only vaultd reads it. The other is a plain
export: everything in the clear in a format anything can read, for leaving
vaultd or for looking at what is in it.

```sh
vaultctl export backup.vaultd            # encrypted
vaultctl import backup.vaultd            # into a store that exists
vaultctl export --plain everything.json  # every secret in the clear
vaultctl check                           # read everything back
```

All four ask for the store password first, whatever the store has let the
caller do before: a backup holds every secret of every program, and an
import can bring back permissions.

## What is in them

| | Backup | Plain export |
|---|---|---|
| Collections: id, label, aliases, times | yes | yes |
| Items: id, label, attributes, secret, content type, times | yes | yes |
| The policy, if one was set | yes | yes |
| Standing permissions (which program may read what without asking) | yes | yes, to read |
| The audit log | no | no |
| Passwords, the recovery code, keys | no | no |

The audit log is the history of one installation and stays with it;
`vaultctl audit` reads it. A restored store gets a password and a recovery
code of its own from `vaultctl init`.

## Making a backup

```sh
vaultctl export backup.vaultd
```

The backup is encrypted under the store password as it is at that moment.
Changing the store password later does not change what opens an old
backup. `--passphrase` asks for a passphrase of its own instead, for a
backup that is kept somewhere the store password should not open.

The file is written under another name next to where it goes and moved
into place when it is complete, so a backup that could not be finished
never replaces one that was. It is readable by its owner only.

The export is one reading of the store: a program that stores something
while it runs is in the backup completely or not at all.

## Restoring

```sh
vaultctl init                  # a new store: new password, new recovery code
vaultctl import backup.vaultd
```

`import` tries the store password on the backup and asks for the passphrase
of the backup when that does not open it. `--passphrase` asks right away.

`import` adds what the store does not have and changes nothing it has.
Collections and items are matched by id, so importing the same backup twice
does nothing the second time, and a backup can be imported into a store
that has moved on since: what was deleted comes back, what was changed
stays changed. It is all or nothing: an import that fails halfway leaves
the store as it was.

Aliases move to the collections of the backup. In a store that was just
created this leaves the collection `init` made empty and without a name,
and it is removed, so the restored store has the collections the original
had and no other.

Standing permissions come back too, so that a program which read its own
secrets without a question before still does. That includes permissions
that were revoked after the backup was made. `--no-permissions` leaves them
out; every program then asks once, and an item that comes back belongs to
no program until one is allowed to read it. Use it for a backup that
someone else made: a backup says which programs may read what, and the
store takes its word. `vaultctl grant list` shows what is in force.

The policy is restored only into a store that has none of its own.

`import` prints what it added and what it left alone.

## The check

```sh
vaultctl check
```

reads every row of the store the way a request would: every collection and
item is decrypted, the search index is compared with the attributes it was
made from, aliases with the collections that carry them, every standing
permission with the item it is for, and the audit log's chain is walked
from its start. SQLite's own check of the file runs as well. It prints one
line for each thing that does not hold up and exits with a failure if there
is one. It changes nothing.

## The backup file

```
"VAULTD-BACKUP\n"        14 bytes
version                  1 byte, 1
header length            4 bytes, little endian
header                   CBOR map
body                     the rest of the file
```

The header holds what is needed to make the key and nothing about the
content:

| Field | Meaning |
|---|---|
| `salt` | 16 random bytes |
| `m_kib`, `t`, `p` | Argon2id memory in KiB, passes and lanes |
| `created` | when the backup was made, seconds since 1970 |

The key is Argon2id over the passphrase with those parameters. The body is
XChaCha20-Poly1305 under that key: a 24-byte nonce, the ciphertext and the
tag. Everything in the file before the body is authenticated with it, so a
header that was edited fails like a wrong passphrase does.

The plaintext is CBOR, with a format number of its own. A file version or a
format this vaultd does not know is refused before anything is changed.
Each new format gets a new number, and every released vaultd reads the
backups of every earlier release. A backup is at most 256 MiB.

## The plain export

```sh
vaultctl export --plain everything.json
vaultctl export --plain - | jq '.collections[].items[].label'
```

One JSON object. Times are seconds since 1970, ids are 32 hex digits.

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

A secret that is text is in `secret`. One that is not valid UTF-8 is in
`secret_base64` instead, and the item has no `secret` field. `policy` is
`null` when the store uses the built-in rules, and otherwise the rules as
`vaultctl policy show` prints them, as JSON. The `subject` of a permission
has a `kind` of `package`, `digest` (one exact build of a program, with
`sha256` and `exe`) or `sandbox` (with `engine` and `app_id`); its `object`
is an `item` or a `collection`.

The file is written with mode 0600 and holds every secret in the clear.
Keep it only as long as it is needed.

vaultd does not read this file back. To put its contents into another
keyring, store each item with that keyring's tools. With `secret-tool` and
`jq` in bash, for the items whose secrets are text:

```bash
jq -c '.collections[].items[] | select(.secret != null)' everything.json |
while read -r item; do
    label=$(jq -r .label <<<"$item")
    mapfile -t attrs < <(jq -r '.attributes | to_entries[] | .key, .value' <<<"$item")
    jq -j .secret <<<"$item" | secret-tool store --label "$label" "${attrs[@]}"
done
```

`secret-tool` refuses an item without attributes; such an item, and one
whose secret is not text, has to be moved by hand.
