# Stability

This is what stays compatible from one release to the next.

| What | Promise |
|---|---|
| Store format | Every release reads the stores of all earlier releases. When the format changes, the store is upgraded the first time the new release opens it, in one step that happens completely or not at all, after the old file is copied to `store.db.format-N`. A release refuses a store written by a later release and leaves the file alone. |
| Backup format | Every release reads the backups of all earlier releases and refuses one from a later release. |
| Plain export | Versioned. Within a version, fields are added. No field is removed or changes meaning. |
| Secret Service and portal | Standard interfaces. They do not change with vaultd. |
| Core protocol | Not a public interface yet. Use the binaries of one release together. A client and a core of different versions refuse each other at the first message. |

To go back to an older release after a format change, restore the
`store.db.format-N` copy or import a backup.

## Application ownership

This tree uses store format 3, backup contents format 2 and core protocol
version 8. Upgrade the daemon and clients together. The standard upgrade
backs up an earlier database before changing its format number. It leaves
existing rows intact. A last writer alone cannot prove ownership, so
older private keys remain unassigned. Use `vaultctl item list --all` to find
their IDs and `vaultctl app item ITEM` to review ownership
before launching applications that rely on them. To assign a known key,
use `vaultctl item assign ITEM --exe PATH` with the
appropriate system-mode privileges. No secrets are copied between apps.

Protocol 7 added the actual admin capability, observation of the portal bus
owner, metadata-only permission previews, report revisions, reviewed item
grants and bounded audit pages. Older entries lack verified portal evidence.
Existing store and backup formats remain readable. Replace scripts that
parse the old human interface with `--json` on structured reads. Recovery
codes now require a terminal or dedicated descriptor. See the
[guide](guide.md#recovery-delivery).

Protocol 6 added revision-checked mutations, wallet entry discovery,
registry replacement and paged management inventory. Each page requires
fresh verification. A change to the inventory invalidates outstanding
cursors. The first unlock rebuilds the wallet membership index on stores
that predate it. This index helps route locked lookups. The decrypted
metadata and current permissions determine access after unlock.
