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
