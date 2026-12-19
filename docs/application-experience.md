# Who has my keys?

A design report for vaultd. The commands in the first two sections ship in this
tree. The [personal secret and lookup workflow](guide.md#connect-a-personal-secret)
is available in vault-desktop and vaultctl. Both clients use the same
application groups, permission evidence and daemon preview. The later
sections include design proposals for the approval prompt.

## Start with the question the user actually has

“I just opened Spotify. Why does it want Chromium Safe Storage?”

A keyring label describes an item. It's a poor explanation of what access means.
Helium and a native app built on Chromium can both ask for a key with identical
attributes. If vaultd can distinguish their executables, each gets its own item.
No decision about sharing belongs in that startup sequence. The user should be
able to check the result later.

A portal request takes a different route. The portal process holds a key for
each app ID. The audit should show **both** the process and the app ID it
supplied. An app ID on its own tells us too little to identify the caller.

Use these commands on a running core built from the same tree. IDs in examples
are illustrative.

| Question | Command | What to look for |
|---|---|---|
| Which programs have records? | `vaultctl app` | Source, owned items and grant counts |
| What belongs to Helium? | `vaultctl app show helium` | Exact executable identity, item IDs, last writers and issued grants |
| What happened to this key? | `vaultctl app item e15b0271b316` | Owner, original creator, latest secret writer, and item or collection grants |
| Which callers have received it? | `vaultctl app activity --item e15b0271b316` | Recorded releases by caller, including portal app IDs |
| What has changed since I checked? | `vaultctl app activity --after 1642` | Creations, releases, denials and approved builds after that sequence |
| Can I trust the retained history? | `vaultctl audit verify` | Whether the retained chain verifies. Compare with the journal when available. |

These views request metadata and history. They never fetch a secret. The
inventory reflects the current store, and the activity summary scans the retained history up to a fixed sequence. The latter can include deleted items and old builds.
Its denial counts include failed requests, which may have been automatic.
An update appears under the operator who approved it. Use the full audit for
writes, deletions, approval details and other events.

A grant is evidence of a past decision. A later write, a policy rule or a
different owner can make a grant ineffective. A release means the core recorded
giving out a secret. It cannot say whether the recipient retained a copy.
Revoking a grant cannot retrieve copies that have already left the vault.

## Handling an update without losing the profile

The core recognizes a package by package name and executable path. A digest
identity names a specific file build at a particular path. A sandbox identity
uses the engine and app ID available to the inspector. Display names, desktop
files, command lines and client-supplied lookup attributes never grant access.
This is attribution within vaultd's existing Linux trust model. Any code already
running as a trusted application can act with that application's permissions.

For a new digest at the same path, stop the app and check the old record with
`vaultctl app item ITEM`. Verify the replacement against a trusted build or
distribution. A checksum computed from an unexpected file alone proves nothing
about who supplied it. Then run the following command with the reviewed digest.

```sh
vaultctl app approve-update ITEM --sha256 FULL_NEW_DIGEST
```

In system mode prefix the command with `sudo vaultctl --owner "$USER"` in
place of `vaultctl`. The core checks the installed file independently. The
change keeps the same key and item ID, preserves creator and writer, removes
individual grants for that item and gives the new build a read grant. Collection
permissions and policy continue to apply. Other items remain untouched.

The current implementation handles one private key at a time. A move to a new
path, a change between package and digest identity, and a shared runtime such
as a generic Electron executable need separate treatment. A path change can
look like a different app. There is no global registry of app families. A
generic runtime or temporarily unidentifiable process cannot acquire a private
key. A client can still mishandle failure, including falling back to insecure
storage or discarding data. Keep a backup before trying an existing profile.

## Proposed desktop experience

### Applications

Start with a searchable list of programs, sorted by recent activity. Give the
user a choice between **All**, **Changed since last review**, and **Needs
attention**. Keep the last reviewed audit sequence per store. A gap in retained
history gets a visible warning. Never mark records as reviewed just because a
window opened.

An application page should answer three questions in order.

1. **What does it own?** Show private keys separately from ordinary credentials.
   Give a Safe Storage item a plain description such as “Key Helium uses to
   protect local browser data”. Put the raw label and schema in details.
2. **What else can it use?** Show permissions received on other items. Expand
   collection permissions to explain their scope, potential future items and
   exceptions. Ask the core for the current access decision before claiming
   access is effective.
3. **What has it done?** Group repeated reads by item and time, with exact
   counts and a link to the original records. Show successful releases apart
   from refusals. A burst of reads can be normal background work.

Give credentials created from a terminal or imported without an owner their own
view. Say “No recorded owner” when the history is incomplete. Keep an
unassigned private key separate from a shareable password.

### Requests and recovery

| Situation | What the person should see | Actions |
|---|---|---|
| Recognized app opens its own key under an active grant | No interruption. A release in history. | Review later |
| A second recognized app asks for the same Chromium attributes | Its own independent item when created | Inspect each app |
| A mail client wants an ordinary credential another client wrote | “Mail wants to read the account password last saved by Calendar.” Show the account only on an authorized screen. | Deny, allow once, or choose a permitted duration |
| An executable changed at the same path | “This build changed. Your existing key is still here.” Show both identities and what approval would change. | Keep blocked or review build |
| The portal lost its grant | “The existing key is unavailable. Restoring access lets this app reopen its data.” | Review the item and its grants |
| Only a generic runtime is visible | “vaultd can identify the runtime but cannot tell which app it runs.” | Close or learn about a supported portal |

Keep the default action conservative. Show **read**, **replace** and **delete**
as distinct decisions. A password change by a second app should explain which
earlier permissions will stop working. A future ownership transfer needs an
explicit source, destination, affected keys, a review of grants, fresh proof
and an audit record. Never suggest transferring a private key just because two
labels match.

### Boundaries for a graphical client

- Ask the core for a purpose-built, paginated inventory and effective decisions.
  The CLI currently combines separate snapshots, which can change during a
  review. A desktop client should show the sequence it is displaying.
- Keep labels, account names and paths out of lock-screen notifications. Reveal
  details inside an authenticated view. Treat presentation strings supplied by
  applications as untrusted text.
- Explain the trust source next to a program name. A package, file digest,
  portal-supplied ID and process-only identity mean different things. Distinct
  identities with identical names should remain distinguishable.
- Give revocation and key deletion separate controls. Explain loss of access
  before deleting a key. Never offer an automatic reset as the primary remedy.

## How to judge the result

On a disposable store, start two separately identifiable clients with identical
Chromium attributes. They should never see each other's key in their search
results, even while locked. Revoke a portal permission and confirm the original
key remains. Replace a digest-bound build and verify that the old key survives
review. Share an ordinary password and confirm the owner stays fixed when the
other program writes. Finally ask a person to find the last recipient of a key
and explain why a recorded permission might no longer work, without revealing
the secret itself.
