# Security

vaultd has not had an outside audit. [docs/design.md](docs/design.md)
states what vaultd claims and what it does not claim, in particular what
a program running as the same user can still do.

## How to report

Report anything that touches the claims in the design privately. Use
"Report a vulnerability" on the repository's Security page on GitHub. Do
not open a public issue for it.

## What to include

- What you did, what happened and what you expected.
- The version, from this command:

  ```
  vaultd --version
  ```

- The distribution and the kernel.

Do not send a store or a backup. If one is involved, describe how to
make one that shows the problem.

## What happens next

- You get an answer within a week.
- A fix is released before the details are published.
- The report is credited unless you ask otherwise.

## What counts

- A program reads, changes or deletes a secret it has no permission for,
  without the user being asked.
- A program can answer, cover or imitate a consent prompt.
- Keys or secrets get out of the core by any route. That includes its
  memory, its logs, the files of the store, and a backup without its
  passphrase.
- A record in the audit log can be changed, or taken out of the middle,
  without `vaultctl audit verify` noticing. Records cut off the end are a
  known limit, described in the design.
- A login fails or hangs because of the PAM module.

## What does not count

The design lists what user mode does not protect against. Those limits
are known and are not vulnerabilities. A better answer to any of them is
welcome as an ordinary issue.

## Supported versions

The latest release. There is no release yet.
