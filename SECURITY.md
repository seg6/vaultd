# Security

vaultd has not had an outside audit. [docs/design.md](docs/design.md) says
what it claims and, as plainly, what it does not: in particular what a
program running as the same user can still do.

## Reporting a problem

Report anything that touches the claims in the design privately, through
"Report a vulnerability" on the repository's Security page on GitHub. Do
not open a public issue for it.

Say what you did, what happened and what you expected, with the version
(`vaultd --version`), the distribution and the kernel. If a store or a
backup is involved, do not send it: say how to make one that shows the
problem.

You get an answer within a week. A fix is released before the details are
published, and the report is credited unless you ask otherwise.

## What counts

- A program reading, changing or deleting a secret it has no permission
  for, without the user being asked.
- A consent prompt that can be answered, covered or imitated by a program.
- Anything that gets keys or secrets out of the core: its memory, its
  logs, the files of the store, a backup without its passphrase.
- An audit log that can be changed or shortened without `vaultctl audit
  verify` noticing.
- A login that fails or hangs because of the PAM module.

What the design lists under what user mode does not protect against is
known and is not a vulnerability, though a better answer to any of it is
welcome as an ordinary issue.

## Supported versions

The latest release. There is none yet.
