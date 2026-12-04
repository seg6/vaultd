# Changelog

What changed for someone who uses vaultd, newest first. The format on disk
and what is promised about it are in the README under "What stays the same".

## Unreleased

Nothing has been released yet. What will be the first release has:

- The core, `vaultd`: the store, who may read what, consent with the store
  password, standing permissions, policy and an audit log in which a
  record that was changed or taken out of the middle shows.
- `vault-session`: the freedesktop.org Secret Service and the portal for
  the keys of sandboxed programs, so existing programs use the store
  unmodified.
- `vault-prompt`: the consent prompt.
- `vaultctl`: the command line, with backups (`export`, `import`), a check
  of the store (`check`), bringing over what another keyring holds
  (`import --from-secret-service`) and a look over the install (`doctor`).
- `pam_vaultd.so`: opening the store with the password someone logs in
  with.
- System mode: `vaultd-system on USER`, as root, has a core that runs as a
  system user keep that user's store, out of reach of the user's own
  programs. `off` brings it back.
- SSH keys: the core holds Ed25519 keys and is an SSH agent. A key is
  made in the store (`vaultctl ssh generate`) or handed over (`vaultctl
  ssh add`), signs for the programs you allow, and is given to none.
- `git-credential-vaultd`: git keeps the passwords of HTTPS remotes in the
  store (`git config --global credential.helper vaultd`).
- `vaultctl run`: start a command with secrets in its environment.
- `vault-session --kwallet`: answer programs that speak to KWallet
  directly.
- Programs installed from packages are known by their package on openSUSE
  too (rpm's `ndb` database).
- Store format 1 and backup format 1.
