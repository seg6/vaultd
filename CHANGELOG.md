# Changelog

All user-visible changes to vaultd are listed here, newest first. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The README says what stays compatible between releases under
[Stability](README.md#stability).

## Unreleased

No version has been released. The first release will contain everything
below.

### Added

- `vaultd`, the core. It keeps the store and decides which program may
  read which secret.
- Consent with the store password when a program asks for a secret it
  did not store.
- Grants, which let a program keep access without being asked again.
- An access policy, written as TOML.
- An audit log of every decision. A record that was changed or taken out
  of the middle shows in `vaultctl audit verify`.
- `vault-session`, the freedesktop.org Secret Service front end. Existing
  programs use the store unmodified.
- The desktop portal for the keys of sandboxed programs, in
  `vault-session`.
- `vault-prompt`, the consent prompt.
- `vaultctl`, the command line.
- Encrypted backups with `vaultctl export` and `vaultctl import`.
- `vaultctl check`, which reads the whole store back and reports errors.
- `vaultctl import --from-secret-service`, which brings over what
  another keyring holds.
- `vaultctl doctor`, which inspects the install and reports problems.
- `pam_vaultd.so`, which unlocks the store with the login password.
- System mode. `vaultd-system on USER`, run as root, has a core that
  runs as a system user keep that user's store, out of reach of the
  user's programs. `vaultd-system off USER` moves the store back.
- SSH keys. The core holds Ed25519 keys and works as an SSH agent. It
  signs for the programs you allow and gives the key to none.
- `vaultctl ssh generate` to make a key in the store, and `vaultctl ssh
  add` to hand over an existing key.
- `git-credential-vaultd`, which keeps git's passwords for HTTPS remotes
  in the store. Set it up with `git config --global credential.helper
  vaultd`.
- `vaultctl run`, which starts a command with secrets in its
  environment.
- `vault-session --kwallet`, which answers programs that talk to KWallet
  directly.
- Package detection on openSUSE. vaultd identifies programs installed
  from packages through rpm's `ndb` database.
- Store format 1 and backup format 1.
