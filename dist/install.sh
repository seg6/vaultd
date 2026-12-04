#!/bin/sh
# Installs what `dist/cargo.sh build --release` made, and the files that
# go with it. The packages in dist/ call this; by hand it is, as root:
#
#     dist/install.sh &&
#         setcap 'cap_ipc_lock=ep cap_setuid,cap_setgid=ei' /usr/bin/vaultd
#
# The first half of what setcap is given makes the kernel start the core
# closed to other programs of the same user. The second half gives no
# user anything: it lets the system's unit hand the core the two
# capabilities it starts with when the system keeps a user's store.
#
# DESTDIR  where the system's root is, when it is not /
# PREFIX   /usr unless said otherwise
# PAMDIR   where PAM modules go: $PREFIX/lib/security unless said
#          otherwise (lib64 on Fedora, lib/<architecture> on Debian)
set -eu

cd "$(dirname "$0")/.."
out=${CARGO_TARGET_DIR:-target}/release
dest=${DESTDIR:-}
prefix=${PREFIX:-/usr}
pamdir=${PAMDIR:-$prefix/lib/security}
share=$dest$prefix/share

install -Dm755 -t "$dest$prefix/bin" \
    "$out/vaultd" "$out/vaultctl" "$out/vault-session" "$out/vault-prompt" \
    "$out/git-credential-vaultd" \
    dist/vaultd-system
install -Dm755 "$out/libpam_vaultd.so" "$dest$pamdir/pam_vaultd.so"

install -Dm644 -t "$dest$prefix/lib/systemd/user" \
    dist/systemd/vaultd.socket dist/systemd/vaultd.service dist/systemd/vault-session.service
# For root to enable for a user, with `vaultd-system on`.
install -Dm644 -t "$dest$prefix/lib/systemd/system" \
    dist/systemd/vaultd@.socket dist/systemd/vaultd@.service
install -Dm644 -t "$share/dbus-1/services" \
    dist/dbus/org.freedesktop.impl.portal.desktop.vaultd.service
install -Dm644 -t "$share/xdg-desktop-portal/portals" dist/portal/vaultd.portal

# Files someone copies from, each to a place of their own. The bus's file
# for org.freedesktop.secrets is one of them: another keyring may have
# installed a file of that name for the whole system, and the copy in a
# user's own directory is the one the bus goes by. The files for KWallet's
# names are three more, with the line that has the front end answer to
# them: a desktop with KWallet's own daemon keeps it unless its user says
# otherwise.
install -Dm644 -t "$share/vaultd" \
    dist/dbus/org.freedesktop.secrets.service \
    dist/dbus/org.kde.kwalletd6.service \
    dist/dbus/org.kde.kwalletd5.service \
    dist/systemd/vault-session-kwallet.conf \
    dist/portal/vaultd-portals.conf \
    dist/pam/vaultd.example

install -Dm644 -t "$share/man/man1" \
    man/vaultd.1 man/vaultctl.1 man/vault-session.1 man/vault-prompt.1 \
    man/git-credential-vaultd.1
install -Dm644 -t "$share/man/man8" man/pam_vaultd.8 man/vaultd-system.8

install -d "$share/bash-completion/completions" "$share/zsh/site-functions" \
    "$share/fish/vendor_completions.d"
"$out/vaultctl" completions bash > "$share/bash-completion/completions/vaultctl"
"$out/vaultctl" completions zsh > "$share/zsh/site-functions/_vaultctl"
"$out/vaultctl" completions fish > "$share/fish/vendor_completions.d/vaultctl.fish"

install -Dm644 -t "$share/doc/vaultd" README.md CHANGELOG.md \
    docs/guide.md docs/switching.md docs/backup.md docs/compat.md docs/design.md
