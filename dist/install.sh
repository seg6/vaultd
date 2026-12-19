#!/bin/sh
# Installs what `dist/cargo.sh build --release` made, and the files that
# go with it. The packages in dist/ call this; by hand it is, as root:
#
#     dist/install.sh
#
# Without DESTDIR it also gives the core its file capability, which a
# package's install hook does otherwise:
#
#     setcap 'cap_ipc_lock=ep cap_setuid,cap_setgid=ei' /usr/bin/vaultd
#
# The first half of that makes the kernel start the core closed to other
# programs of the same user. The second half gives no user anything: it
# lets the system's unit hand the core the two capabilities it starts with
# when the system keeps a user's store. dist/uninstall.sh takes away what
# this puts in place.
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
    "$out/vaultd" "$out/vaultctl" "$out/vault-session" "$out/vault-prompt" "$out/vault-desktop" "$out/vault-token" \
    "$out/vault-polkit-agent" "$out/git-credential-vaultd" "$out/docker-credential-vaultd" \
    dist/vaultd-system
install -Dm755 "$out/libpam_vaultd.so" "$dest$pamdir/pam_vaultd.so"
install -Dm644 -t "$share/applications" dist/vault-desktop.desktop
install -Dm644 -t "$share/icons/hicolor/scalable/apps" crates/vault-desktop/assets/vault-desktop.svg

install -Dm644 -t "$dest$prefix/lib/systemd/user" \
    dist/systemd/vaultd.socket dist/systemd/vaultd.service dist/systemd/vault-session.service \
    dist/systemd/vault-polkit-agent.service
# For root to enable for a user, with `vaultd-system on`.
install -Dm644 -t "$dest$prefix/lib/systemd/system" \
    dist/systemd/vaultd@.socket dist/systemd/vaultd@.service
install -Dm644 -t "$dest$prefix/lib/udev/rules.d" dist/udev/70-vaultd-keys.rules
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
    man/vaultd.1 man/vaultctl.1 man/vault-session.1 man/vault-prompt.1 man/vault-desktop.1 man/vault-token.1 \
    man/vault-polkit-agent.1 man/git-credential-vaultd.1 man/docker-credential-vaultd.1
install -Dm644 -t "$share/man/man8" man/pam_vaultd.8 man/vaultd-system.8

install -d "$share/bash-completion/completions" "$share/zsh/site-functions" \
    "$share/fish/vendor_completions.d"
"$out/vaultctl" completions bash > "$share/bash-completion/completions/vaultctl"
"$out/vaultctl" completions zsh > "$share/zsh/site-functions/_vaultctl"
"$out/vaultctl" completions fish > "$share/fish/vendor_completions.d/vaultctl.fish"

install -Dm644 -t "$share/doc/vaultd" README.md CHANGELOG.md \
    docs/guide.md docs/switching.md docs/security.md docs/backup.md docs/compat.md \
    docs/design.md docs/stability.md docs/application-experience.md

# Into a package, whose install hook does the rest.
[ -z "$dest" ] || exit 0

if ! setcap 'cap_ipc_lock=ep cap_setuid,cap_setgid=ei' "$prefix/bin/vaultd"; then
    echo "install.sh: could not set the file capability on $prefix/bin/vaultd;" >&2
    echo "install.sh: the core will not start from its unit until it is set" >&2
fi
# What runs keeps running the old programs until it is restarted.
if pgrep -x 'vaultd|vault-session' > /dev/null 2>&1; then
    echo "install.sh: the running vaultd is the old version until it is restarted."
    echo "install.sh: each user who runs it, at a convenient time (this locks the store):"
    echo "install.sh:     systemctl --user restart vaultd.service vault-session.service"
    echo "install.sh: in system mode: systemctl restart 'vaultd@*.service'"
fi
