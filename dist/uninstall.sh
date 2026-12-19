#!/bin/sh
# Takes away what dist/install.sh put in place, for an install from source.
# A package removes its own files; use the package manager for that. As
# root, with the same PREFIX and PAMDIR the install was given:
#
#     dist/uninstall.sh
#
# Stores are left alone: each user's in ~/.local/share/vaultd, and the
# ones the system keeps in /var/lib/vaultd. So are the files a user copied
# into their home directory to switch to vaultd, which docs/switching.md
# says how to undo. Before this, each user who runs vaultd turns it off:
#
#     systemctl --user disable --now vault-session.service vaultd.socket vaultd.service
#
# and root turns system mode off for every user it is on for:
#
#     vaultd-system off USER
#
# Keep the list below in step with dist/install.sh.
#
# DESTDIR, PREFIX, PAMDIR  as for dist/install.sh
set -eu

dest=${DESTDIR:-}
prefix=${PREFIX:-/usr}
pamdir=${PAMDIR:-$prefix/lib/security}
share=$dest$prefix/share

# A store the system keeps needs the system's units and vaultd-system to be
# let go of, so they stay until system mode is off.
if [ -z "$dest" ] && [ -d /var/lib/vaultd ] &&
    [ -n "$(find /var/lib/vaultd -mindepth 1 -maxdepth 1 -type d 2> /dev/null)" ]; then
    echo "uninstall.sh: system mode is on for a user. Turn it off first:" >&2
    for store in /var/lib/vaultd/*/; do
        uid=$(basename "$store")
        user=$(getent passwd "$uid" | cut -d: -f1)
        echo "uninstall.sh:     vaultd-system off ${user:-$uid}" >&2
    done
    exit 1
fi

for name in vaultd vaultctl vault-session vault-prompt vault-desktop vault-token vault-polkit-agent git-credential-vaultd docker-credential-vaultd vaultd-system; do
    rm -f "$dest$prefix/bin/$name"
done
rm -f "$dest$pamdir/pam_vaultd.so"
rm -f "$share/applications/vault-desktop.desktop"
rm -f "$share/icons/hicolor/scalable/apps/vault-desktop.svg"
rm -f "$dest$prefix/lib/udev/rules.d/70-vaultd-keys.rules"

for unit in vaultd.socket vaultd.service vault-session.service vault-polkit-agent.service; do
    rm -f "$dest$prefix/lib/systemd/user/$unit"
done
for unit in vaultd@.socket vaultd@.service; do
    rm -f "$dest$prefix/lib/systemd/system/$unit"
done
rm -f "$share/dbus-1/services/org.freedesktop.impl.portal.desktop.vaultd.service"
rm -f "$share/xdg-desktop-portal/portals/vaultd.portal"

rm -rf "$share/vaultd" "$share/doc/vaultd"

for page in vaultd vaultctl vault-session vault-prompt vault-desktop vault-token vault-polkit-agent git-credential-vaultd docker-credential-vaultd; do
    rm -f "$share/man/man1/$page.1"
done
rm -f "$share/man/man8/pam_vaultd.8" "$share/man/man8/vaultd-system.8"

rm -f "$share/bash-completion/completions/vaultctl" \
    "$share/zsh/site-functions/_vaultctl" \
    "$share/fish/vendor_completions.d/vaultctl.fish"

[ -z "$dest" ] || exit 0
if command -v systemctl > /dev/null 2>&1; then
    systemctl daemon-reload 2> /dev/null || true
fi
if pgrep -x 'vaultd|vault-session' > /dev/null 2>&1; then
    echo "uninstall.sh: vaultd still runs for a user. It stops at their next logout, or:"
    echo "uninstall.sh:     systemctl --user disable --now vault-session.service vaultd.socket vaultd.service"
fi
