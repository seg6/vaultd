# The release profile strips the binaries, so there is nothing to make a
# debuginfo package from.
%global debug_package %{nil}

Name:           vaultd
Version:        0.5.0
%global upstream_version 0.5.0
Release:        1%{?dist}
Summary:        A secret store for the desktop that knows which program is asking
License:        MIT
URL:            https://github.com/seg6/vaultd
Source0:        %{url}/releases/download/v%{upstream_version}/%{name}-%{upstream_version}.tar.gz

# Built with cargo as it is and the crates named in Cargo.lock, which
# takes a build with network access or a vendored copy of them.
BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  gcc
BuildRequires:  pam-devel
BuildRequires:  libfido2-devel
BuildRequires:  pkgconfig(libudev)
BuildRequires:  pkgconfig(xkbcommon)
BuildRequires:  systemd-rpm-macros
Requires:       dbus
# For vaultd-system.
Requires:       procps-ng
Requires:       shadow-utils
Requires:       util-linux
Requires:       pam
Recommends:     xdg-desktop-portal

%description
vaultd keeps passwords and tokens for the programs of a desktop session.
It serves the freedesktop.org Secret Service, so existing programs use it
unmodified, and unlike the keyrings before it it looks at which program is
asking: a program reads what it stored itself, and for anything else the
user is asked.

A touch of a FIDO2 security key can answer in place of the password, and
vault-polkit-agent asks for polkit with the same prompt.

%prep
%autosetup -n %{name}-%{upstream_version}

# dist/cargo.sh keeps the directories of the machine this is built on out
# of the binaries.
%build
export CARGO_TARGET_DIR=target
dist/cargo.sh build --locked --release

%install
DESTDIR=%{buildroot} PAMDIR=%{_libdir}/security CARGO_TARGET_DIR=target dist/install.sh
# %%doc and %%license put these where Fedora has them.
rm -r %{buildroot}%{_datadir}/doc/vaultd

%check
export CARGO_TARGET_DIR=target
# The tests of the core and the protocol. The others want a message bus,
# a PAM stack and a display of their own.
dist/cargo.sh test --locked --release -p vaultd-proto -p vaultd --lib

# On an upgrade, what runs keeps running the old programs until it is
# restarted. Restarting locks the store, so it is left to each user.
%post
if [ "$1" -gt 1 ] && pgrep -x 'vaultd|vault-session' >/dev/null 2>&1; then
    cat <<'MSG'
vaultd: the running vaultd is the old version until it is restarted.
vaultd: each user who runs it, at a convenient time (this locks the store):
vaultd:     systemctl --user restart vaultd.service vault-session.service
vaultd: in system mode, as root: systemctl restart 'vaultd@*.service'
MSG
fi

%preun
# The package cannot put back what `vaultctl setup` changed for a user:
# that is in the user's own files and units, and vaultctl is what knows.
if [ "$1" -eq 0 ]; then
    cat <<'MSG'
vaultd: each user who switched with `vaultctl setup` should run
vaultd:     vaultctl setup --undo
vaultd: before the package is gone. It unmasks the keyring from before and
vaultd: puts back the files setup replaced. Stores stay in
vaultd: ~/.local/share/vaultd; `vaultctl export` takes the items out first.
MSG
fi

%files
%license LICENSE
%doc README.md CHANGELOG.md docs/guide.md docs/switching.md docs/security.md docs/backup.md docs/compat.md docs/design.md docs/stability.md docs/application-experience.md
# The capability is what makes the kernel start the core closed to other
# programs of the same user. Its second half gives no user anything: it
# lets the system's unit hand the core the two capabilities it starts
# with (vaultd-system).
%caps(cap_ipc_lock=ep cap_setuid,cap_setgid=ei) %{_bindir}/vaultd
%{_bindir}/vaultd-system
%{_unitdir}/vaultd@.socket
%{_unitdir}/vaultd@.service
%{_bindir}/vaultctl
%{_bindir}/vault-session
%{_bindir}/vault-prompt
%{_bindir}/vault-desktop
%{_datadir}/applications/vault-desktop.desktop
%{_datadir}/icons/hicolor/scalable/apps/vault-desktop.svg
%{_bindir}/vault-token
%{_bindir}/vault-polkit-agent
%{_udevrulesdir}/70-vaultd-keys.rules
%{_bindir}/git-credential-vaultd
%{_bindir}/docker-credential-vaultd
%{_libdir}/security/pam_vaultd.so
%{_userunitdir}/vaultd.socket
%{_userunitdir}/vaultd.service
%{_userunitdir}/vault-session.service
%{_userunitdir}/vault-polkit-agent.service
%{_datadir}/dbus-1/services/org.freedesktop.impl.portal.desktop.vaultd.service
%{_datadir}/xdg-desktop-portal/portals/vaultd.portal
%{_datadir}/vaultd/
%{_mandir}/man1/vaultd.1*
%{_mandir}/man1/vaultctl.1*
%{_mandir}/man1/vault-session.1*
%{_mandir}/man1/vault-prompt.1*
%{_mandir}/man1/vault-desktop.1*
%{_mandir}/man1/vault-token.1*
%{_mandir}/man1/vault-polkit-agent.1*
%{_mandir}/man1/git-credential-vaultd.1*
%{_mandir}/man1/docker-credential-vaultd.1*
%{_mandir}/man8/pam_vaultd.8*
%{_mandir}/man8/vaultd-system.8*
%{_datadir}/bash-completion/completions/vaultctl
%{_datadir}/zsh/site-functions/_vaultctl
%{_datadir}/fish/vendor_completions.d/vaultctl.fish

%changelog
* Fri Dec 25 2026 seg6 <hi@seg6.space> - 0.5.0-1
- Security key selection for PAM, polkit and Vault Desktop.

* Sun Dec 20 2026 seg6 <hi@seg6.space> - 0.4.0-1
- Vault Desktop, application ownership, store format 3 and protocol 8.

* Fri Dec 11 2026 seg6 <hi@seg6.space> - 0.3.0-1
- Store format 2: an item is its last writer's. Polkit prompt, audit
  and setup fixes, vaultctl recovery rotate.

* Fri Dec 11 2026 seg6 <hi@seg6.space> - 0.2.0-1
- Security keys, and vault-polkit-agent.

* Fri Dec 04 2026 seg6 <hi@seg6.space> - 0.1.0-1
- First package.
