#!/bin/sh
# Builds the package of one distribution from a source archive, inside a
# container of that distribution, as the release workflow does:
#
#     git archive --prefix=vaultd-0.1.0/ -o vaultd-0.1.0.tar.gz HEAD
#     docker run --rm -v "$PWD:/w" -w /w debian:trixie \
#         dist/package.sh debian vaultd-0.1.0.tar.gz out
#
# The kinds are debian (Debian 13, with Rust from rustup), ubuntu (Ubuntu
# 26.04, with its cargo-1.97), fedora and arch. It runs as root, installs
# what the build needs, and builds as an ordinary user, since the tests
# expect not to be root. The package lands in OUT.
set -eu

kind=$1
archive=$(realpath "$2")
mkdir -p "$3"
out=$(realpath "$3")
name=$(basename "$archive" .tar.gz)     # vaultd-0.1.0
version=${name#vaultd-}

# Fedora's image has neither runuser nor useradd.
if [ "$kind" = fedora ]; then
    dnf install -y util-linux shadow-utils tar gzip
fi
useradd --create-home build
work=/home/build/work
runuser -u build -- mkdir -p "$work"
as_build() { runuser -u build -- sh -euc "$1"; }

case $kind in
debian | ubuntu)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl debhelper dpkg-dev fakeroot \
        libfido2-dev libpam0g-dev libudev-dev libxkbcommon-dev pkgconf
    if [ "$kind" = ubuntu ]; then
        apt-get install -y --no-install-recommends cargo-1.97 rustc-1.97
        path=/usr/lib/rust-1.97/bin:/usr/bin:/bin
    else
        as_build 'curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs |
            sh -s -- -y --profile minimal'
        path=/home/build/.cargo/bin:/usr/bin:/bin
    fi
    as_build "cd $work && tar xf $archive && cd $name && ln -s dist/debian debian &&
        PATH=$path dpkg-buildpackage -us -uc -b"
    . /etc/os-release
    for deb in "$work"/*.deb; do
        base=$(basename "$deb" .deb)            # vaultd_0.1.0-1_amd64
        cp "$deb" "$out/${base%_*}_${ID}${VERSION_ID}_${base##*_}.deb"
    done
    ;;
fedora)
    dnf install -y rpm-build rpmdevtools dnf-plugins-core
    dnf builddep -y "$(tar xOf "$archive" "$name/dist/fedora/vaultd.spec" >/tmp/vaultd.spec &&
        echo /tmp/vaultd.spec)"
    as_build "rpmdev-setuptree && cp $archive ~/rpmbuild/SOURCES/ &&
        cp /tmp/vaultd.spec ~/rpmbuild/SPECS/ &&
        rpmbuild -ba ~/rpmbuild/SPECS/vaultd.spec"
    cp /home/build/rpmbuild/RPMS/*/vaultd-*.rpm /home/build/rpmbuild/SRPMS/*.rpm "$out/"
    ;;
arch)
    pacman -Syu --noconfirm --needed base-devel rust pam libcap dbus \
        libfido2 systemd-libs libxkbcommon pkgconf procps-ng util-linux
    # The PKGBUILD fetches the tag's archive from GitHub; here it is given.
    tar xOf "$archive" "$name/dist/arch/PKGBUILD" > "$work/PKGBUILD"
    tar xOf "$archive" "$name/dist/arch/vaultd.install" > "$work/vaultd.install"
    cp "$archive" "$work/"
    sed -i "s|^source=.*|source=('$name.tar.gz')|" "$work/PKGBUILD"
    checksum=$(sha256sum "$archive")
    sed -i "s|^sha256sums=.*|sha256sums=('${checksum%% *}')|" "$work/PKGBUILD"
    if [ "$(sed -n 's/^_version=//p' "$work/PKGBUILD")" != "$version" ]; then
        echo "dist/package.sh: dist/arch/PKGBUILD is not at $version" >&2
        exit 1
    fi
    chown -R build: "$work"
    as_build "cd $work && makepkg --nodeps"
    # Not the debug package: the release profile strips the programs.
    cp "$work"/vaultd-[0-9]*.pkg.tar.zst "$out/"
    ;;
*)
    echo "dist/package.sh: no such kind: $kind" >&2
    exit 2
    ;;
esac
ls -l "$out"
