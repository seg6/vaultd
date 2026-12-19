#!/bin/sh
# Check the worktree on branch builds and require a final version on tags.
set -eu
cd "$(dirname "$0")/.."
fail() { echo "release check: $*" >&2; exit 1; }
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-dev\.[0-9]+)?$' ||
    fail "unexpected version $version"
distro=$(printf '%s' "$version" | sed 's/-dev\./~dev./')
arch=$(printf '%s' "$version" | sed 's/-dev\./dev/')
for recipe in dist/arch/PKGBUILD dist/arch/aur/PKGBUILD dist/arch/git/PKGBUILD; do
    grep -Fxq "pkgver=$arch" "$recipe" || fail "expected $arch in $recipe"
done
grep -Fxq "_version=$version" dist/arch/PKGBUILD || fail "Arch archive version"
grep -q '^sha256sums=.*VAULTD_SOURCE_SHA256:?' dist/arch/PKGBUILD || fail "unverified Arch archive"
spec=dist/fedora/vaultd.spec
grep -Fxq "%global upstream_version $version" "$spec" || fail "Fedora archive version"
[ "$(awk '/^Version:/{print $2}' "$spec")" = "$distro" ] || fail "Fedora version"
[ "$(head -1 dist/debian/changelog | cut -d' ' -f2)" = "($distro-1)" ] || fail "Debian version"
for lock in Cargo.lock fuzz/Cargo.lock; do
    awk -v expected="\"$version\"" '
        $0 == "name = \"vaultd\"" { getline; if ($3 == expected) ok=1 }
        END { exit !ok }
    ' "$lock" || fail "$lock does not contain vaultd $version"
done
for file in dist/vault-desktop.desktop crates/vaultd/tests/fixtures/format-3/store.db crates/vaultd/tests/fixtures/format-3/service.key crates/vaultd/tests/fixtures/format-3/recovery-code crates/vault-desktop/assets/icons.svg crates/vault-desktop/assets/vault-desktop.png crates/vault-desktop/assets/vault-desktop.svg; do
    test -s "$file" || fail "missing $file"
done
if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate dist/vault-desktop.desktop
fi
if [ "$#" -gt 0 ]; then
    [ "$1" = "v$version" ] || fail "expected tag v$version"
    case "$version" in *-*) fail "cannot release a development snapshot" ;; esac
    grep -Fq "## $version - " CHANGELOG.md || fail "missing release notes"
    if head -1 dist/debian/changelog | grep -q UNRELEASED; then fail "Debian entry is unreleased"; fi
fi
