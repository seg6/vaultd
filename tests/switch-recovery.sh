#!/bin/sh
# Exercise the real staging, journal, publication and retirement paths.
# All paths below are disposable and no system services or accounts are used.
set -eu
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
sed '/^case ${1:-} in/,$d' "$(dirname "$0")/../dist/vaultd-system" > "$root/functions"
# shellcheck source=/dev/null
. "$root/functions"
state=$root/state
run=$root/run
bindir=$root/bin
uid=$(id -u)
service_user=$(id -un)
user=$service_user
export unit=fake
kept=$state/$uid
own=$root/home/store
pending=$state/$uid.switch
mkdir -p "$state" "$run" "$bindir" "$own"
printf 'data\n' > "$own/store.db"
printf 'identity\n' > "$own/service.key"
printf '#!/bin/sh\ntest -f "%s/healthy" || exit 1\necho "Vault  locked"\n' "$root" > "$bindir/vaultctl"
chmod +x "$bindir/vaultctl"

need_root() { :; }
account() { :; }
make_core_user() { :; }
remove_core_user() { :; }
as_owner() { "$@"; }
as_core() { "$@"; }
owner_manager() { :; }
pgrep() { return 1; }
systemctl() { [ ! -f "$root/activation-fails" ]; }
# When binaries are supplied, exercise the logged-out user's probe with a
# real core and a copy of the test store before injecting activation faults.
if [ -n "${VAULTD_TEST_BIN:-}" ]; then
    cp -R "$(dirname "$0")/../crates/vaultd/tests/fixtures/format-3" "$root/probe-store"
    uid=disposable bindir=$VAULTD_TEST_BIN own=$root/probe-store user_health
fi
user_health() { [ -f "$root/healthy" ]; }
# Test accounts need not have primary groups with the same name.
install() {
    case "$2" in
        -m) mkdir -p -- "${8:-$4}" ;;
        *) exit 1 ;;
    esac
}
refuse() {
    if ( set -e; "$@" ) >"$root/log" 2>&1; then
        echo "unexpected success: $*" >&2
        exit 1
    fi
}
touch "$root/activation-fails" "$root/healthy"
refuse on "$user"
test -f "$pending"
cmp "$own/store.db" "$kept/store.db"
unlink "$root/activation-fails"
unlink "$root/healthy"
refuse on "$user"
refuse off "$user"
cmp "$own/service.key" "$kept/service.key"
touch "$root/healthy"
echo unrelated > "$kept/store.db"
refuse on "$user"
test "$(cat "$own/store.db")" = data
cp "$own/store.db" "$kept/store.db"
(on "$user")
test ! -e "$own"
test ! -e "$pending"

unlink "$root/healthy"
refuse off "$user"
cmp "$own/store.db" "$kept.off/store.db"
test -f "$pending"
refuse on "$user"
touch "$root/healthy"
echo changed > "$kept.off/store.db"
refuse off "$user"
test -f "$pending"
cmp "$own/service.key" "$kept.off/service.key"
cp "$own/store.db" "$kept.off/store.db"
unlink "$kept.off/service.key"
(off "$user")
test ! -e "$kept.off"
test ! -e "$pending"
test "$(cat "$own/store.db")" = data
