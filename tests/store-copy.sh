#!/bin/sh
# Exercise only the file operations. Never invoke service or user management.
set -eu
export me=store-copy
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
sed -n '/^die() {/,/^}/p; /^sums() {/,/^need_root() {/ { /^need_root() {/!p; }' \
    "$(dirname "$0")/../dist/vaultd-system" > "$root/functions"
# shellcheck source=/dev/null
. "$root/functions"
run_here() { "$@"; }
copy() { copy_store run_here run_here "$root/source" "$root/dest"; }
refuse() {
    if ( "$@" ) 2>/dev/null; then
        echo "accepted unexpected case: $*" >&2
        exit 1
    fi
}
mkdir "$root/source" "$root/dest"
echo hello > "$root/source/store.db"
echo extra > "$root/source/store.db-wal"
mkdir "$root/source/unexpected"
refuse copy
rmdir "$root/source/unexpected"
ln -s missing "$root/source/link"
refuse copy
unlink "$root/source/link"
mkfifo "$root/source/pipe"
refuse copy
unlink "$root/source/pipe"
touch "$root/source/.hidden"
refuse copy
unlink "$root/source/.hidden"
echo existing > "$root/dest/store.db-wal"
refuse copy
[ "$(cat "$root/dest/store.db-wal")" = existing ]
unlink "$root/dest/store.db-wal"
copy
cmp "$root/source/store.db" "$root/dest/store.db"
cmp "$root/source/store.db-wal" "$root/dest/store.db-wal"
touch "$root/source/new"
refuse remove_copied_files run_here "$root/source"
[ -f "$root/source/new" ] && [ -f "$root/source/store.db" ]
unlink "$root/source/new"
remove_copied_files run_here "$root/source"
rmdir "$root/source"
