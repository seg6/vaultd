#!/bin/sh
# Makes an rpm database in the ndb format, the one openSUSE uses, from
# the packages whose specs are next to this script, with rpm's own tools:
#
#     make-ndb.sh DIR
#
# leaves Packages.db and Index.db in DIR. The copies in ndb/ were made
# this way with rpm 6.0.1, and the tests run this again where rpm is
# installed. Nothing is installed anywhere: the packages are only entered
# in the database.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
dest=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

db() {
    rpm --dbpath "$work/db" --define '_db_backend ndb' "$@"
}

rpmdb --dbpath "$work/db" --define '_db_backend ndb' --initdb

# rpmbuild looks into a database too, and is given this one so that it
# does not complain where the system has none.
for spec in vaultd-fixture other-fixture long-fixture many-fixture gone-fixture; do
    rpmbuild -bb --quiet \
        --define "_topdir $work/build" \
        --define "_rpmdir $work/rpms" \
        --define "_dbpath $work/db" \
        --define '_db_backend ndb' \
        "$here/$spec.spec"
done

# One at a time, so that each is a change of its own to the index, and
# one taken out again, which leaves its places in the index marked as
# used and empty.
for spec in vaultd-fixture gone-fixture other-fixture long-fixture many-fixture; do
    db -i --justdb --nodeps --noscripts --nosignature "$work/rpms/noarch/$spec-1.2-3.noarch.rpm"
done
db -e --justdb --nodeps --noscripts gone-fixture

mkdir -p "$dest"
cp "$work/db/Packages.db" "$work/db/Index.db" "$dest/"
