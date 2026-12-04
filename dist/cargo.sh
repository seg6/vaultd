#!/bin/sh
# Runs cargo for a build that is going to be installed: the paths of the
# machine it is built on are kept out of what it builds. They would be in
# every message that names a source file and say nothing to whoever reads
# one, except where somebody's home directory is.
#
#     dist/cargo.sh build --release --locked
#
# The packages build and test with this. A plain `cargo build` makes the
# same programs with the paths in.
set -eu

cd "$(dirname "$0")/.."
home=${CARGO_HOME:-$HOME/.cargo}
# Where the compiler keeps the standard library's source, if it has it:
# it names those files by where they are on this machine.
sysroot=$("${RUSTC:-rustc}" --print sysroot)
case "$PWD$home$sysroot" in
    *[[:space:]]*)
        # The flags are split at spaces, and a path with one in it cannot
        # be told from two.
        echo "dist/cargo.sh: a path here has a space in it; build paths stay in" >&2
        ;;
    *)
        RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=. --remap-path-prefix=$home=/cargo --remap-path-prefix=$sysroot=/rust"
        export RUSTFLAGS
        ;;
esac
exec cargo "$@"
