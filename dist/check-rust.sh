#!/bin/sh
# Check the application separately so test assertions can still use unwrap.
set -eu
cd "$(dirname "$0")/.."

cargo fmt --all --check
cargo clippy --workspace --locked --lib --bins -- -D warnings \
    -D clippy::unwrap_used -D clippy::unwrap_in_result \
    -D clippy::panic -D clippy::panic_in_result_fn -D clippy::unreachable \
    -D clippy::dbg_macro -D clippy::todo -D clippy::unimplemented \
    -D clippy::mem_forget -D clippy::redundant_clone -D clippy::fallible_impl_from
cargo clippy --workspace --locked --all-targets -- -D warnings

cd fuzz
cargo fmt --all --check
RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- -D warnings
