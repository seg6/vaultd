# Making a release

1. Everything in section 2 of [plan.md](plan.md) that the release claims
   is ticked, and `cargo fmt --all --check`, `cargo clippy --workspace
   --all-targets -- -D warnings`, `cargo test --workspace` and `cargo deny
   check` are clean on the commit.
2. If the store or backup format changed: the format number went up, there
   is a step from the one before and a fixture store of the new format in
   `crates/vaultd/tests/fixtures` (the test
   `every_format_ever_written_still_opens_with_everything_in_it` fails
   without one).
3. Set the version in `Cargo.toml`, in `dist/arch/PKGBUILD`,
   `dist/fedora/vaultd.spec` and `dist/debian/changelog`, and the dates in
   `man/`. Move what is under "Unreleased" in `CHANGELOG.md` under the
   version and its date. Commit.
4. Tag the commit with a signed tag, and push both:

   ```sh
   git tag -s v0.2.0 -m "vaultd 0.2.0"
   git push origin main v0.2.0
   ```

5. Put the checksum of the tag's archive into `dist/arch/PKGBUILD`
   (`sha256sums`), and build each package on the distribution it is for.
   A package built on a newer distribution does not start on an older one.
6. On a machine that has the package installed, `vaultctl doctor` reports
   no problem, and a store made by the release before opens.

A release is checked by its tag: `git tag -v v0.2.0`.

## Fuzzing

`fuzz/` is a workspace of its own with seven targets: `wire` (every
message of both protocols), `frames` (bytes off a socket), `server`
(requests against a running core), `backup` (a backup file), `bus` (what
the front end takes apart of a bus message), `exchange` (the key exchange
a bus client opens with) and `pam` (the module's arguments and
passwords). They need a nightly toolchain. With `cargo-fuzz`:

```sh
cd fuzz
cargo run --bin seeds                 # a starting corpus for wire and server
cargo +nightly fuzz run server -- -max_total_time=86400
```

Without it, the targets are ordinary binaries once built with the
sanitizer's flags:

```sh
cd fuzz
RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module \
  -Cllvm-args=-sanitizer-coverage-level=4 \
  -Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
  -Cllvm-args=-sanitizer-coverage-pc-table \
  -Cllvm-args=-sanitizer-coverage-trace-compares \
  -Cdebug-assertions -Zsanitizer=address" \
  cargo +nightly build --release --target x86_64-unknown-linux-gnu --bins
./target/x86_64-unknown-linux-gnu/release/server -max_total_time=86400 \
  -artifact_prefix=artifacts/server/ corpus/server
```

A crash or a hang leaves the input that caused it under `artifacts/`. A
run before a release is 24 hours for each target on the commit that is
released, or since the last change to what the target covers.
