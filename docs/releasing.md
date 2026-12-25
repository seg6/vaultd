# Making a release

This page is for whoever cuts a vaultd release. It lists the steps in
order and explains how to run the fuzz targets before a release.

## Checklist

1. Run the checks on a clean checkout of the commit you will tag.

   ```sh
   sh dist/check-rust.sh
   cargo test --workspace
   cargo deny --all-features --locked check
   cargo deny --manifest-path fuzz/Cargo.toml --all-features --locked --config deny.toml check
   sh dist/check-release.sh
   sh tests/store-copy.sh
   sh tests/switch-recovery.sh
   ```

2. If the store or backup format changed, make sure that the format
   number went up and that there is an upgrade step from the previous
   format. `crates/vaultd/tests/fixtures` also needs a store of the new
   format, or the test
   `every_format_ever_written_still_opens_with_everything_in_it` fails.
3. Set the version in `Cargo.toml`, the three Arch recipes,
   `dist/fedora/vaultd.spec` and `dist/debian/changelog`, and update the
   dates in `man/`. In `CHANGELOG.md`, move the entries under
   "Unreleased" to a heading with the version and date. Refresh both
   Cargo lockfiles. Run `sh dist/check-release.sh vX.Y.Z` with the intended tag.
   This checks release inputs, archive names and package versions. Commit.
4. Tag the tip of `main` and push the branch and signed tag together.
   Leave `main` at that commit until the release workflow starts.

   ```sh
   git tag -s v0.2.0 -m "vaultd 0.2.0"
   git push --atomic origin main v0.2.0
   ```

5. The tag waits for the `main` CI run on that commit. If CI passes,
   the tag workflow starts `release.yml` on `main` so later releases can
   reuse the build caches. Packaging checks that the tag still points to
   the tested commit. Publication checks the tag again.

   To retry after a transient failure, rerun the failed jobs. If the code
   needs a fix, make a new release. Leave published tags in place.

   For a rehearsal, run `gh workflow run release.yml --ref main` without
   a tag. It builds Debian, Ubuntu, Fedora and Arch packages and uploads
   them as workflow artifacts. Only a tagged run can publish a release.
6. Verify that the published Arch recipe pins the digest of the published
   source tarball. The workflow fills in the digest after archiving the
   commit. For a build from the template, supply `VAULTD_SOURCE_SHA256`
   from the verified release checksums.
7. On a machine with the package installed, check that `vaultctl doctor`
   reports no problem and that a store made by the previous release
   opens.

Anyone can then verify the release by its tag:

```sh
git tag -v v0.2.0
```

## The AUR

`dist/arch/aur/` is what goes into the AUR's `vaultd-git` repository.
That package builds the newest commit on `main`, so it needs no change
for a release, only when its dependencies or build steps change. The
repository on GitHub has to be public for it to fetch.

An AUR repository holds files and no links, so copy the install file in
place of the link and make `.SRCINFO` again:

```sh
git clone ssh://aur@aur.archlinux.org/vaultd-git.git
cp dist/arch/aur/PKGBUILD vaultd-git/
cp dist/arch/vaultd.install vaultd-git/
cd vaultd-git && makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD vaultd.install .SRCINFO && git commit -m "Update" && git push
```

A package for the release itself, `vaultd`, can go up the same way from
`dist/arch/PKGBUILD` once its `sha256sums` holds the tag's checksum.

## Fuzzing

Before a release, run each target for 24 hours on the commit being
released. You can skip a target whose code has not changed since its
last full run.

The targets live in `fuzz/`, a separate workspace, and need a nightly
toolchain. Each one feeds a different input to vaultd:

| Target | Input |
|---|---|
| `wire` | every message of both protocols |
| `roundtrip` | generated personal edits and secret replies, checked field by field |
| `frames` | bytes off a socket |
| `server` | requests against a running core |
| `backup` | a backup file |
| `bus` | the parts of a bus message the front end parses |
| `exchange` | the key exchange a bus client opens with |
| `pam` | the PAM module's arguments and passwords |
| `agent` | a message on the SSH agent socket |

With `cargo-fuzz` installed, make a starting corpus and run a target:

```sh
cd fuzz
cargo run --locked --bin seeds
cargo +nightly fuzz run server -- -max_total_time=86400
```

Without `cargo-fuzz`, build the targets as ordinary binaries with the
sanitizer flags and run them directly:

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

Either way, a crash or a hang leaves its input under `artifacts/`.
