#!/usr/bin/env bash
# What a build has of `[issuer.pkcs11]` (ADR-0041), which loads a vendor's library into the
# server:
#
#   1. without the cargo feature `pkcs11`, nothing: no crate that can load a library is in the
#      dependency tree of the server, the CLI or the workspace, tests included;
#   2. with it, on a target that cannot do it, a build that stops with a sentence that says why:
#      a static build (as the release binaries are), and a platform other than Linux.
#
#   scripts/check-pkcs11-build.sh
#
# Part 2 compiles one file that has no dependency. The targets need their standard library
# (`rustup target add x86_64-unknown-linux-musl x86_64-apple-darwin`); one that is not
# installed is skipped with a line that says so, or fails with ATTENUO_REQUIRE_TARGETS=1.
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail() { echo "error: $*" >&2; exit 1; }
CRATES='^(cryptoki|cryptoki-sys|libloading) '

names() { cargo tree --locked --prefix none --format '{p}' --target all "$@"; }

for package in "-p attenuo-server" "-p attenuo-cli" "--workspace"; do
  # The words of $package are arguments of their own.
  # shellcheck disable=SC2086
  tree="$(names $package)"
  if grep -E "$CRATES" <<<"$tree"; then
    fail "a default build ($package) has the crates above, which belong to the feature pkcs11"
  fi
done
echo "ok   a default build has neither cryptoki nor libloading"
# So that the search above is known to find them.
tree="$(names -p attenuo-server --features pkcs11)"
for crate in cryptoki libloading; do
  grep -qE "^$crate " <<<"$tree" || fail "$crate is not in the build with the feature either"
done
echo "ok   a build with the feature pkcs11 has both"

OUT="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-pkcs11-build.XXXXXX")"
trap 'rm -rf "$OUT"' EXIT
compile() {
  rustc --edition 2021 --crate-name platform --crate-type lib --emit metadata --out-dir "$OUT" \
    "$@" crates/attenuo-server/src/external_signer/pkcs11/platform.rs 2>&1
}
refused() { # what, a part of the message, rustc's arguments
  local what="$1" why="$2" out
  shift 2
  if out="$(compile "$@")"; then fail "$what builds with the feature pkcs11"; fi
  if grep -q "can't find crate for" <<<"$out"; then
    [ "${ATTENUO_REQUIRE_TARGETS:-}" != 1 ] || fail "$what: the target is not installed"
    echo "skip $what: the target is not installed (rustup target add)"
    return
  fi
  grep -q "$why" <<<"$out" || fail "$what is refused for another reason: $out"
  echo "ok   $what is refused: $why"
}
compile --target x86_64-unknown-linux-gnu >/dev/null || fail "a glibc build does not compile"
refused "a static glibc build" "cannot be built statically" \
  --target x86_64-unknown-linux-gnu -C target-feature=+crt-static
refused "a musl build" "cannot be built statically" --target x86_64-unknown-linux-musl
refused "a macOS build" "is for Linux only" --target x86_64-apple-darwin
