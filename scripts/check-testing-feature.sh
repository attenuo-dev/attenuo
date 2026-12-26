#!/usr/bin/env bash
# No shipped program is built with the cargo feature `testing` of any of our crates: it has the
# hooks of the tests, among them the one that takes away the bounds of the waits for the
# checkpoint signer and for the audit writer.
#
#   scripts/check-testing-feature.sh
#
# It reads the `cargo build` commands that name attenuo-server in the release workflow and in the
# Dockerfile, and asks cargo which features a build with their packages and features has. Nothing
# is compiled.
set -euo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail() { echo "error: $*" >&2; exit 1; }

# The crates of a build of ours that have the feature.
with_testing() {
  cargo tree --locked --prefix none -e normal,build --target all --format '{p} [{f}]' "$@" |
    grep -E '^attenuo[a-z-]* .*[[,]testing[],]' | sort -u || true
}

for file in .github/workflows/release.yml Dockerfile; do
  # One command a line, its continuation lines joined.
  commands="$(sed -e ':a' -e '/\\$/N; s/\\\n//; ta' "$file" |
    grep -oE 'cargo build [^&|;]*-p attenuo-server[^&|;]*' || true)"
  [ -n "$commands" ] || fail "$file has no cargo build of attenuo-server"
  while IFS= read -r command; do
    # What decides the features: the packages and the feature flags.
    read -ra args <<<"$(grep -oE '(-p|--package|-F|--features)[ =][^ ]+|--all-features|--workspace' \
      <<<"$command" | tr '\n' ' ')"
    found="$(with_testing "${args[@]}")"
    [ -z "$found" ] || fail "$file builds with the feature testing: $command
$found"
    echo "ok   $file: ${args[*]}"
  done <<<"$commands"
done

# So that the search above is known to find it.
[ -n "$(with_testing -p attenuo-server --features testing)" ] ||
  fail "the feature testing is not found in a build that has it"
echo "ok   a build with the feature is told from one without"
