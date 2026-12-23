#!/usr/bin/env bash
# The issuer key in your own HSM (`[issuer.pkcs11]`, ADR-0041), following "Holding the signing
# key in an HSM" in docs/guides/deploying.md.
#
#   PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so PKCS11_TOKEN_LABEL=attenuo \
#   PKCS11_KEY_LABEL=issuer PKCS11_PIN_FILE=/etc/attenuo/hsm-pin scripts/live-pkcs11-smoke.sh
#
# It makes, changes and deletes nothing in the HSM: it logs in as the token's user, finds the
# key and signs with it. Use a key made for tests all the same, since what this server signs
# with the issuer's key would be good for every verifier that trusts it.
#
# It checks, against that HSM:
#   1. a start with `expected_kids = []` finds the module, the token and the key, and is refused
#      with the key's kid in the message. When the start fails for any other reason the script
#      stops there, so a wrong PIN reaches the HSM once and not twice;
#   2. a start with that kid pinned, whose self-test asks for two equal signatures;
#   3. a root token and a child token that openssl verifies under the key;
#   4. an audit checkpoint signed by the HSM, and `GET /admin/audit/verify`;
#   5. a keys reload, which opens new sessions and signs again.
#
# Not part of CI. Skips with exit status 0 when PKCS11_MODULE is not set. Needs curl, python3
# and openssl 3. The PIN is not read here: only the server opens its file. Nothing but what the
# module itself sends leaves the machine.
#
# Environment:
#   PKCS11_MODULE=PATH         the vendor's PKCS#11 module (absolute)
#   PKCS11_TOKEN_LABEL=TEXT    the token's label
#   PKCS11_TOKEN_SERIAL=TEXT   its serial number, when the label is not enough
#   PKCS11_KEY_LABEL=TEXT      the private key's label, and/or
#   PKCS11_KEY_ID=HEX          its CKA_ID
#   PKCS11_PIN_FILE=PATH       the file with the user's PIN (mode 0600)
#   PKCS11_MODULE_SHA256=HEX   the digest you expect (default: the file's own, now)
#   PKCS11_EXPECTED_KID=KID    the kid you expect (default: the one the HSM's key has)
#   PKCS11_TIMEOUT_MS=N        timeout_ms (default 1000)
#   PKCS11_MAX_MESSAGE_BYTES=N max_message_bytes (default: none)
#   ATTENUO_BIN_DIR=DIR        prebuilt attenuo and attenuo-server with the feature `pkcs11`
#                              (default: cargo build)
#   KEEP=1                     keep the temp dir (logs, config)

set -euo pipefail

if [ -z "${PKCS11_MODULE:-}" ]; then
  echo "skip: PKCS11_MODULE is not set (the head of this script lists the settings)"
  exit 0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() { echo "!! $*" >&2; exit 1; }
: "${PKCS11_TOKEN_LABEL:?set it to the label of the token}"
: "${PKCS11_PIN_FILE:?set it to the file that holds the PIN}"
[ -n "${PKCS11_KEY_LABEL:-}${PKCS11_KEY_ID:-}" ] || fail "set PKCS11_KEY_LABEL, PKCS11_KEY_ID or both"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-pkcs11-smoke.XXXXXX")"
chmod 700 "$WORK"
SERVER_PID=""
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

cleanup() {
  local rc=$?
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [ "$rc" -ne 0 ]; then
    echo >&2
    echo "PKCS#11 smoke test failed (exit $rc). Last server log lines:" >&2
    tail -n 15 "$WORK/server.log" 2>/dev/null >&2 || true
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

say() { printf '\n== %s\n' "$*"; }
ok() { printf 'ok   %s\n' "$*"; }
rand() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
jq_py() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }
# A text as a TOML string (a JSON string is one).
toml() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1], ensure_ascii=False))' "$1"; }
# Check a JWS (compact) against a PUBLIC KEY PEM with openssl.
verify_jws() {
  python3 -c 'import base64,sys; t=sys.argv[1]; i,s=t.rsplit(".",1); open(sys.argv[2]+".in","wb").write(i.encode()); open(sys.argv[2]+".sig","wb").write(base64.urlsafe_b64decode(s+"="*(-len(s)%4)))' "$1" "$WORK/jws"
  openssl pkeyutl -verify -pubin -inkey "$2" -rawin -in "$WORK/jws.in" -sigfile "$WORK/jws.sig" >/dev/null
}

if [ -n "${ATTENUO_BIN_DIR:-}" ]; then
  BIN="$ATTENUO_BIN_DIR"
else
  echo "building..." >&2
  cargo build -q --locked -p attenuo-server --features pkcs11
  cargo build -q --locked -p attenuo-cli
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi

DIGEST="${PKCS11_MODULE_SHA256:-$(sha256sum "$PKCS11_MODULE" | cut -d' ' -f1)}"
PORT="$(free_port)"
export ATTENUO_SERVER="http://127.0.0.1:$PORT"
ADMIN_TOKEN="$(rand)"; CODER_SECRET="$(rand)"

write_config() { # expected_kids (a TOML list)
  {
    cat <<EOF
[server]
listen = "127.0.0.1:$PORT"
public_url = "$ATTENUO_SERVER"

[issuer]
issuer = "$ATTENUO_SERVER"

[audit]
sqlite_path = "$WORK/audit.sqlite"
checkpoint_every = 4

[admin]
token = "$ADMIN_TOKEN"

[[agents]]
id = "coder"
secret_sha256 = "$(printf %s "$CODER_SECRET" | sha256sum | cut -d' ' -f1)"

[dev]
allow_root_mint = true

[issuer.pkcs11]
module_path = $(toml "$PKCS11_MODULE")
module_sha256 = $(toml "$DIGEST")
slot_label = $(toml "$PKCS11_TOKEN_LABEL")
pin_path = $(toml "$PKCS11_PIN_FILE")
mechanism = "eddsa"
token_signing = "direct"
expected_kids = $1
timeout_ms = ${PKCS11_TIMEOUT_MS:-1000}
EOF
    [ -z "${PKCS11_TOKEN_SERIAL:-}" ] || echo "slot_serial = $(toml "$PKCS11_TOKEN_SERIAL")"
    [ -z "${PKCS11_KEY_LABEL:-}" ] || echo "key_label = $(toml "$PKCS11_KEY_LABEL")"
    [ -z "${PKCS11_KEY_ID:-}" ] || echo "key_id = $(toml "$PKCS11_KEY_ID")"
    [ -z "${PKCS11_MAX_MESSAGE_BYTES:-}" ] || echo "max_message_bytes = $PKCS11_MAX_MESSAGE_BYTES"
  } > "$WORK/config.toml"
}
admin() { curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$@"; }

say "1. a start with no pins finds the key and names its kid"
echo "module $PKCS11_MODULE, SHA-256 $DIGEST"
write_config '[]'
if "$BIN/attenuo-server" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1; then
  fail "the server started with expected_kids = []"
fi
grep -q "expected_kids is empty" "$WORK/server.log" || fail "the key could not be used (nothing more was tried)"
# shellcheck disable=SC2016 # the backquotes are in the message
KID="$(sed -n -E 's/.* has the kid `([A-Za-z0-9_-]{22})`.*/\1/p' "$WORK/server.log" | head -n1)"
[ -n "$KID" ] || fail "the refusal names no kid"
if [ -n "${PKCS11_EXPECTED_KID:-}" ]; then
  [ "$KID" = "$PKCS11_EXPECTED_KID" ] || fail "the HSM's key has the kid $KID, not $PKCS11_EXPECTED_KID"
  ok "refused, naming the kid you expect: $KID"
else
  ok "refused, naming the kid $KID (compare it with the key's public half, read with the vendor's tool)"
fi

say "2. a start with the kid pinned"
write_config "[\"$KID\"]"
RUST_LOG=info "$BIN/attenuo-server" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 300); do
  if curl -sf "$ATTENUO_SERVER/healthz" >/dev/null 2>&1; then break; fi
  kill -0 "$SERVER_PID" 2>/dev/null || fail "the server ended"
  sleep 0.1
done
curl -sf "$ATTENUO_SERVER/healthz" >/dev/null || fail "the server did not start"
grep -q "held by an HSM; the self-test signature verified" "$WORK/server.log" || fail "no self-test line"
ok "started; the self-test signatures verified"
if grep -q "the token does not say that this attribute" "$WORK/server.log"; then
  echo "note a warning names an attribute of the key: a copy of it may exist"
fi
JWK="$(curl -s "$ATTENUO_SERVER/.well-known/jwks.json")"
[ "$(jq_py '[k["kid"] for k in d["keys"]]' <<<"$JWK")" = "['$KID']" ] || fail "the JWKS does not list exactly $KID"
[ "$(curl -s "$ATTENUO_SERVER/readyz" | jq_py 'd["checks"].get("signer")')" = ok ] || fail "readyz signer"
ok "JWKS: [$KID]; readyz: signer ok"
jq_py 'd["keys"][0]["x"]' <<<"$JWK" \
  | python3 -c 'import base64,sys; x=sys.stdin.read().strip(); sys.stdout.buffer.write(bytes.fromhex("302a300506032b6570032100")+base64.urlsafe_b64decode(x+"="*(-len(x)%4)))' \
  | openssl pkey -pubin -inform DER -out "$WORK/key.pub"

say "3. a root token and an exchange"
mint() {
  admin -X POST -H 'Content-Type: application/json' "$ATTENUO_SERVER/admin/root-token" \
    -d '{"subject":"alice","issuer":"https://idp.test","agent":"planner","capabilities":["github:*"],"may_act":["coder"]}' \
    | jq_py 'd.get("access_token", "")'
}
ROOT_TOKEN="$(mint)"
[ -n "$ROOT_TOKEN" ] || fail "root mint refused"
verify_jws "$ROOT_TOKEN" "$WORK/key.pub" || fail "the root token does not verify"
CHILD="$(printf '%s\n' "$CODER_SECRET" | ATTENUO_TOKEN="$ROOT_TOKEN" "$BIN/attenuo" token exchange \
  --actor coder --client-secret-stdin --no-delegation \
  --cap '{"server":"github","tool":"get_file_contents"}' \
  | sed -n -E 's/^token +([^ ]+).*/\1/p' | head -n1)"
[ -n "$CHILD" ] || fail "child exchange refused"
verify_jws "$CHILD" "$WORK/key.pub" || fail "the child token does not verify"
ok "openssl verifies both under the HSM's key"

say "4. an audit checkpoint signed by the HSM"
CP="$(admin "$ATTENUO_SERVER/admin/audit/checkpoint")"
[ "$(jq_py 'd["kid"]' <<<"$CP")" = "$KID" ] || fail "checkpoint kid: $CP"
[ "$(admin "$ATTENUO_SERVER/admin/audit/verify" | jq_py 'd["ok"]')" = True ] || fail "audit verify"
ok "checkpoint kid $KID; audit verify ok"

say "5. a keys reload"
R="$(admin -X POST -H 'Content-Type: application/json' -d '{}' "$ATTENUO_SERVER/admin/keys/reload")"
[ "$(jq_py 'd.get("signing_kid")' <<<"$R")" = "$KID" ] || fail "keys reload: $R"
verify_jws "$(mint)" "$WORK/key.pub" || fail "a token after the reload does not verify"
ok "new sessions, the same key, and it signs"

echo
echo "PKCS#11 smoke test passed"
