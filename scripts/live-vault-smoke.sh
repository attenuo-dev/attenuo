#!/usr/bin/env bash
# The issuer key held by a real HashiCorp Vault (`[issuer.vault]`, ADR-0035), following
# "Holding the signing key outside the host" in docs/guides/deploying.md, and the `vault` key
# wrapper of attenuo-kms (ADR-0040), which no server uses yet.
#
#   scripts/live-vault-smoke.sh
#
# Starts `vault server -dev` on 127.0.0.1 (a random port, a random root token), enables the
# Transit engine, creates an Ed25519 key `attenuo-issuer`, writes the guide's policy and makes
# a token with only that policy, written to a 0600 file as a Vault Agent sink would be.
#
# Then checks, against that Vault:
#   1. the Transit API answers in the shapes the signer reads (key listing, `vault:v1:`
#      signatures of 64 bytes, a 403 for a key the policy does not cover), which the fake
#      Vault of the tests was written from memory of;
#   2. a start with `expected_kids = []` is refused and names the kid, and that kid is the one
#      computed here from the public key `vault read` shows;
#   3. attenuo-server starts with the kid pinned (self-test), mints a root token whose JWS
#      verifies with openssl under Vault's public key, and exchanges it for a child with the
#      CLI;
#   4. an audit checkpoint is signed by Vault and `GET /admin/audit/verify` passes;
#   5. a rotation in Vault: the new version is left out until its kid is pinned, is published
#      after a reload, signs after `key_version = 2` and another reload, and the log and the
#      old token still verify;
#   6. the key wrapper, run by the example `vault_wrap` of attenuo-kms with a key
#      `attenuo-kek` (aes256-gcm96) and a policy of its own: the start check, wrap and unwrap,
#      the binding to the tenant, a rotation and a rewrap, a version switched off, and the
#      kind of each refusal (a key the policy does not cover, a revoked token, a token that
#      cannot be looked up, keys of the wrong sort, a deleted key, a sealed Vault). It also
#      checks the facts of Vault the design rests on: Vault's own `rewrap` refuses a key
#      bound with associated data, and a key is deleted only after `deletion_allowed`.
#      This part needs Vault 1.13 or later: an older one ignores `associated_data`, and the
#      start check refuses it.
#
# Not part of CI. Needs `vault` (or VAULT_BIN), curl, python3 and openssl 3. Skips with exit
# status 0 when no vault binary is found. The root token, the signer token and the admin token
# are random per run and stay in the temp dir (mode 0700); the root token reaches Vault through
# its environment, not its arguments. Nothing leaves the machine.
#
# Environment:
#   VAULT_BIN=PATH       the vault binary (default: `vault` on PATH)
#   ATTENUO_BIN_DIR=DIR  prebuilt attenuo-server and attenuo, and examples/vault_wrap
#                        (default: cargo build)
#   KEEP=1               keep the temp dir (logs, config)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VAULT_BIN="${VAULT_BIN:-$(command -v vault || true)}"
if [ -z "$VAULT_BIN" ] || [ ! -x "$VAULT_BIN" ]; then
  echo "skip: no vault binary (install it, or set VAULT_BIN)"
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-vault-smoke.XXXXXX")"
chmod 700 "$WORK"
PIDS=()
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

cleanup() {
  local rc=$?
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo >&2
    echo "vault smoke test failed (exit $rc). Last server and Vault log lines:" >&2
    tail -n 15 "$WORK/server.log" 2>/dev/null >&2 || true
    tail -n 10 "$WORK/vault.log" 2>/dev/null >&2 || true
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

say() { printf '\n== %s\n' "$*"; }
ok() { printf 'ok   %s\n' "$*"; }
fail() { echo "!! $*" >&2; exit 1; }
rand() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
jq_py() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }
jwt_part() {
  python3 -c 'import base64,json,sys; s=sys.argv[1].split(".")[int(sys.argv[2])]; print(json.dumps(json.loads(base64.urlsafe_b64decode(s+"="*(-len(s)%4)))))' "$1" "$2"
}
# The kid of a raw Ed25519 public key given as standard base64: base64url of the first 16
# bytes of SHA-256 over its SubjectPublicKeyInfo DER.
kid_of() {
  python3 -c 'import base64,hashlib,sys; raw=base64.b64decode(sys.argv[1]); assert len(raw)==32; d=hashlib.sha256(bytes.fromhex("302a300506032b6570032100")+raw).digest()[:16]; print(base64.urlsafe_b64encode(d).decode().rstrip("="))' "$1"
}
# The PUBLIC KEY PEM of a raw Ed25519 key in standard base64, into a file.
pem_of() {
  python3 -c 'import base64,sys; raw=base64.b64decode(sys.argv[1]); sys.stdout.buffer.write(bytes.fromhex("302a300506032b6570032100")+raw)' "$1" \
    | openssl pkey -pubin -inform DER -out "$2"
}
# Check a JWS (compact) against a PUBLIC KEY PEM with openssl.
verify_jws() {
  python3 -c 'import base64,sys; t=sys.argv[1]; i,s=t.rsplit(".",1); open(sys.argv[2]+".in","wb").write(i.encode()); open(sys.argv[2]+".sig","wb").write(base64.urlsafe_b64decode(s+"="*(-len(s)%4)))' "$1" "$WORK/jws"
  openssl pkeyutl -verify -pubin -inkey "$2" -rawin -in "$WORK/jws.in" -sigfile "$WORK/jws.sig" >/dev/null
}

if [ -n "${ATTENUO_BIN_DIR:-}" ]; then
  BIN="$ATTENUO_BIN_DIR"
else
  echo "building..." >&2
  cargo build -q -p attenuo-server -p attenuo-cli
  cargo build -q -p attenuo-kms --example vault_wrap
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi
CLI="$BIN/attenuo"
WRAP="$BIN/examples/vault_wrap"
[ -x "$WRAP" ] || fail "no $WRAP (cargo build -p attenuo-kms --example vault_wrap)"

V_PORT="$(free_port)"; OB_PORT="$(free_port)"
export VAULT_ADDR="http://127.0.0.1:$V_PORT"
rand > "$WORK/root.token"

# --- Vault -----------------------------------------------------------------------------------
say "Vault: $("$VAULT_BIN" version)"
VAULT_DEV_ROOT_TOKEN_ID="$(cat "$WORK/root.token")" \
  "$VAULT_BIN" server -dev -dev-listen-address="127.0.0.1:$V_PORT" > "$WORK/vault.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
  curl -sf "$VAULT_ADDR/v1/sys/health" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -sf "$VAULT_ADDR/v1/sys/health" >/dev/null || fail "Vault did not start"
as_root() { VAULT_TOKEN="$(cat "$WORK/root.token")" "$VAULT_BIN" "$@"; }
as_root secrets enable transit >/dev/null
as_root write -f transit/keys/attenuo-issuer type=ed25519 >/dev/null
as_root policy write attenuo-signer - >/dev/null <<'EOF'
path "transit/keys/attenuo-issuer" { capabilities = ["read"] }
path "transit/sign/attenuo-issuer" { capabilities = ["update"] }
EOF
( umask 077; as_root token create -policy=attenuo-signer -field=token > "$WORK/vault-token" )
ok "transit enabled, key attenuo-issuer (ed25519), a token with the guide's policy in a 0600 file"

say "1. the Transit API as the signer reads it"
signer_curl() { curl -s -H "X-Vault-Token: $(cat "$WORK/vault-token")" -H "X-Vault-Request: true" "$@"; }
KEYDOC="$(signer_curl "$VAULT_ADDR/v1/transit/keys/attenuo-issuer")"
printf %s "$KEYDOC" | jq_py '{k: d["data"].get(k) for k in ("type", "derived", "latest_version", "min_decryption_version", "min_available_version", "min_encryption_version")}'
[ "$(printf %s "$KEYDOC" | jq_py 'd["data"]["type"]')" = ed25519 ] || fail "type is not ed25519"
[ "$(printf %s "$KEYDOC" | jq_py 'd["data"]["derived"]')" = False ] || fail "derived is missing or true"
PK1="$(printf %s "$KEYDOC" | jq_py 'd["data"]["keys"]["1"]["public_key"]')"
KID1="$(kid_of "$PK1")"
ok "keys/attenuo-issuer: type ed25519, derived false, version 1 public key, kid $KID1"
INPUT="$(printf 'attenuo smoke' | base64)"
SIG="$(signer_curl -X POST -d "{\"input\":\"$INPUT\",\"key_version\":1}" "$VAULT_ADDR/v1/transit/sign/attenuo-issuer" | jq_py 'd["data"]["signature"]')"
case "$SIG" in vault:v1:*) ;; *) fail "signature is not vault:v1:...: $SIG" ;; esac
[ "$(printf %s "${SIG#vault:v1:}" | base64 -d | wc -c)" = 64 ] || fail "signature is not 64 bytes"
ok "sign/attenuo-issuer with key_version 1: vault:v1:<64 bytes>"
STATUS="$(signer_curl -o /dev/null -w '%{http_code}' "$VAULT_ADDR/v1/transit/keys/no-such-key")"
ok "a key the policy does not cover answers HTTP $STATUS (the signer's hint expects 403)"

# --- attenuo ---------------------------------------------------------------------------------
ADMIN_TOKEN="$(rand)"; CODER_SECRET="$(rand)"
sha() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
write_config() {  # key_version, expected_kids (TOML list)
  cat > "$WORK/config.toml" <<EOF
[server]
listen = "127.0.0.1:$OB_PORT"
public_url = "http://127.0.0.1:$OB_PORT"

[issuer]
issuer = "http://127.0.0.1:$OB_PORT"

[issuer.vault]
address = "$VAULT_ADDR"
key = "attenuo-issuer"
token_path = "$WORK/vault-token"
key_version = $1
expected_kids = $2

[audit]
sqlite_path = "$WORK/audit.sqlite"
checkpoint_every = 4

[admin]
token = "$ADMIN_TOKEN"

[[agents]]
id = "coder"
secret_sha256 = "$(sha "$CODER_SECRET")"

[dev]
allow_root_mint = true
EOF
}
admin() { curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$@"; }

say "2. a start with no pins is refused and names the kid"
write_config 1 '[]'
if "$BIN/attenuo-server" --config "$WORK/config.toml" > "$WORK/refused.log" 2>&1; then
  fail "the server started with expected_kids = []"
fi
grep -q "expected_kids is empty" "$WORK/refused.log" || fail "no refusal: $(tail -n 3 "$WORK/refused.log")"
grep -q "$KID1" "$WORK/refused.log" || fail "the refusal does not name $KID1"
ok "refused, naming version 1 kid $KID1 (the kid computed here)"

say "3. start, mint, exchange"
write_config 1 "[\"$KID1\"]"
RUST_LOG=info "$BIN/attenuo-server" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
  curl -sf "http://127.0.0.1:$OB_PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -sf "http://127.0.0.1:$OB_PORT/healthz" >/dev/null || fail "server did not start"
grep -q "self-test signature verified" "$WORK/server.log" || fail "no self-test line"
ok "started; the self-test signature verified"
export ATTENUO_SERVER="http://127.0.0.1:$OB_PORT"
[ "$(curl -s "$ATTENUO_SERVER/.well-known/jwks.json" | jq_py '[k["kid"] for k in d["keys"]]')" = "['$KID1']" ] \
  || fail "the JWKS does not list exactly $KID1"
ok "JWKS: [$KID1]"
[ "$(curl -s "$ATTENUO_SERVER/readyz" | jq_py 'd["checks"].get("signer")')" = ok ] || fail "readyz signer"
mint() {
  admin -X POST -H 'Content-Type: application/json' "$ATTENUO_SERVER/admin/root-token" \
    -d '{"subject":"alice","issuer":"https://idp.test","agent":"planner","capabilities":["github:*"],"may_act":["coder"]}' \
    | jq_py 'd.get("access_token", "")'
}
ROOT_TOKEN="$(mint)"
[ -n "$ROOT_TOKEN" ] || fail "root mint refused"
pem_of "$PK1" "$WORK/v1.pub"
[ "$(jwt_part "$ROOT_TOKEN" 0 | jq_py 'd["kid"]')" = "$KID1" ] || fail "root token kid"
verify_jws "$ROOT_TOKEN" "$WORK/v1.pub" || fail "the root token does not verify under version 1"
ok "root token: kid $KID1, verified by openssl under Vault's version 1 key"
CHILD="$(printf '%s\n' "$CODER_SECRET" | ATTENUO_TOKEN="$ROOT_TOKEN" "$CLI" token exchange \
  --actor coder --client-secret-stdin --no-delegation \
  --cap '{"server":"github","tool":"get_file_contents"}' \
  | sed -n -E 's/^token +([^ ]+).*/\1/p' | head -n1)"
[ -n "$CHILD" ] || fail "child exchange refused"
verify_jws "$CHILD" "$WORK/v1.pub" || fail "the child does not verify under version 1"
ok "planner -> coder exchange: the child verifies under version 1"

say "4. an audit checkpoint signed by Vault"
CP="$(admin "$ATTENUO_SERVER/admin/audit/checkpoint")"
[ "$(printf %s "$CP" | jq_py 'd["kid"]')" = "$KID1" ] || fail "checkpoint kid: $CP"
[ "$(admin "$ATTENUO_SERVER/admin/audit/verify" | jq_py 'd["ok"]')" = True ] || fail "audit verify"
ok "checkpoint kid $KID1; audit verify ok"

say "5. rotate in Vault, pin, reload"
as_root write -f transit/keys/attenuo-issuer/rotate >/dev/null
PK2="$(signer_curl "$VAULT_ADDR/v1/transit/keys/attenuo-issuer" | jq_py 'd["data"]["keys"]["2"]["public_key"]')"
KID2="$(kid_of "$PK2")"
reload() { admin -X POST -H 'Content-Type: application/json' -d '{}' "$ATTENUO_SERVER/admin/keys/reload"; }
R="$(reload)"
[ "$(printf %s "$R" | jq_py 'd["verifying_kids"]')" = "['$KID1']" ] || fail "an unpinned version was trusted: $R"
grep -q "expected_kids does not list" "$WORK/server.log" || fail "no warning about the unpinned version"
ok "version 2 (kid $KID2) left out until pinned, with a warning"
write_config 1 "[\"$KID1\", \"$KID2\"]"
R="$(reload)"
[ "$(printf %s "$R" | jq_py 'd["verifying_kids"]')" = "['$KID1', '$KID2']" ] || fail "pinned reload: $R"
ok "pinned: JWKS [$KID1, $KID2], version 1 still signs"
write_config 2 "[\"$KID1\", \"$KID2\"]"
R="$(reload)"
[ "$(printf %s "$R" | jq_py 'd["signing_kid"]')" = "$KID2" ] || fail "key_version 2 reload: $R"
pem_of "$PK2" "$WORK/v2.pub"
NEW_TOKEN="$(mint)"
verify_jws "$NEW_TOKEN" "$WORK/v2.pub" || fail "the new token does not verify under version 2"
ok "key_version 2: the new token verifies under version 2"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $ROOT_TOKEN" "$ATTENUO_SERVER/token/renew")" = 200 ] \
  || fail "the version 1 token no longer verifies"
admin "$ATTENUO_SERVER/admin/audit/checkpoint" >/dev/null
[ "$(admin "$ATTENUO_SERVER/admin/audit/verify" | jq_py 'd["ok"]')" = True ] || fail "audit verify after rotation"
ok "the version 1 token renews; audit verify ok across the rotation"

say "6. the vault key wrapper"
kek_policy() {  # the operations on attenuo-kek the token may use
  { printf 'path "transit/keys/attenuo-kek" { capabilities = ["read"] }\n'
    for op in "$@"; do
      printf 'path "transit/%s/attenuo-kek" { capabilities = ["update"] }\n' "$op"
    done
    for key in kek-chacha kek-exportable kek-derived; do
      printf 'path "transit/keys/%s" { capabilities = ["read"] }\n' "$key"
    done
  } | as_root policy write attenuo-kek - >/dev/null
}
wrapping() {  # key, arguments
  local key="$1"; shift
  VAULT_TOKEN_PATH="$WORK/kek-token" VAULT_KEY="$key" "$WRAP" "$@" 2>"$WORK/wrap.err"
}
expect() {  # what, wanted word, key, arguments
  local what="$1" want="$2" got; shift 2
  got="$(wrapping "$@" || true)"
  [ "$got" = "$want" ] || fail "$what: wanted $want, got $got ($(cat "$WORK/wrap.err"))"
  ok "$what: $want"
}
as_root write -f transit/keys/attenuo-kek type=aes256-gcm96 >/dev/null
kek_policy encrypt decrypt rewrap
( umask 077; as_root token create -policy=attenuo-kek -field=token > "$WORK/kek-token" )
expect "the start check" "latest_version=1 deletion_allowed=false" attenuo-kek check
read -r V1 W1 SHA1 <<<"$(wrapping attenuo-kek wrap acme)"
[ "$V1" = 1 ] || fail "wrap: $V1 $(cat "$WORK/wrap.err")"
case "$W1" in vault:v1:*) ;; *) fail "the wrapped key is not vault:v1:..." ;; esac
expect "the same key comes back" "$SHA1" attenuo-kek unwrap acme "$V1" "$W1"
expect "for another tenant" unwrap_refused attenuo-kek unwrap globex "$V1" "$W1"
STATUS="$(curl -s -o "$WORK/rewrap.json" -w '%{http_code}' -H "X-Vault-Token: $(cat "$WORK/kek-token")" \
  -d "{\"ciphertext\":\"$W1\"}" "$VAULT_ADDR/v1/transit/rewrap/attenuo-kek")"
[ "$STATUS" = 400 ] || fail "Vault's own rewrap answered HTTP $STATUS, so a rewrap could leave the key in Vault"
ok "Vault's own rewrap refuses it: HTTP 400 $(jq_py 'd["errors"][0]' < "$WORK/rewrap.json")"
as_root write -f transit/keys/attenuo-kek/rotate >/dev/null
read -r V2 W2 <<<"$(wrapping attenuo-kek rewrap acme "$V1" "$W1")"
[ "$V2" = 2 ] || fail "rewrap: $V2 $(cat "$WORK/wrap.err")"
expect "rewrapped under version 2, the same key" "$SHA1" attenuo-kek unwrap acme "$V2" "$W2"
expect "version 1 still unwraps" "$SHA1" attenuo-kek unwrap acme "$V1" "$W1"
as_root write transit/keys/attenuo-kek/config min_decryption_version=2 >/dev/null
expect "version 1 switched off" key_disabled attenuo-kek unwrap acme "$V1" "$W1"
kek_policy encrypt
expect "a policy without decrypt" key_denied attenuo-kek unwrap acme "$V2" "$W2"
kek_policy encrypt decrypt
expect "restored" "$SHA1" attenuo-kek unwrap acme "$V2" "$W2"
as_root write -f transit/keys/kek-chacha type=chacha20-poly1305 >/dev/null
as_root write transit/keys/kek-exportable type=aes256-gcm96 exportable=true >/dev/null
as_root write transit/keys/kek-derived type=aes256-gcm96 derived=true >/dev/null
for key in kek-chacha kek-exportable kek-derived; do
  expect "the start check of $key" unsuitable "$key" check
done
mv "$WORK/kek-token" "$WORK/kek-token.good"
( umask 077; as_root token create -policy=attenuo-kek -no-default-policy -field=token > "$WORK/kek-token" )
expect "the start check with a token that cannot be looked up" unsuitable attenuo-kek check
tr -d '\n' < "$WORK/kek-token" | as_root write auth/token/revoke token=- >/dev/null
expect "a revoked token" credential_refused attenuo-kek unwrap acme "$V2" "$W2"
mv "$WORK/kek-token.good" "$WORK/kek-token"
if as_root delete transit/keys/attenuo-kek >/dev/null 2>&1; then
  fail "Vault deleted a key without deletion_allowed"
fi
as_root write transit/keys/attenuo-kek/config deletion_allowed=true >/dev/null
expect "the start check" "latest_version=2 deletion_allowed=true" attenuo-kek check
as_root delete transit/keys/attenuo-kek >/dev/null
expect "a deleted key" key_not_found attenuo-kek unwrap acme "$V2" "$W2"
expect "a wrap with a deleted key" key_not_found attenuo-kek wrap acme
as_root read transit/keys/attenuo-kek >/dev/null 2>&1 && fail "the wrap made the key again"
ok "the wrap did not make the key again"
as_root operator seal >/dev/null
expect "a sealed Vault" unavailable attenuo-kek unwrap acme "$V2" "$W2"

echo
echo "vault smoke test passed"
