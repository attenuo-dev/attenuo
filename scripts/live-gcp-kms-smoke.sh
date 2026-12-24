#!/usr/bin/env bash
# The issuer key in Google Cloud KMS (`[issuer.gcp_kms]`, ADR-0041), following "Holding the
# signing key in Google Cloud KMS" in docs/guides/deploying.md.
#
#   GCP_KMS_KEY=projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key> \
#   GCP_KMS_KEY_VERSION=1 scripts/live-gcp-kms-smoke.sh
#
# Nobody has run this script yet. Run it on a Compute Engine host (or in a GKE pod) whose service
# account may sign with the key: the access token comes from the metadata server there. It makes,
# changes and deletes nothing at Google. It reads the public key and asks for some 20 signatures,
# which Google bills. Use a key made for tests, since what this server signs with the issuer's
# key would be good for every verifier that trusts it.
#
# It checks, against Google:
#   1. a start with `expected_kids = []` gets an access token, reads the public key, and is
#      refused with the key's kid in the message;
#   2. a start with that kid pinned, whose self-test asks for two equal signatures (Google does
#      not say that they are equal: a failure here is worth an issue);
#   3. a root token and a child token that openssl verifies under the key;
#   4. an audit checkpoint signed by Google, and `GET /admin/audit/verify`;
#   5. a keys reload, which reads the key and signs again;
#   6. a long token (GCP_KMS_LONG_CAPS capabilities), to see that Google signs it.
#
# Not part of CI. Skips with exit status 0 when GCP_KMS_KEY is not set. Needs curl, python3 and
# openssl 3. The access token is not read here: only the server gets it.
#
# Environment:
#   GCP_KMS_KEY=NAME            the key's full name, without a version
#   GCP_KMS_KEY_VERSION=N       the version (default 1)
#   GCP_KMS_EXPECTED_KID=KID    the kid you expect (default: the one Google's key has)
#   GCP_KMS_ENDPOINT=URL        a regional endpoint (default https://cloudkms.googleapis.com)
#   GCP_KMS_TIMEOUT_MS=N        timeout_ms (default 1000)
#   GCP_KMS_LONG_CAPS=N         capabilities of the long token (default 100)
#   ATTENUO_BIN_DIR=DIR         prebuilt attenuo and attenuo-server (default: cargo build)
#   KEEP=1                      keep the temp dir (logs, config)

set -euo pipefail

if [ -z "${GCP_KMS_KEY:-}" ]; then
  echo "skip: GCP_KMS_KEY is not set (the head of this script lists the settings)"
  exit 0
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() { echo "!! $*" >&2; exit 1; }
VERSION="${GCP_KMS_KEY_VERSION:-1}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-gcp-kms-smoke.XXXXXX")"
chmod 700 "$WORK"
SERVER_PID=""
export NO_PROXY="127.0.0.1,localhost,169.254.169.254${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

cleanup() {
  local rc=$?
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [ "$rc" -ne 0 ]; then
    echo >&2
    echo "Google Cloud KMS smoke test failed (exit $rc). Last server log lines:" >&2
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
  cargo build -q --locked -p attenuo-server -p attenuo-cli
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi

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

[issuer.gcp_kms]
key = $(toml "$GCP_KMS_KEY")
key_version = $VERSION
expected_kids = $1
token_signing = "direct"
max_signatures_per_second = 20
credentials = "metadata"
timeout_ms = ${GCP_KMS_TIMEOUT_MS:-1000}
EOF
    [ -z "${GCP_KMS_ENDPOINT:-}" ] || echo "endpoint = $(toml "$GCP_KMS_ENDPOINT")"
  } > "$WORK/config.toml"
}
admin() { curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$@"; }

say "1. a start with no pins finds the key and names its kid"
echo "key $GCP_KMS_KEY, version $VERSION"
write_config '[]'
if "$BIN/attenuo-server" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1; then
  fail "the server started with expected_kids = []"
fi
grep -q "expected_kids is empty" "$WORK/server.log" || fail "the key could not be used (the log below says why)"
# shellcheck disable=SC2016 # the backquotes are in the message
KID="$(sed -n -E 's/.* version [0-9]+ kid `([A-Za-z0-9_-]{22})`.*/\1/p' "$WORK/server.log" | head -n1)"
[ -n "$KID" ] || fail "the refusal names no kid"
if [ -n "${GCP_KMS_EXPECTED_KID:-}" ]; then
  [ "$KID" = "$GCP_KMS_EXPECTED_KID" ] || fail "Google's key has the kid $KID, not $GCP_KMS_EXPECTED_KID"
  ok "refused, naming the kid you expect: $KID"
else
  ok "refused, naming the kid $KID (compare it with the one the guide's step 4 gives)"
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
grep -q "held by Google Cloud KMS; the self-test signature verified" "$WORK/server.log" || fail "no self-test line"
ok "started; the self-test signatures verified"
JWK="$(curl -s "$ATTENUO_SERVER/.well-known/jwks.json")"
[ "$(jq_py '[k["kid"] for k in d["keys"]]' <<<"$JWK")" = "['$KID']" ] || fail "the JWKS does not list exactly $KID"
[ "$(curl -s "$ATTENUO_SERVER/readyz" | jq_py 'd["checks"].get("signer")')" = ok ] || fail "readyz signer"
CREDENTIALS="$(curl -s "$ATTENUO_SERVER/readyz" | jq_py 'd["checks"].get("signer_credentials")')"
case "$CREDENTIALS" in ok | expiring) ;; *) fail "readyz signer_credentials: $CREDENTIALS" ;; esac
ok "JWKS: [$KID]; readyz: signer ok, signer_credentials $CREDENTIALS"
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
ok "openssl verifies both under Google's key"

say "4. an audit checkpoint signed by Google"
CP="$(admin "$ATTENUO_SERVER/admin/audit/checkpoint")"
[ "$(jq_py 'd["kid"]' <<<"$CP")" = "$KID" ] || fail "checkpoint kid: $CP"
[ "$(admin "$ATTENUO_SERVER/admin/audit/verify" | jq_py 'd["ok"]')" = True ] || fail "audit verify"
ok "checkpoint kid $KID; audit verify ok"

say "5. a keys reload"
R="$(admin -X POST -H 'Content-Type: application/json' -d '{}' "$ATTENUO_SERVER/admin/keys/reload")"
[ "$(jq_py 'd.get("signing_kid")' <<<"$R")" = "$KID" ] || fail "keys reload: $R"
verify_jws "$(mint)" "$WORK/key.pub" || fail "a token after the reload does not verify"
ok "the same key, and it signs"

say "6. a long token"
CAPS="$(python3 -c 'import json,sys; print(json.dumps([f"github:tool_{i}_of_the_long_token" for i in range(int(sys.argv[1]))]))' "${GCP_KMS_LONG_CAPS:-100}")"
LONG="$(admin -X POST -H 'Content-Type: application/json' "$ATTENUO_SERVER/admin/root-token" \
  -d "{\"subject\":\"alice\",\"issuer\":\"https://idp.test\",\"agent\":\"planner\",\"capabilities\":$CAPS,\"may_act\":[\"coder\"]}")"
LONG_TOKEN="$(jq_py 'd.get("access_token", "")' <<<"$LONG")"
[ -n "$LONG_TOKEN" ] || fail "Google or the server refused the long token: $LONG"
verify_jws "$LONG_TOKEN" "$WORK/key.pub" || fail "the long token does not verify"
ok "a token of ${#LONG_TOKEN} bytes"

echo
echo "Google Cloud KMS smoke test passed"
