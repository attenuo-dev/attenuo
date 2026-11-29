#!/usr/bin/env bash
# `tls_client_spiffe_bundle_url` (ADR-0028) against a live SPIRE, following "X.509-SVIDs with
# the bundle from SPIRE" in docs/guides/identity-providers.md.
#
#   scripts/live-spire-x509-smoke.sh
#
# Runs a SPIRE server and a SPIRE agent from the release tarball (pinned by SHA-256) as
# processes of this user, on 127.0.0.1 only. The server has the `join_token` node attestor, an
# in-memory key manager and a bundle endpoint with the `https_web` profile serving a
# certificate from a CA made for this run. The agent identifies workloads by uid (`unix`
# attestor); `coder` and `reviewer` are both registered for this user's uid, so one
# `spire-agent api fetch x509 -write` gets both X.509-SVIDs.
#
# Then runs attenuo-server with the guide's `[[agents]]` entries (native TLS, client
# certificates optional) and checks: the bundle's keys; an exchange authenticated by coder's
# X.509-SVID, with the record's `client_cert.spiffe_bundle`; reviewer's SVID for coder, and a
# self-signed certificate with coder's SPIFFE ID, refused with the one answer; the fetch
# metrics; and an X.509 authority rotation with `spire-server localauthority x509 prepare` and
# `activate`, picked up with no reload.
#
# Not part of CI. Needs curl, openssl and python3. Network use: the SPIRE release download
# (skipped with SPIRE_BIN_DIR). The admin token, the join token and the CA key are random per
# run and stay in the temp dir (mode 0700).
#
# Environment:
#   SPIRE_BIN_DIR=DIR    spire-server, spire-agent (default: download SPIRE 1.16.0 and check
#                        the pinned SHA-256)
#   ATTENUO_BIN_DIR=DIR  a prebuilt attenuo-server (default: cargo build)
#   KEEP=1               keep the temp dir (logs, config)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# SPIRE 1.16.0 release tarball (GitHub releases), the SHA-256 of the release's
# *_sha256sum.txt file, as in scripts/live-spire-smoke.sh.
SPIRE_VERSION=1.16.0
SPIRE_URL="https://github.com/spiffe/spire/releases/download/v$SPIRE_VERSION"
SPIRE_TGZ="spire-$SPIRE_VERSION-linux-amd64-musl.tar.gz"
SPIRE_SHA256=7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5

say() { printf '\n== %s\n' "$*"; }
ok() { printf 'ok   %s\n' "$*"; }
fail() { echo "!! $*" >&2; exit 1; }
rand() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
jq_py() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }
for tool in curl openssl python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is needed"
done

# A short path: the SPIRE sockets must fit in a Unix socket address.
WORK="$(mktemp -d /tmp/asx.XXXXXX)"
PIDS=()
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"
cleanup() {
  local rc=$?
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ "${KEEP:-}" = 1 ]; then
    echo "kept $WORK" >&2
  else
    [ "$rc" != 0 ] && echo "failed (exit $rc); set KEEP=1 to keep the logs in the temp dir" >&2
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

if [ -n "${ATTENUO_BIN_DIR:-}" ]; then
  SERVER="$ATTENUO_BIN_DIR/attenuo-server"
else
  echo "building..." >&2
  cargo build -q -p attenuo-server --bin attenuo-server
  SERVER="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/attenuo-server"
fi

mkdir "$WORK/bin"
if [ -n "${SPIRE_BIN_DIR:-}" ]; then
  cp "$SPIRE_BIN_DIR"/spire-server "$SPIRE_BIN_DIR"/spire-agent "$WORK/bin/"
else
  mkdir "$WORK/dl"
  curl -sSfL -o "$WORK/dl/$SPIRE_TGZ" "$SPIRE_URL/$SPIRE_TGZ"
  printf '%s  %s\n' "$SPIRE_SHA256" "$WORK/dl/$SPIRE_TGZ" | sha256sum -c --quiet - \
    || fail "SPIRE release tarball checksum mismatch"
  tar -xzf "$WORK/dl/$SPIRE_TGZ" -C "$WORK/dl"
  cp "$WORK/dl/spire-$SPIRE_VERSION/bin/spire-server" "$WORK/dl/spire-$SPIRE_VERSION/bin/spire-agent" "$WORK/bin/"
  rm -rf "$WORK/dl"
fi

TD=example.org
SPIRE_PORT="$(free_port)"; BE_PORT="$(free_port)"; OB_PORT="$(free_port)"
rand > "$WORK/admin.token"

# One CA made here issues the bundle endpoint's certificate and attenuo's server certificate.
cert() {  # name -> $WORK/name.pem and name.key, for IP:127.0.0.1, signed by $WORK/ca.pem
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$WORK/$1.key" -out "$WORK/$1.csr" -subj "/CN=127.0.0.1" 2>/dev/null
  printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' > "$WORK/$1.ext"
  openssl x509 -req -in "$WORK/$1.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
    -days 1 -extfile "$WORK/$1.ext" -out "$WORK/$1.pem" 2>/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -keyout "$WORK/ca.key" -out "$WORK/ca.pem" -subj "/CN=attenuo spire x509 smoke CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
cert be
cat "$WORK/be.pem" "$WORK/ca.pem" > "$WORK/be-chain.pem"
cert server

# --- SPIRE server and agent -------------------------------------------------------------------
cat > "$WORK/server.conf" <<EOF
server {
  bind_address = "127.0.0.1"
  bind_port = "$SPIRE_PORT"
  socket_path = "$WORK/server.sock"
  trust_domain = "$TD"
  data_dir = "$WORK/server-data"
  log_level = "INFO"
  federation {
    bundle_endpoint {
      address = "127.0.0.1"
      port = $BE_PORT
      profile "https_web" {
        serving_cert_file {
          cert_file_path = "$WORK/be-chain.pem"
          key_file_path = "$WORK/be.key"
          file_sync_interval = "1h"
        }
      }
    }
  }
}
plugins {
  DataStore "sql" {
    plugin_data {
      database_type = "sqlite3"
      connection_string = "$WORK/server-data/datastore.sqlite3"
    }
  }
  NodeAttestor "join_token" { plugin_data {} }
  KeyManager "memory" { plugin_data {} }
}
EOF
"$WORK/bin/spire-server" run -config "$WORK/server.conf" > "$WORK/spire-server.log" 2>&1 &
PIDS+=($!)
srv() { "$WORK/bin/spire-server" "$@" -socketPath "$WORK/server.sock"; }
for _ in $(seq 1 60); do
  srv healthcheck >/dev/null 2>&1 && break
  sleep 0.5
done
srv healthcheck >/dev/null || fail "SPIRE server did not start"
"$WORK/bin/spire-server" --version 2>&1 | sed 's/^/spire-server /'
srv bundle show > "$WORK/bootstrap.crt"
JOIN="$(srv token generate -spiffeID "spiffe://$TD/smoke-node" | awk '{print $2}')"
[ -n "$JOIN" ] || fail "no join token"
cat > "$WORK/agent.conf" <<EOF
agent {
  data_dir = "$WORK/agent-data"
  log_level = "INFO"
  server_address = "127.0.0.1"
  server_port = "$SPIRE_PORT"
  socket_path = "$WORK/agent.sock"
  trust_domain = "$TD"
  trust_bundle_path = "$WORK/bootstrap.crt"
  join_token = "$JOIN"
}
plugins {
  NodeAttestor "join_token" { plugin_data {} }
  KeyManager "memory" { plugin_data {} }
  WorkloadAttestor "unix" { plugin_data {} }
}
EOF
"$WORK/bin/spire-agent" run -config "$WORK/agent.conf" > "$WORK/spire-agent.log" 2>&1 &
PIDS+=($!)
PARENT="spiffe://$TD/spire/agent/join_token/$JOIN"
entry() {  # name -> registers spiffe://$TD/ns/agents/sa/<name> for this uid
  srv entry create -parentID "$PARENT" -spiffeID "spiffe://$TD/ns/agents/sa/$1" \
    -selector "unix:uid:$(id -u)" >/dev/null
}
entry coder
entry reviewer
# The guide's command. It writes svid.N.pem, svid.N.key and bundle.N.pem for each SVID.
fetch_svids() {  # -> $WORK/coder.pem, coder.key, reviewer.pem, reviewer.key
  rm -rf "$WORK/svids"; mkdir "$WORK/svids"
  "$WORK/bin/spire-agent" api fetch x509 -socketPath "$WORK/agent.sock" -write "$WORK/svids" \
    >/dev/null 2>&1 || return 1
  local n f id
  for f in "$WORK"/svids/svid.*.pem; do
    n="${f%.pem}"; n="${n##*.}"
    id="$(openssl x509 -in "$f" -noout -ext subjectAltName 2>/dev/null | sed -n 's/.*URI:spiffe:\/\/[^/]*\/ns\/agents\/sa\///p' | tr -d ' ')"
    [ -n "$id" ] || continue
    cp "$f" "$WORK/$id.pem"; cp "$WORK/svids/svid.$n.key" "$WORK/$id.key"
  done
  [ -s "$WORK/coder.pem" ] && [ -s "$WORK/reviewer.pem" ]
}
for _ in $(seq 1 60); do
  fetch_svids && break
  sleep 0.5
done
fetch_svids || fail "the agent hands out no X.509-SVIDs"

say "1. the bundle endpoint and the X.509-SVIDs"
curl -sf --cacert "$WORK/ca.pem" "https://127.0.0.1:$BE_PORT" > "$WORK/bundle.json"
python3 - "$WORK/bundle.json" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
x509 = [k for k in d["keys"] if k.get("use") == "x509-svid"]
assert x509 and all(len(k["x5c"]) == 1 for k in x509), d
print("bundle keys by use:", sorted(k.get("use") for k in d["keys"]),
      "| x5c per x509-svid key:", [len(k["x5c"]) for k in x509],
      "| spiffe_sequence", d.get("spiffe_sequence"),
      "| spiffe_refresh_hint", d.get("spiffe_refresh_hint"))
EOF
openssl x509 -in "$WORK/coder.pem" -noout -subject -issuer -ext subjectAltName,basicConstraints,extendedKeyUsage 2>/dev/null | sed 's/^/coder SVID: /'
echo "coder SVID chain: $(grep -c 'BEGIN CERTIFICATE' "$WORK/coder.pem") certificate(s)"

# --- attenuo-server ---------------------------------------------------------------------------
cat > "$WORK/attenuo.toml" <<EOF
[server]
listen = "127.0.0.1:$OB_PORT"
public_url = "https://127.0.0.1:$OB_PORT"

[server.tls]
cert_pem_path = "$WORK/server.pem"
key_pem_path = "$WORK/server.key"
client_certificates = "optional"

[issuer]
issuer = "https://127.0.0.1:$OB_PORT"
audience = "attenuo"

[policy]
policies_path = "$ROOT/examples/github-leak-demo/policy.cedar"

[policy.catalog.github.read_file]
readonly = true
inputs = { repo = "string", path = "string" }

[policy.catalog.github.create_issue]
inputs = { repo = "string", title = "string" }

[policy.catalog.github.delete_repo]
sensitive = true
inputs = { repo = "string" }

[approvals]
client_id = "spire-x509-smoke"

[audit]
sqlite_path = ":memory:"

[admin]
token = "$(cat "$WORK/admin.token")"

[dev]
allow_root_mint = true

[metrics]
enabled = true
listen = "127.0.0.1:$(free_port)"

[[agents]]
id = "planner"
secret_sha256 = "$(printf planner-secret | sha256sum | cut -d' ' -f1)"

# The guide's entries, with this run's URL and CA.
[[agents]]
id = "coder"
tls_client_spiffe_bundle_url = "https://127.0.0.1:$BE_PORT"
tls_client_spiffe_bundle_ca_pem_path = "$WORK/ca.pem"
tls_client_auth_san_uri = "spiffe://$TD/ns/agents/sa/coder"

[[agents]]
id = "reviewer"
tls_client_spiffe_bundle_url = "https://127.0.0.1:$BE_PORT"
tls_client_spiffe_bundle_ca_pem_path = "$WORK/ca.pem"
tls_client_auth_san_uri = "spiffe://$TD/ns/agents/sa/reviewer"
EOF
METRICS="http://$(sed -n 's/^listen = "\(127.0.0.1:[0-9]*\)"$/\1/p' "$WORK/attenuo.toml" | tail -n1)/metrics"
OB="https://127.0.0.1:$OB_PORT"
RUST_LOG=info,attenuo_server::clientauth=debug "$SERVER" --config "$WORK/attenuo.toml" > "$WORK/server.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
  curl -sf --cacert "$WORK/ca.pem" "$OB/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -sf --cacert "$WORK/ca.pem" "$OB/healthz" >/dev/null || fail "attenuo-server did not start"

root_token() {
  curl -sS --cacert "$WORK/ca.pem" "$OB/admin/root-token" -H "authorization: Bearer $(cat "$WORK/admin.token")" \
    -H 'content-type: application/json' \
    -d '{"subject":"alice","issuer":"https://idp.example","agent":"planner","capabilities":["github:read_file"]}' | jq_py 'd["access_token"]'
}
# The guide's exchange: coder's SVID and key, client_id, no secret.
exchange() {  # cert key actor -> "status body"
  curl -sS --cacert "$WORK/ca.pem" --cert "$1" --key "$2" -o "$WORK/out.json" -w '%{http_code}' \
    "$OB/token" \
    -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
    -d subject_token="$(root_token)" -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
    -d actor="$3" -d client_id="$3" \
    --data-urlencode 'authorization_details=[{"type":"attenuo_capabilities","capabilities":[{"server":"github","tool":"read_file"}]}]'
  printf ' %s' "$(cat "$WORK/out.json")"
}
expect() {  # label want "status body"
  [ "${3%% *}" = "$2" ] || fail "$1: expected $2, got: $3"
  ok "$1: $2"
}
metric() { curl -sf "$METRICS" | sed -n "s/^attenuo_$1 //p"; }
last_exchange() {  # -> the agents of the last exchange record
  curl -sS --cacert "$WORK/ca.pem" "$OB/admin/audit?from=1&limit=1000" \
    -H "authorization: Bearer $(cat "$WORK/admin.token")" \
    | jq_py '[e["record"] for e in d["entries"] if e["record"]["tool"] == "token.exchange"][-1]["agents"]'
}
fetches() { metric 'spiffe_bundle_fetches_total{result="ok"}'; }

say "2. an X.509-SVID authenticates its agent"
expect "coder's SVID for coder" 200 "$(exchange "$WORK/coder.pem" "$WORK/coder.key" coder)"
expect "reviewer's SVID for reviewer" 200 "$(exchange "$WORK/reviewer.pem" "$WORK/reviewer.key" reviewer)"
last_exchange | sed 's/^/record agents: /'
[ "$(fetches)" = 1 ] || fail "one fetch for both entries"
ok "one bundle fetch for both entries"
grep -o 'SPIFFE bundle fetched.*' "$WORK/server.log" | head -n1 | sed 's/^/server log: /'

say "3. an X.509 authority rotation, with no reload"
cp "$WORK/coder.pem" "$WORK/coder-old.pem"; cp "$WORK/coder.key" "$WORK/coder-old.key"
BEFORE="$(fetches)"
srv localauthority x509 prepare >/dev/null
NEW="$(srv localauthority x509 show | awk '/Prepared X\.509 authority:/{p=1} p && /Authority ID:/{print $3; exit}')"
[ -n "$NEW" ] || fail "no prepared X.509 authority"
srv localauthority x509 activate -authorityID "$NEW" >/dev/null
ok "prepared and activated X.509 authority $NEW at once"
OLD_ISSUER="$(openssl x509 -in "$WORK/coder.pem" -noout -issuer)"
# New SVIDs come from the active authority: a new registration entry gets one at once.
srv entry show -spiffeID "spiffe://$TD/ns/agents/sa/coder" | awk '/Entry ID/{print $4}' | while read -r id; do
  srv entry delete -entryID "$id" >/dev/null
done
entry coder
for _ in $(seq 1 60); do
  fetch_svids && [ "$(openssl x509 -in "$WORK/coder.pem" -noout -issuer)" != "$OLD_ISSUER" ] && break
  sleep 0.5
done
[ "$(openssl x509 -in "$WORK/coder.pem" -noout -issuer)" != "$OLD_ISSUER" ] || fail "no SVID from the new authority"
curl -sf --cacert "$WORK/ca.pem" "https://127.0.0.1:$BE_PORT" \
  | jq_py '"bundle now: %d x509-svid keys, spiffe_sequence %s" % (len([k for k in d["keys"] if k.get("use") == "x509-svid"]), d.get("spiffe_sequence"))'
expect "coder's SVID from the new authority" 200 "$(exchange "$WORK/coder.pem" "$WORK/coder.key" coder)"
[ "$(fetches)" = "$((BEFORE + 1))" ] || fail "expected one refetch, got $(fetches) after $BEFORE"
ok "one refetch, for the certificate of an issuer the bundle did not hold"
expect "coder's SVID from the old authority, still in the bundle" 200 "$(exchange "$WORK/coder-old.pem" "$WORK/coder-old.key" coder)"

say "4. refusals"
R="$(exchange "$WORK/reviewer.pem" "$WORK/reviewer.key" coder)"
expect "reviewer's SVID for coder" 401 "$R"
printf %s "$R" | grep -q client_authentication_failed || fail "not the one answer: $R"
forged() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -keyout "$WORK/forged.key" -out "$WORK/forged.pem" -subj "/CN=coder" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=clientAuth" \
    -addext "subjectAltName=URI:spiffe://$TD/ns/agents/sa/coder" 2>/dev/null
}
BEFORE="$(fetches)"
for _ in 1 2 3; do
  forged
  R="$(exchange "$WORK/forged.pem" "$WORK/forged.key" coder)"
  expect "a self-signed certificate with coder's SPIFFE ID" 401 "$R"
done
# The rotation's refetch was less than 30 seconds ago: the cooldown holds, no fetch.
[ "$(fetches)" = "$BEFORE" ] || fail "a forged certificate made a fetch in the cooldown"
ok "no fetch for forged certificates within the 30 second cooldown"
grep -o 'reason="[a-z_]*"' "$WORK/server.log" | sort | uniq -c | sed 's/^/server debug log: /'

say "all checks passed"
