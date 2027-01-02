#!/usr/bin/env bash
# Browser smoke test of the admin console against the real attenuo-server binary.
#
#   scripts/console-smoke.sh
#
# Builds attenuo-server, the attenuo CLI and the fake MCP upstream, starts the server with the
# GitHub leak demo's config plus an `[admin_ui]` listener (writes allowed) on free local ports,
# then runs the Playwright scripts in tests/console/ with `node --test`. They populate the log
# through the CLI (a chain, denials, a `budget_exhausted` decision, approvals), open every
# console page in headless Chromium in both themes, and fail on any console error, page error
# or CSP violation. A second attenuo-server on the same upstream, whose console listener does
# not allow writes, is where the tests check that the console refuses a revocation there and
# offers no reload; it also prunes its audit log automatically, without an archive directory. A
# third attenuo-server, the "auto" one, prunes automatically with an archive directory and
# allows writes: the reload tests edit its config file, its policy file and its key files, and
# the Verify page shows its automatic prune. The main server also has four `[[admin.operators]]` (viewer, operator, operator with a future
# expiry, expired viewer); tests/console/roles.test.cjs then logs in as each, and as the admin
# token, in a fresh page and checks the header, the buttons the role allows and the expired
# login message. Two more servers have console sign-in on (`[admin_ui.oidc]`), each started
# from its config file like the others, with a fake identity provider of its own
# (examples/console_sso.rs). One allows the token form as break-glass and one does not; tests/console/signin.test.cjs signs in, writes, shows that
# a page on another origin cannot write, steps up once (the provider is told to make its
# sign-ins old, so a reload needs a step-up), and signs out. One more server runs with tenancy on
# (examples/console_tenants.rs, which marks its own store for tenancy through a test-only
# constructor, so that no `attenuo store enable-tenancy` is needed) and sign-in, with three
# tenants that use the same agent id, user, identity provider and upstream name, filled through
# examples/mock_idp.rs and each tenant's routes; tests/console/tenants.test.cjs signs in with
# roles in two of them and checks the tenant picker and every page for each tenant. The last
# server has the connect pages on (examples/connect_pages.rs, which accepts `[connect]` through a
# test-only function and is its users' identity provider and the tool too), where
# tests/console/connect.test.cjs signs a user in, connects the tool from the link of an agent,
# disconnects it and signs the user out. All servers are stopped on exit, pass or fail.
#
# Needs Node 20 or later and Playwright with its Chromium: `npm ci` in tests/console, then
# `npx playwright install --with-deps chromium` (CI does both). A machine with Playwright
# installed globally works without the `npm ci`.
#
# Environment:
#   ATTENUO_BIN_DIR=DIR      use prebuilt attenuo-server, attenuo, examples/fake_mcp,
#                            examples/console_sso, examples/mock_idp and
#                            examples/console_tenants and examples/connect_pages (these two built
#                            with --features testing) from DIR
#   CONSOLE_SMOKE_SHOTS=DIR  write the screenshots (one per page per theme) to DIR; by default
#                            they go to a temp dir that is removed unless KEEP=1
#   KEEP=1                   keep the temp dir (config, logs, screenshots) after the run

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
DEMO="$ROOT/examples/github-leak-demo"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-console-smoke.XXXXXX")"
PIDS=()
cleanup() {
  local rc=$?
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo "console browser smoke test failed (exit $rc). Last server log lines:" >&2
    tail -n 20 "$WORK/server.log" >&2 2>/dev/null || true
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}

if [ -n "${ATTENUO_BIN_DIR:-}" ]; then
  BIN="$ATTENUO_BIN_DIR"
else
  echo "building attenuo-server, attenuo and fake_mcp..." >&2
  cargo build --locked -q -p attenuo-server -p attenuo-cli
  cargo build --locked -q -p attenuo-proxy --features testing --example fake_mcp
  cargo build --locked -q -p attenuo-server --example console_sso --example mock_idp
  cargo build --locked -q -p attenuo-server --features testing --example console_tenants --example connect_pages
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi
SERVER_BIN="$BIN/attenuo-server"
CLI_BIN="$BIN/attenuo"
FAKE_BIN="$BIN/examples/fake_mcp"
[ -x "$FAKE_BIN" ] || FAKE_BIN="$BIN/fake_mcp"
SSO_BIN="$BIN/examples/console_sso"
[ -x "$SSO_BIN" ] || SSO_BIN="$BIN/console_sso"
USER_IDP_BIN="$BIN/examples/mock_idp"
[ -x "$USER_IDP_BIN" ] || USER_IDP_BIN="$BIN/mock_idp"
TENANTS_BIN="$BIN/examples/console_tenants"
[ -x "$TENANTS_BIN" ] || TENANTS_BIN="$BIN/console_tenants"
CONNECT_BIN="$BIN/examples/connect_pages"
[ -x "$CONNECT_BIN" ] || CONNECT_BIN="$BIN/connect_pages"

# Nineteen distinct free ports: main, upstream, console, the read-only server's main and
# console, the auto server's main and console, the two sign-in servers' console, identity
# provider and main, the tenancy server's main, console, sign-in provider and users'
# identity provider, and the connect pages' server and provider.
PORTS=()
while [ "${#PORTS[@]}" -lt 19 ]; do
  p="$(free_port)"
  case " ${PORTS[*]:-} " in *" $p "*) ;; *) PORTS+=("$p") ;; esac
done
MAIN_PORT="${PORTS[0]}"
MCP_PORT="${PORTS[1]}"
UI_PORT="${PORTS[2]}"
RO_MAIN_PORT="${PORTS[3]}"
RO_UI_PORT="${PORTS[4]}"
AUTO_MAIN_PORT="${PORTS[5]}"
AUTO_UI_PORT="${PORTS[6]}"
SSO_UI_PORT="${PORTS[7]}"
SSO_IDP_PORT="${PORTS[8]}"
SSO_OFF_UI_PORT="${PORTS[9]}"
SSO_OFF_IDP_PORT="${PORTS[10]}"
SSO_MAIN_PORT="${PORTS[11]}"
SSO_OFF_MAIN_PORT="${PORTS[12]}"
TEN_MAIN_PORT="${PORTS[13]}"
TEN_UI_PORT="${PORTS[14]}"
TEN_IDP_PORT="${PORTS[15]}"
TEN_USER_IDP_PORT="${PORTS[16]}"
CONNECT_PORT="${PORTS[17]}"
CONNECT_IDP_PORT="${PORTS[18]}"

# The demo policy plus a destructive tool the policy allows outright and asks about once the
# run is tainted unless the call carries an approval, which the policy page's dry runs with
# stated run labels and a stated approval use, and a rule that reads the per-user day window
# of create_issue, for the lease page's user windows.
cp "$DEMO/policy.cedar" "$WORK/policy.cedar"
cat >> "$WORK/policy.cedar" <<'EOF'

// Console smoke test only (scripts/console-smoke.sh).
@id("smoke_permit_add_label")
permit(principal, action == Action::"github/add_label", resource);

@id("smoke_ask_add_label_on_tainted_run")
@obligation("approval")
forbid(principal, action == Action::"github/add_label", resource)
when { context.session.tainted && !context.approval.present };

// Reads the user's day window (never refuses), so the server keeps it and the lease page
// shows it under "User windows".
@id("smoke_user_day_window")
forbid(principal, action == Action::"github/create_issue", resource)
when { context.usage.user_window.day.calls > 1000000 };
EOF

# The demo config with its ports rewritten (as run.sh does) and that policy, plus the console,
# the catalog entry of the extra tool and root grants for two more users.
sed -e "s/18080/$MAIN_PORT/g" -e "s/13001/$MCP_PORT/g" \
    -e "s#examples/github-leak-demo/policy.cedar#$WORK/policy.cedar#" \
    "$DEMO/config.toml" > "$WORK/config.toml"
cat >> "$WORK/config.toml" <<EOF

# Destructive (not readonly): asked about on a tainted run by the smoke policy above.
[policy.catalog.github.add_label]
inputs = { repo = "string", label = "string" }

[admin_ui]
enabled = true
listen = "127.0.0.1:$UI_PORT"
allow_write = true

# Users whose chains the lease page's chain and user revocations act on.
[[root_grants]]
subject = "bob"
issuer = "https://idp.example"
agent = "assistant"
capabilities = ["github:*"]

[[root_grants]]
subject = "carol"
issuer = "https://idp.example"
agent = "assistant"
capabilities = ["github:*"]
EOF

# Named operators (tests/console/roles.test.cjs): a viewer, an operator, an operator whose
# entry expires in the future and a viewer whose entry has expired. The config holds only the
# SHA-256 of each token, which `attenuo admin operator hash` computes.
VIEWER_TOKEN="smoke-viewer-token"
OPERATOR_TOKEN="smoke-operator-token"
EXPIRING_TOKEN="smoke-expiring-operator-token"
EXPIRING_AT="2099-12-31T23:59:59Z"
EXPIRED_TOKEN="smoke-expired-viewer-token"
operator_entry() { # name role token [expires_at]
  local digest
  digest="$(printf '%s\n' "$3" | "$CLI_BIN" admin operator hash)"
  printf '\n[[admin.operators]]\nname = "%s"\nrole = "%s"\ntoken_sha256 = "%s"\n' "$1" "$2" "$digest"
  [ -z "${4:-}" ] || printf 'expires_at = "%s"\n' "$4"
}
{
  operator_entry vera viewer "$VIEWER_TOKEN"
  operator_entry otto operator "$OPERATOR_TOKEN"
  operator_entry tara operator "$EXPIRING_TOKEN" "$EXPIRING_AT"
  operator_entry gone viewer "$EXPIRED_TOKEN" "2020-01-01T00:00:00Z"
} >> "$WORK/config.toml"

# The read-only server: the same config on its own ports, with a console that cannot write,
# and an automatic prune without an archive directory (which needs a log in a file and a sink).
# Its signing key is created at start; the keys reload test uses it as a second key.
mkdir -p "$WORK/ro"
sed -e "s/18080/$RO_MAIN_PORT/g" -e "s/13001/$MCP_PORT/g" \
    -e "s#examples/github-leak-demo/policy.cedar#$DEMO/policy.cedar#" \
    -e "s#^sqlite_path = \":memory:\"#sqlite_path = \"$WORK/ro/audit.sqlite\"#" \
    -e "s#^\[issuer\]#[issuer]\nprivate_key_pem_path = \"$WORK/ro/issuer.pem\"#" \
    "$DEMO/config.toml" > "$WORK/config-ro.toml"
cat >> "$WORK/config-ro.toml" <<EOF

[audit.sink]
kind = "file"
path = "$WORK/ro/shipped.jsonl"

[audit.retention]
prune = "auto"
keep_seconds = 7776000

[admin_ui]
enabled = true
listen = "127.0.0.1:$RO_UI_PORT"
allow_write = false
EOF

# The auto server: the demo config on its own ports with its own copy of the policy, a signing
# key file, a log in a file, a sink, an automatic prune every second with an archive directory
# (nothing in the log is old enough, so each run is skipped), a console that writes, and the
# viewer operator.
AUTO="$WORK/auto"
mkdir -p "$AUTO/archive"
cp "$DEMO/policy.cedar" "$AUTO/policy.cedar"
sed -e "s/18080/$AUTO_MAIN_PORT/g" -e "s/13001/$MCP_PORT/g" \
    -e "s#examples/github-leak-demo/policy.cedar#$AUTO/policy.cedar#" \
    -e "s#^sqlite_path = \":memory:\"#sqlite_path = \"$AUTO/audit.sqlite\"#" \
    -e "s#^\[issuer\]#[issuer]\nprivate_key_pem_path = \"$AUTO/k1.pem\"#" \
    "$DEMO/config.toml" > "$AUTO/config.toml"
cat >> "$AUTO/config.toml" <<EOF

[audit.sink]
kind = "file"
path = "$AUTO/shipped.jsonl"

[audit.retention]
prune = "auto"
keep_seconds = 7776000
interval_seconds = 1
archive_dir = "$AUTO/archive"

[admin_ui]
enabled = true
listen = "127.0.0.1:$AUTO_UI_PORT"
allow_write = true
EOF
operator_entry vera viewer "$VIEWER_TOKEN" >> "$AUTO/config.toml"

# The sign-in servers (tests/console/signin.test.cjs): the demo config on loopback, with its
# log and console sessions in a database file, and `[admin_ui.oidc]` for the fake provider of
# examples/console_sso.rs. The browser reaches the
# console as http://localhost:<port>, which `redirect_uri` names: a `Secure` cookie comes back
# over plain HTTP to localhost only. The display name holds markup, which the page must show
# as text. "sso" allows the token form (break-glass) and maps its user to admin; "sso-off"
# does not allow it and maps its user to operator. The client secret is made here, at run time.
SSO_NAME='Ada <img src=x id=pwned> & <b>Admin</b>'
sso_config() { # dir ui_port idp_port allow_token_login main_port
  mkdir -p "$1"
  python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$1/client-secret"
  chmod 600 "$1/client-secret"
  sed -e "s/18080/$5/g" -e "s/13001/$MCP_PORT/g" \
      -e "s#examples/github-leak-demo/policy.cedar#$DEMO/policy.cedar#" \
      -e "s#^sqlite_path = \":memory:\"#sqlite_path = \"$1/audit.sqlite\"#" \
      "$DEMO/config.toml" > "$1/config.toml"
  cat >> "$1/config.toml" <<EOF

[admin_ui]
enabled = true
listen = "127.0.0.1:$2"
allow_write = true

[admin_ui.oidc]
issuer = "http://127.0.0.1:$3"
client_id = "attenuo-console"
client_secret_file = "$1/client-secret"
redirect_uri = "http://localhost:$2/admin/ui/callback"
scopes = ["openid", "profile", "groups"]
allow_token_login = $4

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-admins"
scope = "platform"
role = "admin"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-operators"
role = "operator"
EOF
}
sso_config "$WORK/sso" "$SSO_UI_PORT" "$SSO_IDP_PORT" true "$SSO_MAIN_PORT"
sso_config "$WORK/sso-off" "$SSO_OFF_UI_PORT" "$SSO_OFF_IDP_PORT" false "$SSO_OFF_MAIN_PORT"

# The tenancy server (tests/console/tenants.test.cjs): sign-in on, with the platform's mappings
# (console-admins: the platform's admin; console-viewers: the platform's viewer; staff: the
# default tenant's operator) and three
# tenants, each mapping its own group in its tenant.toml: alpha gives admin to team-alpha, beta
# gives viewer to team-beta, gamma gives admin to team-gamma, which the user is not in. The
# provider's user starts in staff, team-alpha and team-beta; the test adds console-admins
# through the provider's control route for the platform pages. Every
# tenant has the agent `planner` with the same secret, the users of the same identity provider
# (examples/mock_idp.rs, user alice), the upstream `github`, and an operator token of its own,
# which the test uses to fill and read the tenant over its routes. Each policy has ids of its
# own tenant and asks for an approval before delete_repo. The display names hold markup, which
# the page must show as text.
TEN="$WORK/tenancy"
mkdir -p "$TEN/tenants" "$TEN/keys"
python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$TEN/client-secret"
chmod 600 "$TEN/client-secret"
TEN_AGENT_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
TEN_AGENT_DIGEST="$(printf '%s' "$TEN_AGENT_SECRET" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
USER_IDP="http://127.0.0.1:$TEN_USER_IDP_PORT"
cat > "$TEN/config.toml" <<EOF
[server]
listen = "127.0.0.1:$TEN_MAIN_PORT"
public_url = "http://127.0.0.1:$TEN_MAIN_PORT"

[issuer]
issuer = "http://127.0.0.1:$TEN_MAIN_PORT"
audience = "attenuo"

[audit]
sqlite_path = "$TEN/audit.sqlite"

[admin]
token = "demo-admin-token"

[tenancy]
enabled = true
directory = "$TEN/tenants"
keys_directory = "$TEN/keys"
egress_allow = ["mcp.example.com", "127.0.0.1/32"]

[admin_ui]
enabled = true
listen = "127.0.0.1:$TEN_UI_PORT"
allow_write = true

[admin_ui.oidc]
issuer = "http://127.0.0.1:$TEN_IDP_PORT"
client_id = "attenuo-console"
client_secret_file = "$TEN/client-secret"
redirect_uri = "http://localhost:$TEN_UI_PORT/admin/ui/callback"
scopes = ["openid", "profile", "groups"]
tenant_claims = ["groups"]

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-admins"
scope = "platform"
role = "admin"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-viewers"
scope = "platform"
role = "viewer"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "staff"
tenant = "default"
role = "operator"
EOF
TEN_OPERATOR_TOKENS=""
for t in alpha beta gamma; do
  case "$t" in beta) role=viewer ;; *) role=admin ;; esac
  token="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  TEN_OPERATOR_TOKENS="$TEN_OPERATOR_TOKENS $t=$token"
  mkdir -p "$TEN/tenants/$t"
  cat > "$TEN/tenants/$t/policies.cedar" <<EOF
@id("$t-permit")
permit (principal, action, resource);

@id("$t-ask")
@obligation("approval")
forbid (principal, action, resource)
when { resource.name == "delete_repo" && !context.approval.present };
EOF
  cat > "$TEN/tenants/$t/tenant.toml" <<EOF
display_name = "Team $t <b>bold</b>"

[policy]
policies_path = "policies.cedar"
unknown_tools = "allow"

[[agents]]
id = "planner"
secret_sha256 = "$TEN_AGENT_DIGEST"

[[idps]]
issuer = "$USER_IDP"
client_ids = { planner = "agent-platform" }
allowed_algs = ["ES256"]

[[root_grants]]
issuer = "$USER_IDP"
agent = "planner"
capabilities = ["github:*"]

[[upstreams]]
name = "github"
url = "https://mcp.example.com/github"

[[operators]]
name = "ops"
role = "admin"
token_sha256 = "$(printf '%s\n' "$token" | "$CLI_BIN" admin operator hash)"

[[console_roles]]
claim = "groups"
value = "team-$t"
role = "$role"
EOF
done

"$FAKE_BIN" --port "$MCP_PORT" > "$WORK/fake-mcp.out" 2> "$WORK/fake-mcp.log" &
PIDS+=($!)
RUST_LOG=warn "$SERVER_BIN" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1 &
PIDS+=($!)
RUST_LOG=warn "$SERVER_BIN" --config "$WORK/config-ro.toml" > "$WORK/server-ro.log" 2>&1 &
PIDS+=($!)
RUST_LOG=warn "$SERVER_BIN" --config "$AUTO/config.toml" > "$WORK/server-auto.log" 2>&1 &
PIDS+=($!)
"$SSO_BIN" --config "$WORK/sso/config.toml" --idp-port "$SSO_IDP_PORT" \
    --name "$SSO_NAME" --group staff --group console-admins > "$WORK/idp-sso.log" 2>&1 &
PIDS+=($!)
"$SSO_BIN" --config "$WORK/sso-off/config.toml" --idp-port "$SSO_OFF_IDP_PORT" \
    --name "$SSO_NAME" --group console-operators > "$WORK/idp-sso-off.log" 2>&1 &
PIDS+=($!)
RUST_LOG=warn "$SERVER_BIN" --config "$WORK/sso/config.toml" > "$WORK/server-sso.log" 2>&1 &
PIDS+=($!)
RUST_LOG=warn "$SERVER_BIN" --config "$WORK/sso-off/config.toml" > "$WORK/server-sso-off.log" 2>&1 &
PIDS+=($!)
"$USER_IDP_BIN" --port "$TEN_USER_IDP_PORT" > "$WORK/user-idp.out" 2> "$WORK/user-idp.log" &
PIDS+=($!)
"$SSO_BIN" --config "$TEN/config.toml" --idp-port "$TEN_IDP_PORT" \
    --name "Tess <i>Tenant</i>" --group staff --group team-alpha \
    --group team-beta > "$WORK/idp-tenancy.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
  grep -q listening "$WORK/user-idp.out" 2>/dev/null && break
  sleep 0.1
done
RUST_LOG=warn "$TENANTS_BIN" --config "$TEN/config.toml" > "$WORK/server-tenancy.log" 2>&1 &
PIDS+=($!)

# The connect pages. The name holds markup, which the page must show as text.
CONNECT="$WORK/connect"
CONNECT_NAME='Ada <script>alert(1)</script>'
mkdir -p "$CONNECT"
for secret in client-secret tracker-secret; do
  python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$CONNECT/$secret"
  chmod 600 "$CONNECT/$secret"
done
cat > "$CONNECT/config.toml" <<EOF
[server]
listen = "127.0.0.1:$CONNECT_PORT"
public_url = "http://localhost:$CONNECT_PORT"

[issuer]
issuer = "http://localhost:$CONNECT_PORT"

[audit]
sqlite_path = "$CONNECT/audit.sqlite"

[[idps]]
issuer = "http://127.0.0.1:$CONNECT_IDP_PORT"
jwks_url = "http://127.0.0.1:$CONNECT_IDP_PORT/jwks"

[connect]
enabled = true

[[connect.sign_in]]
name = "company"
idp = "http://127.0.0.1:$CONNECT_IDP_PORT"
client_id = "attenuo-connect"
client_secret_path = "$CONNECT/client-secret"

[[upstream_providers]]
name = "tracker"
client_id = "attenuo-at-tracker"
client_secret_path = "$CONNECT/tracker-secret"
authorize_url = "http://127.0.0.1:$CONNECT_IDP_PORT/tool/authorize"
token_url = "http://127.0.0.1:$CONNECT_IDP_PORT/tool/token"
revoke_url = "http://127.0.0.1:$CONNECT_IDP_PORT/tool/revoke"
issuer = "http://127.0.0.1:$CONNECT_IDP_PORT/tool"

[[upstreams]]
name = "github"
url = "https://mcp.example.com/github"

[upstreams.credential]
kind = "user_connection"
provider = "tracker"
EOF
"$CONNECT_BIN" --config "$CONNECT/config.toml" --name "$CONNECT_NAME" \
    > "$WORK/connect.out" 2> "$WORK/server-connect.log" &
PIDS+=($!)

for _ in $(seq 1 100); do
  curl -sf -o /dev/null "http://127.0.0.1:$MAIN_PORT/healthz" \
    && curl -sf -o /dev/null "http://127.0.0.1:$UI_PORT/admin/ui/" \
    && curl -sf -o /dev/null "http://127.0.0.1:$RO_UI_PORT/admin/ui/" \
    && curl -sf -o /dev/null "http://127.0.0.1:$AUTO_UI_PORT/admin/ui/" \
    && curl -sf -o /dev/null "http://127.0.0.1:$SSO_UI_PORT/admin/ui/" \
    && curl -sf -o /dev/null "http://127.0.0.1:$SSO_OFF_UI_PORT/admin/ui/" \
    && curl -sf -o /dev/null "http://127.0.0.1:$TEN_UI_PORT/admin/ui/" \
    && grep -q listening "$WORK/connect.out" 2>/dev/null \
    && grep -q listening "$WORK/fake-mcp.out" 2>/dev/null && break
  sleep 0.1
done
for port in "$UI_PORT" "$RO_UI_PORT" "$AUTO_UI_PORT" "$SSO_UI_PORT" "$SSO_OFF_UI_PORT" "$TEN_UI_PORT"; do
  curl -sf -o /dev/null "http://127.0.0.1:$port/admin/ui/" || { echo "server on $port did not start" >&2; exit 1; }
done

SHOTS="${CONSOLE_SMOKE_SHOTS:-$WORK/screenshots}"
mkdir -p "$SHOTS"

# The CLI must not pick up a developer's own server or tokens.
unset ATTENUO_TOKEN ATTENUO_SERVER ATTENUO_ADMIN_TOKEN

start="$(date +%s)"
CONSOLE_SMOKE_SERVER="http://127.0.0.1:$MAIN_PORT" \
CONSOLE_SMOKE_UI="http://127.0.0.1:$UI_PORT" \
CONSOLE_SMOKE_RO_SERVER="http://127.0.0.1:$RO_MAIN_PORT" \
CONSOLE_SMOKE_RO_UI="http://127.0.0.1:$RO_UI_PORT" \
CONSOLE_SMOKE_RO_KEY="$WORK/ro/issuer.pem" \
CONSOLE_SMOKE_AUTO_SERVER="http://127.0.0.1:$AUTO_MAIN_PORT" \
CONSOLE_SMOKE_AUTO_UI="http://127.0.0.1:$AUTO_UI_PORT" \
CONSOLE_SMOKE_AUTO_DIR="$AUTO" \
CONSOLE_SMOKE_ADMIN_TOKEN="demo-admin-token" \
CONSOLE_SMOKE_CLI="$CLI_BIN" \
CONSOLE_SMOKE_SHOTS="$SHOTS" \
CONSOLE_SMOKE_VIEWER_TOKEN="$VIEWER_TOKEN" \
CONSOLE_SMOKE_OPERATOR_TOKEN="$OPERATOR_TOKEN" \
CONSOLE_SMOKE_EXPIRING_TOKEN="$EXPIRING_TOKEN" \
CONSOLE_SMOKE_EXPIRING_AT="$EXPIRING_AT" \
CONSOLE_SMOKE_EXPIRED_TOKEN="$EXPIRED_TOKEN" \
CONSOLE_SMOKE_SSO_UI="http://localhost:$SSO_UI_PORT" \
CONSOLE_SMOKE_SSO_SERVER="http://127.0.0.1:$SSO_MAIN_PORT" \
CONSOLE_SMOKE_SSO_OFF_UI="http://localhost:$SSO_OFF_UI_PORT" \
CONSOLE_SMOKE_CONNECT="http://localhost:$CONNECT_PORT" \
CONSOLE_SMOKE_CONNECT_NAME="$CONNECT_NAME" \
CONSOLE_SMOKE_CONNECT_IDP="http://127.0.0.1:$CONNECT_IDP_PORT" \
CONSOLE_SMOKE_SSO_NAME="$SSO_NAME" \
CONSOLE_SMOKE_SSO_IDP="http://127.0.0.1:$SSO_IDP_PORT" \
CONSOLE_SMOKE_TEN_UI="http://localhost:$TEN_UI_PORT" \
CONSOLE_SMOKE_TEN_SERVER="http://127.0.0.1:$TEN_MAIN_PORT" \
CONSOLE_SMOKE_TEN_IDP="http://127.0.0.1:$TEN_IDP_PORT" \
CONSOLE_SMOKE_TEN_USER_IDP="$USER_IDP" \
CONSOLE_SMOKE_TEN_AGENT_SECRET="$TEN_AGENT_SECRET" \
CONSOLE_SMOKE_TEN_OPERATOR_TOKENS="$TEN_OPERATOR_TOKENS" \
CONSOLE_SMOKE_TEN_DIR="$TEN/tenants" \
  node --test --test-concurrency=1 "$ROOT/tests/console/console.test.cjs" "$ROOT/tests/console/roles.test.cjs" \
    "$ROOT/tests/console/signin.test.cjs" "$ROOT/tests/console/tenants.test.cjs" \
    "$ROOT/tests/console/connect.test.cjs"
echo "console browser smoke test passed in $(( $(date +%s) - start ))s; screenshots in $SHOTS" >&2
