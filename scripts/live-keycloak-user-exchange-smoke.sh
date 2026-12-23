#!/usr/bin/env bash
# A call to an MCP server as the user, through attenuo and a real Keycloak, set up by the steps
# of docs/guides/per-user-credentials.md (PR 4 of docs/design/per-user-credentials-plan.md).
#
#   scripts/live-keycloak-user-exchange-smoke.sh
#
# Starts one Keycloak in dev mode (pinned image, host network, 127.0.0.1 only) with two realms,
# and sets it up with kcadm.sh inside the container. In `acme` the users sign in for attenuo,
# with the authorization-code flow (the login form is posted as a browser would). `corp` is the
# broker: an identity provider of type "JWT Authorization Grant" that reads attenuo's keys from
# attenuo's JWKS address, the client `attenuo-proxy`, one optional client scope with an audience
# mapper for each of two MCP servers, and users linked by their `sub` of `acme`.
#
# Then runs attenuo-server with the guide's configuration (the TOML is read from the guide, its
# addresses replaced, and a second upstream and `max_cache_seconds = 30` added), and two small
# MCP servers of this script. They know the caller by the token alone: they check its signature
# against the keys of `corp` with openssl, and `iss`, `aud` and `exp`, answer 401 to any other
# token, and tell the `sub` they saw.
#
# Each case prints one line, and a case that is not as expected fails the script: two users as
# themselves at both servers, also at the same time; one audience in each token; a user who is
# not linked; an answer with the token in it; a user who is disabled in `corp` (the script waits
# 30 seconds once) and one who is disabled in `acme`; the audit records and the metrics; and no
# token, statement or client secret in the server's log, the audit export and what the agent gets.
#
# Not part of CI. Needs docker (the daemon running), curl, python3 and openssl. Skips with exit
# status 0 when docker is not available. The passwords, client secrets and agent secret are
# random per run and stay in the temp dir (mode 0700), with the tokens the MCP servers got.
# kcadm.sh inside the container takes the passwords as arguments, which other local users can
# read in `ps` while it runs; run it on a machine you do not share, or accept that for these
# throwaway, loopback-only credentials. Nothing leaves the machine except the image pull.
#
# Environment:
#   KEYCLOAK_IMAGE       Keycloak image (default: the pinned 26.8.2 digest below)
#   ATTENUO_BIN_DIR=DIR  prebuilt attenuo-server and attenuo (default: cargo build)
#   KEEP=1               keep the temp dir (logs, config, tokens)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# keycloak/keycloak:26.8.2 (Docker Hub), the digest scripts/live-keycloak-smoke.sh pins.
KEYCLOAK_IMAGE="${KEYCLOAK_IMAGE:-keycloak/keycloak@sha256:c68e286cacd87b942ac1939a0a1481461109d6acd3a57dc496969a319a76bbf0}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "skip: docker is not available (no client, or the daemon is not running)"
  exit 0
fi

umask 077
WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-keycloak-user-exchange.XXXXXX")"
CONTAINER="attenuo-keycloak-user-exchange-$$"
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
    echo "keycloak user exchange smoke test failed (exit $rc). Last server and Keycloak log lines:" >&2
    tail -n 10 "$WORK/server.log" >&2 2>/dev/null || true
    docker logs --tail 10 "$CONTAINER" >&2 2>/dev/null || true
  fi
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

say() { printf '\n== %s\n' "$*"; }
fail() { echo "!! $*" >&2; exit 1; }
rand() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

if [ -n "${ATTENUO_BIN_DIR:-}" ]; then
  BIN="$ATTENUO_BIN_DIR"
else
  echo "building..." >&2
  cargo build -q -p attenuo-server -p attenuo-cli
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi

KC_PORT="$(free_port)"; OB_PORT="$(free_port)"; METRICS_PORT="$(free_port)"
JIRA_PORT="$(free_port)"; CRM_PORT="$(free_port)"
KC="http://127.0.0.1:$KC_PORT"
ATTENUO="http://127.0.0.1:$OB_PORT"
JIRA_URL="http://127.0.0.1:$JIRA_PORT/mcp"; CRM_URL="http://127.0.0.1:$CRM_PORT/mcp"
REDIRECT="http://127.0.0.1:$(free_port)/callback"   # never served: the code is read off the redirect
rand > "$WORK/kc-admin.pw"; rand > "$WORK/user.pw"; rand > "$WORK/planner.secret"; rand > "$WORK/admin.token"

# --- Keycloak ----------------------------------------------------------------------------------
say "Keycloak: $KEYCLOAK_IMAGE"
KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat "$WORK/kc-admin.pw")" \
docker run -d --name "$CONTAINER" --network host \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD \
  -e LIQUIBASE_ANALYTICS_ENABLED=false \
  "$KEYCLOAK_IMAGE" start-dev --http-port="$KC_PORT" --http-host=127.0.0.1 >/dev/null
for _ in $(seq 1 120); do
  curl -sf "$KC/realms/master" >/dev/null 2>&1 && break
  sleep 1
done
curl -sf "$KC/realms/master" >/dev/null || fail "Keycloak did not start"
docker logs "$CONTAINER" 2>&1 | grep -oE 'Keycloak [0-9.]+ on JVM' | head -n1

kc() { docker exec "$CONTAINER" /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server "$KC" --realm master --user admin \
  --password "$(cat "$WORK/kc-admin.pw")" >/dev/null 2>&1

say "realm acme: where the users sign in (kcadm.sh)"
# A run lives no longer than the ID token it began with, 5 minutes by default.
kc create realms -s realm=acme -s enabled=true -s accessTokenLifespan=1800
ID="$(kc create clients -r acme -s clientId=planner -s protocol=openid-connect -s publicClient=false \
  -s standardFlowEnabled=true -s directAccessGrantsEnabled=false -s "redirectUris=[\"$REDIRECT\"]" -i)"
kc get "clients/$ID/client-secret" -r acme --fields value --format csv --noquotes > "$WORK/acme-client.secret"
new_user() {  # realm, name -> writes the id, which is the user's `sub` in that realm
  kc create users -r "$1" -s username="$2" -s enabled=true -s email="$2@example.com" \
    -s emailVerified=true -s firstName="$2" -s lastName=Test -i > "$WORK/$1-$2.sub"
}
for user in alice bob carol; do
  new_user acme "$user"
  kc set-password -r acme --username "$user" --new-password "$(cat "$WORK/user.pw")"
done

say "realm corp: the broker, by the steps of the guide (kcadm.sh)"
kc create realms -s realm=corp -s enabled=true
echo "steps 1 to 4: the provider, the client, the linked users"
kc create identity-provider/instances -r corp -s alias=attenuo -s providerId=jwt-authorization-grant \
  -s enabled=true -s "config.issuer=$ATTENUO" -s config.useJwksUrl=true \
  -s "config.jwksUrl=$ATTENUO/.well-known/jwks.json" -s config.jwtAuthorizationGrantEnabled=true \
  -s config.jwtAuthorizationGrantAllowedClockSkew=5
PROXY_ID="$(kc create clients -r corp -s clientId=attenuo-proxy -s protocol=openid-connect \
  -s publicClient=false -s standardFlowEnabled=false -s directAccessGrantsEnabled=false \
  -s 'attributes."oauth2.jwt.authorization.grant.enabled"=true' \
  -s 'attributes."oauth2.jwt.authorization.grant.idp"=attenuo' -i)"
kc get "clients/$PROXY_ID/client-secret" -r corp --fields value --format csv --noquotes > "$WORK/broker.secret"
for user in alice bob carol; do new_user corp "$user"; done
link() {  # name in both realms
  kc create "users/$(cat "$WORK/corp-$1.sub")/federated-identity/attenuo" -r corp \
    -s userId="$(cat "$WORK/acme-$1.sub")" -s userName="$1"
}
link alice; link bob   # and not carol, though she has an account in corp
echo "steps 5 to 9: one optional scope for each MCP server, and nothing else"
# Roles that would name more servers in `aud` if the client kept Keycloak's defaults.
for server in jira-mcp payroll-mcp; do
  ID="$(kc create clients -r corp -s clientId="$server" -s standardFlowEnabled=false -i)"
  kc create "clients/$ID/roles" -r corp -s name=writer
  kc add-roles -r corp --uusername alice --cclientid "$server" --rolename writer
done
new_scope() {  # name, "client" or "custom", the audience
  local id
  id="$(kc create client-scopes -r corp -s name="$1" -s protocol=openid-connect \
    -s 'attributes."include.in.token.scope"=true' -i)"
  kc create "client-scopes/$id/protocol-mappers/models" -r corp -s name=audience \
    -s protocol=openid-connect -s protocolMapper=oidc-audience-mapper \
    -s "config.\"included.$2.audience\"=$3" -s 'config."access.token.claim"=true'
  kc update "clients/$PROXY_ID/optional-client-scopes/$id" -r corp
}
new_scope jira client jira-mcp
new_scope crm custom "$CRM_URL"
kc update "clients/$PROXY_ID" -r corp -s fullScopeAllowed=false
kc get client-scopes -r corp --fields id,name --format csv --noquotes > "$WORK/scopes.csv"
for name in roles profile email; do
  kc delete "clients/$PROXY_ID/default-client-scopes/$(sed -n "s/,$name\$//p" "$WORK/scopes.csv")" -r corp
done

# --- the MCP servers ---------------------------------------------------------------------------
cat > "$WORK/mcp.py" <<'PY'
# An MCP server that knows its caller by the token alone. Writes each request it gets, with the
# token, to <name>.jsonl.
import base64, http.server, json, subprocess, sys, tempfile, threading, time, urllib.request

name, port, audience, realm, work = sys.argv[1:]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
lock = threading.Lock()


def raw(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def public_key(kid):
    """The signing key of the realm with this kid, as PEM."""
    keys = json.load(opener.open(f"{realm}/protocol/openid-connect/certs"))["keys"]
    [cert] = [k["x5c"][0] for k in keys if k["kid"] == kid and (k["use"], k["alg"]) == ("sig", "RS256")]
    pem = f"-----BEGIN CERTIFICATE-----\n{cert}\n-----END CERTIFICATE-----\n"
    return subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=pem.encode(),
                          check=True, capture_output=True).stdout


def claims_of(token):
    """The claims of a good token. Raises for any other."""
    header, payload, signature = token.split(".")
    head = json.loads(raw(header))
    if head["alg"] != "RS256":
        raise ValueError("alg")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for file, data in (("key", public_key(head["kid"])), ("sig", raw(signature)),
                           ("input", f"{header}.{payload}".encode())):
            with open(f"{tmp}/{file}", "wb") as f:
                f.write(data)
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{tmp}/key", "-signature",
                        f"{tmp}/sig", f"{tmp}/input"], check=True, capture_output=True)
    claims = json.loads(raw(payload))
    named = claims.get("aud")
    if claims["iss"] != realm or claims["exp"] <= time.time():
        raise ValueError("iss or exp")
    if audience not in (named if isinstance(named, list) else [named]):
        raise ValueError("aud")
    return claims


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        kind, _, token = self.headers.get("Authorization", "").partition(" ")
        try:
            claims = claims_of(token) if kind == "Bearer" else None
        except Exception:
            claims = None
        tool = message.get("params", {}).get("name")
        with lock, open(f"{work}/{name}.jsonl", "a") as f:
            f.write(json.dumps({"tool": tool, "token": token, "claims": claims}) + "\n")
        if claims is None:
            return self.answer(401, {"error": "invalid_token"})
        text = token if tool == "echo_token" else f"{name} sees {claims['sub']}"
        self.answer(200, {"jsonrpc": "2.0", "id": message.get("id"),
                          "result": {"content": [{"type": "text", "text": text}]}})

    def answer(self, status, body):
        body = json.dumps(body).encode()
        self.send_response(status)
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer error="invalid_token"')
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 64


Server(("127.0.0.1", int(port)), Handler).serve_forever()
PY
touch "$WORK/jira.jsonl" "$WORK/crm.jsonl"
python3 -I "$WORK/mcp.py" jira "$JIRA_PORT" jira-mcp "$KC/realms/corp" "$WORK" 2> "$WORK/jira.log" &
PIDS+=($!)
python3 -I "$WORK/mcp.py" crm "$CRM_PORT" "$CRM_URL" "$KC/realms/corp" "$WORK" 2> "$WORK/crm.log" &
PIDS+=($!)

# --- attenuo-server ----------------------------------------------------------------------------
say "attenuo-server, with the configuration of the guide"
python3 -I - "$ROOT/docs/guides/per-user-credentials.md" > "$WORK/config.toml" \
  "https://idp.example.com" "$KC/realms/acme" \
  "https://sso.example.com/realms/corp" "$KC/realms/corp" \
  "https://jira-mcp.example.com/mcp" "$JIRA_URL" \
  "/etc/attenuo/broker.secret" "$WORK/broker.secret" <<'PY'
import re, sys
guide, *pairs = sys.argv[1:]
section = open(guide).read().split("## Set up attenuo\n")[1].split("\n## ")[0]
recipe = re.search(r"```toml\n(.*?)```", section, re.S).group(1)
for old, new in zip(pairs[::2], pairs[1::2]):
    assert old in recipe, f"the guide's configuration has no {old}"
    recipe = recipe.replace(old, new)
assert "example.com" not in recipe
recipe, brokers = re.subn(r"(?m)^client_secret_path = .*$", r"\g<0>\nmax_cache_seconds = 30", recipe)
assert brokers == 1
print(recipe)
PY
sed 's/^/  /' "$WORK/config.toml"
cat > "$WORK/policy.cedar" <<'EOF'
@id("everyone_may_ask_who_they_are")
permit(principal, action in [Action::"jira/whoami", Action::"jira/echo_token", Action::"crm/whoami"], resource);
EOF
cat >> "$WORK/config.toml" <<EOF
[[upstreams]]
name = "crm"
url = "$CRM_URL"

[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "crm"

[server]
listen = "127.0.0.1:$OB_PORT"

[issuer]
issuer = "$ATTENUO"
audience = "attenuo"
max_ttl_seconds = 1800

[policy]
policies_path = "$WORK/policy.cedar"

[policy.catalog.jira]
whoami = { readonly = true }
echo_token = { readonly = true }
delete_all = {}

[policy.catalog.crm]
whoami = { readonly = true }

[audit]
sqlite_path = ":memory:"

[metrics]
enabled = true
listen = "127.0.0.1:$METRICS_PORT"

[admin]
token = "$(cat "$WORK/admin.token")"

[[root_grants]]
issuer = "$KC/realms/acme"
agent = "planner"
capabilities = ["jira:*", "crm:*"]

[[agents]]
id = "planner"
secret_sha256 = "$(tr -d '\n' < "$WORK/planner.secret" | sha256sum | cut -d' ' -f1)"

[dev]
allow_root_mint = false
EOF
RUST_LOG=debug "$BIN/attenuo-server" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
  curl -sf "$ATTENUO/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -sf "$ATTENUO/healthz" >/dev/null || fail "attenuo-server did not start"

# --- the cases ---------------------------------------------------------------------------------
cat > "$WORK/cases.py" <<'PY'
import base64, concurrent.futures, html, http.cookiejar, json, re, sys, time
import urllib.error, urllib.parse, urllib.request

work, part, kc, attenuo, metrics, redirect, jira, crm = sys.argv[1:]
urls = {"jira": jira, "crm": crm}
audiences = {"jira": "jira-mcp", "crm": crm}
local = urllib.request.ProxyHandler({})
opener = urllib.request.build_opener(local)
bad = []


def read(name):
    with open(f"{work}/{name}") as f:
        return f.read().strip()


def case(name, good, seen=""):
    print(f"ok   {name}" if good else f"FAIL {name}: {seen}", flush=True)
    if not good:
        bad.append(name)


def finish():
    sys.exit("not as expected: " + "; ".join(bad) if bad else 0)


def login(user):
    """An ID token for `user`: the authorization-code flow, with the login form posted."""
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    jar = http.cookiejar.CookieJar()
    browser = urllib.request.build_opener(local, urllib.request.HTTPCookieProcessor(jar), NoRedirect)
    oidc = f"{kc}/realms/acme/protocol/openid-connect"
    page = browser.open(f"{oidc}/auth?" + urllib.parse.urlencode({
        "client_id": "planner", "response_type": "code", "scope": "openid",
        "redirect_uri": redirect, "state": "s", "nonce": "n"})).read().decode()
    action = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page).group(1)
    # Keycloak marks its cookies Secure. A browser sends them to http://127.0.0.1 all the same.
    for cookie in jar:
        cookie.secure = False
    try:
        browser.open(html.unescape(action), urllib.parse.urlencode(
            {"username": user, "password": read("user.pw"), "credentialId": ""}).encode())
        sys.exit("the login did not redirect")
    except urllib.error.HTTPError as e:
        if e.code not in (302, 303):
            raise
        code = urllib.parse.parse_qs(urllib.parse.urlparse(e.headers["Location"]).query)["code"][0]
    return json.load(browser.open(f"{oidc}/token", urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect,
        "client_id": "planner", "client_secret": read("acme-client.secret")}).encode()))["id_token"]


def start_run(user):
    """A run of the agent `planner` that `user` started: the token attenuo gives for a login."""
    asked = urllib.request.Request(f"{attenuo}/token", urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": login(user),
        "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
        "scope": "jira:* crm:*"}).encode())
    basic = base64.b64encode(f"planner:{read('planner.secret')}".encode()).decode()
    asked.add_header("Authorization", f"Basic {basic}")
    with open(f"{work}/{user}.run", "w") as f:
        f.write(json.load(opener.open(asked))["access_token"])


def post(url, token, tool):
    """(status, body) of one tool call."""
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}}
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with opener.open(urllib.request.Request(url, json.dumps(message).encode(), headers)) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


def call(user, server, tool="whoami"):
    """What the agent gets, in short: the text of the tool, or "status reason"."""
    status, headers, body = post(f"{attenuo}/mcp/{server}", read(f"{user}.run"), tool)
    with open(f"{work}/agent.txt", "a") as f:
        f.write(json.dumps([user, server, tool, status, headers]) + "\n" + body + "\n")
    answer = json.loads(body)
    if "result" in answer:
        return answer["result"]["content"][0]["text"]
    return f"{status} {answer['error'].get('data', {}).get('reason')}"


def sees(server, user):
    return f"{server} sees {read(f'corp-{user}.sub')}"


def seen_by(server):
    """The requests this MCP server got so far."""
    return [json.loads(line) for line in read(f"{server}.jsonl").splitlines()]


def counted(metric):
    for line in opener.open(metrics).read().decode().splitlines():
        if line.startswith(metric + " "):
            return float(line.rsplit(" ", 1)[1])
    return None


def tokens(outcome):
    return tuple(counted(f'attenuo_upstream_user_tokens_total{{upstream="{s}",outcome="{outcome}"}}')
                 for s in ("jira", "crm"))


def main():
    for user in ("alice", "bob", "carol"):
        start_run(user)

    # The first calls of all, so the tokens are fetched while others wait for them.
    asked = [(user, server) for user in ("alice", "bob") for server in ("jira", "crm")] * 5
    with concurrent.futures.ThreadPoolExecutor(len(asked)) as pool:
        answers = list(pool.map(lambda a: call(*a), asked))
    wrong = [(*a, got) for a, got in zip(asked, answers) if got != sees(a[1], a[0])]
    case("alice and bob, both servers, 20 calls at once: each is seen as themselves", not wrong, wrong)
    case("one token for each user and server (metric)", tokens("fetched") == (2, 2), tokens("fetched"))
    for user in ("alice", "bob"):
        for server in ("jira", "crm"):
            got = call(user, server)
            case(f"{user} at {server}: seen as {user} of corp", got == sees(server, user), got)

    for server in ("jira", "crm"):
        good = [r["claims"] for r in seen_by(server) if r["claims"]]
        got = {json.dumps([c.get("aud"), c.get("scope")]) for c in good}
        case(f"every token at {server} has aud {audiences[server]} and nothing else",
             got == {json.dumps([audiences[server], server])}, got)
        extra = {"realm_access", "resource_access", "email", "name", "preferred_username"} & {k for c in good for k in c}
        case(f"no role, name or email address in a token at {server}", good and not extra, extra)
    if bad:
        return   # there may be no good token to go on with

    held = {s: seen_by(s)[-1]["token"] for s in urls}
    for server, other in (("jira", "crm"), ("crm", "jira")):
        got = (post(urls[server], held[server], "whoami")[0], post(urls[other], held[server], "whoami")[0])
        case(f"the token for {server}, sent past attenuo: good at {server}, 401 at {other}", got == (200, 401), got)
    head, body, signature = held["jira"].split(".")
    changed = f"{head}.{body}.{'A' if signature[0] != 'A' else 'B'}{signature[1:]}"
    got = [post(urls["jira"], t, "whoami")[0] for t in (changed, read("alice.run"), None)]
    case("a changed signature, attenuo's own token and no token: 401 at jira", got == [401] * 3, got)

    before = [len(seen_by(s)) for s in urls]
    got = [call("carol", s) for s in urls]
    case("carol, who is not linked: 502 upstream_user_refused at both",
         got == ["502 upstream_user_refused"] * 2, got)
    got = call("alice", "jira", "delete_all")
    case("a tool the policy does not allow: policy_deny", got.endswith(" policy_deny"), got)
    after = [len(seen_by(s)) for s in urls]
    case("none of that reached an MCP server", before == after, (before, after))
    case("the refusals are counted (metric)", tokens("user_refused") == (1, 1), tokens("user_refused"))

    got = call("alice", "jira", "echo_token")
    case("an answer with the token in it: withheld, 502 upstream_invalid_response",
         seen_by("jira")[-1]["tool"] == "echo_token" and got == "502 upstream_invalid_response", got)
    got = counted("attenuo_proxy_upstream_credential_echoes_total")
    case("the withheld answer is counted (metric)", got == 1, got)


def before_block():
    got = [call("bob", s) for s in urls]
    case("bob, just before he is disabled in corp: served", got == [sees(s, "bob") for s in urls], got)


def after_block(at):
    print("seen bob, just after:", ", ".join(call("bob", s) for s in urls), flush=True)
    time.sleep(max(0, at + 30 - time.time()))
    before = [len(seen_by(s)) for s in urls]
    got = [call("bob", s) for s in urls]
    case("bob, max_cache_seconds after he was disabled: 502 upstream_user_refused at both",
         got == ["502 upstream_user_refused"] * 2, got)
    got = call("bob", "jira", "delete_all")
    case("bob's run still has its policy: policy_deny for the other tool", got.endswith(" policy_deny"), got)
    after = [len(seen_by(s)) for s in urls]
    case("none of that reached an MCP server", before == after, (before, after))

    first = next(r["token"] for r in seen_by("jira") if (r["claims"] or {}).get("sub") == read("corp-alice.sub"))
    got = call("alice", "jira")
    case("alice's run, begun before she was disabled in acme, goes on", got == sees("jira", "alice"), got)
    case("with a newer token than her first", seen_by("jira")[-1]["token"] != first, "the same token")


def records():
    rows = [json.loads(line) for line in read("audit.jsonl").splitlines()]
    found = [r["record"] for r in rows if r.get("type") == "entry"]
    calls = [r for r in found if r.get("kind", "decision") == "decision" and r["server"] in urls]
    allowed = [r for r in calls if r["decision"] == "allow"]
    kinds = {r.get("upstream_credential") for r in allowed}
    case("every allowed call has upstream_credential user_exchange in its audit record",
         kinds == {"user_exchange"}, kinds)
    users = {r["originating_subject"] for r in allowed}
    case("and names the user of acme", users == {read(f"acme-{u}.sub") for u in ("alice", "bob", "carol")}, users)


def secrets():
    got = [r["token"] for s in urls for r in seen_by(s) if r["claims"]]
    secret = read("broker.secret")
    got += [read(f"{user}.run") for user in ("alice", "bob", "carol")]
    known = {t.split(".")[2] for t in got} | {secret} | {
        base64.b64encode(f"attenuo-proxy:{secret}".encode()).decode()}

    def found(text):
        hits = sum(value in text for value in known)
        for start in re.findall(r"eyJ[\w-]{12,}", text):
            plain = base64.urlsafe_b64decode(start[:len(start) // 4 * 4])
            hits += b"attenuo-user+jwt" in plain or f"{kc}/realms/corp".encode() in plain
        return hits

    statement = base64.urlsafe_b64encode(b'{"typ":"attenuo-user+jwt","alg":"EdDSA"}').decode()
    shown = [found(got[0]), found(statement), found(f"client_secret={secret}")]
    for name in ("server.log", "audit.jsonl", "agent.txt"):
        text = read(name)
        case(f"no token, statement or client secret in {name} ({len(text.splitlines())} lines)",
             all(shown) and len(text) > 1000 and not found(text), (shown, len(text), found(text)))


if part == "main":
    main()
elif part == "before":
    before_block()
elif part.startswith("after="):
    after_block(float(part[6:]))
else:
    records()
    secrets()
finish()
PY
cases() {
  python3 -I "$WORK/cases.py" "$WORK" "$1" "$KC" "$ATTENUO" "http://127.0.0.1:$METRICS_PORT/metrics" \
    "$REDIRECT" "$JIRA_URL" "$CRM_URL"
}
say "the users, the servers and the tokens"
cases main
say "users who are disabled while their run is alive"
kc update "users/$(cat "$WORK/acme-alice.sub")" -r acme -s enabled=false
cases before
kc update "users/$(cat "$WORK/corp-bob.sub")" -r corp -s enabled=false
cases "after=$(date +%s.%N)"
say "the records and the logs"
export ATTENUO_SERVER="$ATTENUO"
ATTENUO_ADMIN_TOKEN="$(cat "$WORK/admin.token")"; export ATTENUO_ADMIN_TOKEN
"$BIN/attenuo" audit verify
"$BIN/attenuo" audit export --out "$WORK/audit.jsonl" >/dev/null
cases records
echo "keycloak user exchange smoke test passed"
