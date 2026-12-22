#!/usr/bin/env bash
# Console sign-in for a company that speaks only SAML, through Keycloak as a bridge, following
# docs/guides/console-saml-bridge.md.
#
#   scripts/live-saml-bridge-smoke.sh
#
# Starts one Keycloak in dev mode (pinned image, host network, 127.0.0.1 only) with two realms:
# `corp` plays the company's SAML identity provider, `bridge` is the bridge. The bridge is set up
# through Keycloak's admin API as the guide tells a reader to: a SAML identity provider
# `corp`, one group mapper per console group with sync mode "force", no session reuse, and an
# OIDC client `attenuo-console`. Then runs attenuo-server with the guide's [admin_ui.oidc] recipe
# (issuer, redirect URI and paths replaced) and drives a browser's part of the flow in Python:
# console, bridge, SAML request, login form at `corp`, SAML response, bridge, callback.
#
# Checks: the role from a group at `corp`; a user in no mapped group is refused; a step-up, and
# whether `corp` really asked for the password again, with "Force authentication" on and off; a
# group moved or removed at `corp` is seen at the next sign-in; what the bridge does with its own
# login session, with and without the guide's setting; a user disabled at `corp` gets no new
# sign-in, and loses an open session to the revoke route; a SAML response that the pinned
# certificate did not sign is refused.
#
# Not part of CI. Needs docker (the daemon running), curl and python3. Skips with exit status 0
# when docker is not available. Passwords and secrets are random per run and stay in the temp dir
# (mode 0700). Nothing leaves the machine except the image pull. Both realms are Keycloak, so
# this says nothing about another SAML provider.
#
# Environment:
#   KEYCLOAK_IMAGE       Keycloak image (default: the pinned 26.8.2 digest below)
#   ATTENUO_BIN_DIR=DIR  a prebuilt attenuo-server (default: cargo build)
#   GROUP_SYNC=IMPORT    set the group mappers to run only at the first sign-in; check 4 must fail
#   KEEP=1               keep the temp dir (logs, config)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# keycloak/keycloak:26.8.2 (Docker Hub), as in live-keycloak-smoke.sh.
KEYCLOAK_IMAGE="${KEYCLOAK_IMAGE:-keycloak/keycloak@sha256:c68e286cacd87b942ac1939a0a1481461109d6acd3a57dc496969a319a76bbf0}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "skip: docker is not available (no client, or the daemon is not running)"
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-saml-bridge-smoke.XXXXXX")"
chmod 700 "$WORK"
CONTAINER="attenuo-saml-bridge-smoke-$$"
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
    echo "saml bridge smoke test failed (exit $rc). Last server and Keycloak log lines:" >&2
    tail -n 10 "$WORK/server.log" 2>/dev/null >&2 || true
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
  cargo build -q -p attenuo-server
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi

GROUP_SYNC="${GROUP_SYNC:-FORCE}"
KC_PORT="$(free_port)"; OB_PORT="$(free_port)"; UI_PORT="$(free_port)"
KC="http://127.0.0.1:$KC_PORT"
CORP="$KC/realms/corp"; BRIDGE="$KC/realms/bridge"
CONSOLE="http://localhost:$UI_PORT"
rand > "$WORK/kc-admin.pw"; rand > "$WORK/user.pw"; rand > "$WORK/admin.token"

say "Keycloak: $KEYCLOAK_IMAGE"
KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat "$WORK/kc-admin.pw")" \
docker run -d --name "$CONTAINER" --network host \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD \
  "$KEYCLOAK_IMAGE" start-dev --http-port="$KC_PORT" --http-host=127.0.0.1 >/dev/null
for _ in $(seq 1 120); do
  curl -sf "$KC/realms/master" >/dev/null 2>&1 && break
  sleep 1
done
curl -sf "$KC/realms/master" >/dev/null || fail "Keycloak did not start"
docker logs "$CONTAINER" 2>&1 | grep -oE 'Keycloak [0-9.]+ on JVM' | head -n1

cat > "$WORK/kc.py" <<'EOF'
"""Keycloak's admin REST API: what the guide does by hand in the admin console."""
import json, os, urllib.error, urllib.parse, urllib.request

KC = os.environ["KC"]
_open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
_token = json.load(_open(f"{KC}/realms/master/protocol/openid-connect/token", urllib.parse.urlencode({
    "grant_type": "password", "client_id": "admin-cli", "username": "admin",
    "password": open(os.environ["KC_PW_FILE"]).read().strip()}).encode()))["access_token"]

def api(method, path, body=None):
    """One admin call. Returns the JSON answer, or the new object's id for a create."""
    req = urllib.request.Request(f"{KC}/admin/realms{path}", method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {_token}", "Content-Type": "application/json"})
    try:
        r = _open(req)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {path}: {e.code} {e.read().decode()}")
    text = r.read().decode()
    return json.loads(text) if text else (r.headers.get("Location") or "").rsplit("/", 1)[-1]

def get(path): return api("GET", path)
def user_id(name): return get(f"/corp/users?exact=true&username={name}")[0]["id"]
def group_id(name): return [g for g in get("/corp/groups") if g["name"] == name][0]["id"]
def join(user, group): api("PUT", f"/corp/users/{user_id(user)}/groups/{group_id(group)}")
def leave(user, group): api("DELETE", f"/corp/users/{user_id(user)}/groups/{group_id(group)}")
def enable(user, on):
    u = get(f"/corp/users/{user_id(user)}")
    u["enabled"] = on
    api("PUT", f"/corp/users/{u['id']}", u)

def bridge_step(provider):
    steps = get("/bridge/authentication/flows/browser/executions")
    return [e for e in steps if e.get("providerId") == provider][0]
def bridge_cookie_step(requirement):
    api("PUT", "/bridge/authentication/flows/browser/executions", {**bridge_step("auth-cookie"), "requirement": requirement})

def provider(**config):
    """Change settings of the bridge's SAML provider; returns the old values."""
    idp = get("/bridge/identity-provider/instances/corp")
    old = {k: idp["config"].get(k) for k in config}
    idp["config"].update(config)
    api("PUT", "/bridge/identity-provider/instances/corp", idp)
    return old
EOF
cat > "$WORK/setup.py" <<'EOF'
import os, re
from kc import *
from kc import _open

CORP, BRIDGE, CONSOLE = os.environ["CORP"], os.environ["BRIDGE"], os.environ["CONSOLE"]
PASSWORD = open(os.environ["PW_FILE"]).read().strip()
GROUPS = ["console-admins", "console-viewers"]

def certificate(realm):
    return re.search(r"X509Certificate>([^<]+)<", _open(f"{realm}/protocol/saml/descriptor").read().decode()).group(1)

# corp: the company's SAML identity provider.
api("POST", "", {"realm": "corp", "enabled": True})
api("POST", "", {"realm": "bridge", "enabled": True})
prop = lambda n: {"name": n, "protocol": "saml", "protocolMapper": "saml-user-property-mapper",
                  "config": {"attribute.name": n, "attribute.nameformat": "Basic", "user.attribute": n}}
api("POST", "/corp/clients", {
    "clientId": BRIDGE, "protocol": "saml", "redirectUris": [f"{BRIDGE}/broker/corp/endpoint"], "defaultClientScopes": [],
    "attributes": {"saml.assertion.signature": "true", "saml.server.signature": "true", "saml.client.signature": "true",
                   "saml.signing.certificate": certificate(BRIDGE), "saml.force.post.binding": "true",
                   "saml.authnstatement": "true", "saml_name_id_format": "persistent", "saml_force_name_id_format": "true"},
    "protocolMappers": [prop("email"), prop("firstName"), prop("lastName"),
        {"name": "groups", "protocol": "saml", "protocolMapper": "saml-group-membership-mapper",
         "config": {"attribute.name": "groups", "attribute.nameformat": "Basic", "single": "true", "full.path": "false"}}]})
for g in GROUPS:
    api("POST", "/corp/groups", {"name": g})
for name, group in [("alice", "console-admins"), ("bob", "console-viewers"), ("carol", None), ("dave", "console-viewers")]:
    api("POST", "/corp/users", {"username": name, "enabled": True, "email": f"{name}@example.com", "emailVerified": True,
        "firstName": name, "lastName": "Test", "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}]})
    if group:
        join(name, group)

# bridge: what the guide sets up. First the company's metadata is imported ("SAML entity
# descriptor"), then the settings the guide lists.
config = api("POST", "/bridge/identity-provider/import-config", {"providerId": "saml", "fromUrl": f"{CORP}/protocol/saml/descriptor"})
config.update({"entityId": BRIDGE, "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    "principalType": "SUBJECT", "postBindingResponse": "true", "postBindingAuthnRequest": "true", "allowCreate": "true",
    "wantAuthnRequestsSigned": "true", "wantAssertionsSigned": "true", "validateSignature": "true",
    "syncMode": "FORCE", "forceAuthn": "false"})
api("POST", "/bridge/identity-provider/instances", {"alias": "corp", "providerId": "saml", "enabled": True,
    "trustEmail": False, "firstBrokerLoginFlowAlias": "first broker login", "config": config})
mappers = "/bridge/identity-provider/instances/corp/mappers"
for g in GROUPS:
    api("POST", "/bridge/groups", {"name": g})
    api("POST", mappers, {"name": g, "identityProviderAlias": "corp", "identityProviderMapper": "saml-advanced-group-idp-mapper",
        "config": {"syncMode": os.environ["GROUP_SYNC"], "attributes": json.dumps([{"key": "groups", "value": g}]),
                   "are.attribute.values.regex": "false", "group": f"/{g}"}})
for a in ["email", "firstName", "lastName"]:
    api("POST", mappers, {"name": a, "identityProviderAlias": "corp", "identityProviderMapper": "saml-user-attribute-idp-mapper",
        "config": {"syncMode": "FORCE", "attribute.name": a, "user.attribute": a}})
# No reuse of the bridge's own login session, and straight to the company's sign-in page.
bridge_cookie_step("DISABLED")
api("POST", f"/bridge/authentication/executions/{bridge_step('identity-provider-redirector')['id']}/config",
    {"alias": "corp", "config": {"defaultProvider": "corp"}})
client = api("POST", "/bridge/clients", {"clientId": "attenuo-console", "protocol": "openid-connect", "publicClient": False,
    "standardFlowEnabled": True, "directAccessGrantsEnabled": False, "fullScopeAllowed": False,
    "redirectUris": [f"{CONSOLE}/admin/ui/callback"], "attributes": {"pkce.code.challenge.method": "S256"},
    "protocolMappers": [{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
        "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true",
                   "access.token.claim": "false", "userinfo.token.claim": "false"}}]})
fd = os.open(os.environ["SECRET_FILE"], os.O_WRONLY | os.O_CREAT, 0o600)
os.write(fd, get(f"/bridge/clients/{client}/client-secret")["value"].encode())
print("realms corp and bridge are set up")
EOF
export KC CORP BRIDGE CONSOLE GROUP_SYNC KC_PW_FILE="$WORK/kc-admin.pw" PW_FILE="$WORK/user.pw"
export SECRET_FILE="$WORK/console-client-secret" TOKEN_FILE="$WORK/admin.token" ADMIN="http://127.0.0.1:$OB_PORT"
export PYTHONPATH="$WORK" PYTHONDONTWRITEBYTECODE=1
say "realms: corp is the company's SAML identity provider, bridge is the bridge"
python3 "$WORK/setup.py"

say "attenuo-server with the guide's recipe"
python3 - "$ROOT/docs/guides/console-saml-bridge.md" "$BRIDGE" "$CONSOLE" "$WORK" "$UI_PORT" > "$WORK/config.toml" <<'EOF'
import re, sys
guide, bridge, console, work, port = sys.argv[1:]
recipe = re.search(r"```toml\n(\[admin_ui\]\n.*?)```", open(guide).read(), re.S).group(1)
for old, new in [("https://bridge.example.com/realms/bridge", bridge),
                 ("https://console.example.com", console),
                 ("/etc/attenuo/console-client-secret", f"{work}/console-client-secret"),
                 ("127.0.0.1:9101", f"127.0.0.1:{port}")]:
    assert old in recipe, old
    recipe = recipe.replace(old, new)
# A step-up is due after 1 second, so that this script does not wait for minutes.
print(recipe.replace("[admin_ui.oidc]\n", "[admin_ui.oidc]\nstep_up_max_age_seconds = 1\n"))
EOF
sed 's/^/  /' "$WORK/config.toml"
echo 'permit(principal, action, resource) when { false };' > "$WORK/policy.cedar"
cat >> "$WORK/config.toml" <<EOF

[server]
listen = "127.0.0.1:$OB_PORT"

[issuer]
issuer = "http://127.0.0.1:$OB_PORT"
audience = "attenuo"

[policy]
policies_path = "$WORK/policy.cedar"

[audit]
sqlite_path = "$WORK/attenuo.sqlite"

[admin]
token = "$(cat "$WORK/admin.token")"
EOF
chmod 600 "$WORK/config.toml"
RUST_LOG=info "$BIN/attenuo-server" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 100); do
  curl -sf "http://127.0.0.1:$OB_PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -sf "http://127.0.0.1:$OB_PORT/healthz" >/dev/null || fail "server did not start"

# --- the browser -------------------------------------------------------------------------------
cat > "$WORK/browser.py" <<'EOF'
"""A browser's part of the flow: cookies, redirects, auto-submitted SAML forms, the login form."""
import base64, html, http.cookiejar, json, os, re, urllib.error, urllib.parse, urllib.request

CONSOLE, CORP, BRIDGE = os.environ["CONSOLE"], os.environ["CORP"], os.environ["BRIDGE"]
PASSWORD = open(os.environ["PW_FILE"]).read().strip()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                              urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def send(self, url, data=None, headers=None, method=None):
        # A browser sends Secure cookies to http://localhost and 127.0.0.1; urllib does not.
        for c in self.jar:
            c.secure = False
        req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        try:
            r = self.op.open(req)
        except urllib.error.HTTPError as e:
            r = e
        return r.status, r.headers, r.read().decode()

    def follow(self, url, user):
        """Go on until the console answers. Returns what happened."""
        out = {"password_asked": 0, "saml_responses": 0, "saml_requests": 0, "error": None,
               "force_authn": None}
        data = None
        for _ in range(25):
            status, headers, body = self.send(url, data)
            data = None
            if status in (301, 302, 303):
                url = urllib.parse.urljoin(url, headers["Location"])
                if url.split("?")[0] == f"{CONSOLE}/admin/ui/":
                    return out
                continue
            if url.startswith(CONSOLE):
                out["error"] = re.sub(r"\s+", " ", re.sub("<[^>]+>", " ", body)).strip()[:300]
                return out
            form = re.search(r"<form[^>]*>.*?</form>", body, re.S | re.I)
            if form and re.search(r'name="SAML(Request|Response)"', form.group(0), re.I):
                kind = "saml_responses" if re.search('name="SAMLResponse"', form.group(0), re.I) else "saml_requests"
                out[kind] += 1
                fields = dict(self.fields(form.group(0)))
                if "SAMLRequest" in fields:
                    request = base64.b64decode(fields["SAMLRequest"]).decode()
                    out["force_authn"] = 'ForceAuthn="true"' in request
                url = html.unescape(re.search(r'action="([^"]+)"', form.group(0), re.I).group(1))
                data = urllib.parse.urlencode(fields).encode()
                continue
            login = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', body)
            if login:
                action = html.unescape(login.group(1))
                assert action.startswith(CORP), f"a login form that is not the company's: {action}"
                if out["password_asked"]:
                    out["error"] = "corp refused the sign-in"
                    return out
                out["password_asked"] += 1
                url = action
                data = urllib.parse.urlencode({"username": user, "password": PASSWORD, "credentialId": ""}).encode()
                continue
            text = re.search(r'id="kc-error-message".*?<p[^>]*>(.*?)</p>', body, re.S)
            title = re.search(r"<title>(.*?)</title>", body, re.S)
            out["error"] = (text or title).group(1).strip() if (text or title) else body[:300]
            out["at"] = url.split("?")[0]
            return out
        raise SystemExit("too many steps")

    @staticmethod
    def fields(form):
        for tag in re.findall(r"<input[^>]*>", form, re.I):
            n, v = re.search(r'name="([^"]*)"', tag, re.I), re.search(r'value="([^"]*)"', tag, re.I | re.S)
            if n:
                yield html.unescape(n.group(1)), html.unescape(v.group(1)) if v else ""

    def sign_in(self, user):
        return self.follow(f"{CONSOLE}/admin/ui/login", user)

    def whoami(self):
        status, _, body = self.send(f"{CONSOLE}/admin/whoami")
        return status, json.loads(body)

    def post(self, path):
        csrf = self.whoami()[1].get("csrf_token", "")
        status, _, body = self.send(f"{CONSOLE}{path}", b"{}", {
            "Origin": CONSOLE, "Content-Type": "application/json", "X-Attenuo-CSRF": csrf}, "POST")
        return status, json.loads(body)

    def step_up(self, user):
        status, body = self.post("/admin/ui/step-up")
        assert status == 200, (status, body)
        return self.follow(body["authorization_url"], user)

    def forget_console(self):
        """Drop the console's cookies only: the console session is gone, the logins are not."""
        for c in list(self.jar):
            if c.domain.startswith("localhost"):
                self.jar.clear(c.domain, c.path, c.name)
EOF
cat > "$WORK/checks.py" <<'EOF'
import json, os, re, time, urllib.request
from browser import Browser, CONSOLE
from kc import *

def ok(text): print(f"ok   {text}", flush=True)
def say(text): print(f"\n== {text}", flush=True)
def wait_for_step_up(): time.sleep(2.5)   # step_up_max_age_seconds is 1 here

def signed_in(b, user, role, asked=1):
    r = b.sign_in(user)
    assert r["error"] is None, r
    status, who = b.whoami()
    assert (status, who["role"], who["auth"]) == (200, role, "session"), (status, who)
    assert asked is None or r["password_asked"] == asked, r
    return r, who

say("1. sign-in through SAML, and the role from a group at the company")
alice = Browser()
r, who = signed_in(alice, "alice", "admin")
assert r["saml_requests"] >= 1 and r["saml_responses"] >= 1, r
ok(f"alice, in console-admins at corp: role admin; SAML request and response posted; issuer {who['sso']['issuer']}")
bob = Browser()
signed_in(bob, "bob", "viewer")
ok("bob, in console-viewers: role viewer")
r = Browser().sign_in("carol")
assert r["error"] and "console_login_no_role" in r["error"], r
ok("carol, in no console group: refused, console_login_no_role")

say("2. step-up reaches the company")
alice.forget_console()
r, _ = signed_in(alice, "alice", "admin", asked=0)
assert r["force_authn"] is False, r
ok("a plain sign-in again: no ForceAuthn in the SAML request, corp reuses its own login")
wait_for_step_up()
status, body = alice.post("/admin/policies/reload")
assert (status, body.get("code")) == (401, "step_up_required"), (status, body)
r = alice.step_up("alice")
assert r["error"] is None and r["force_authn"] is True and r["password_asked"] == 1, r
status, body = alice.post("/admin/policies/reload")
assert status == 200, (status, body)
ok("a policy reload needs a step-up: Keycloak sends ForceAuthn, corp asks for the password, the reload works")

say("3. with Force authentication on")
provider(forceAuthn="true")
alice.forget_console()
r, _ = signed_in(alice, "alice", "admin", asked=1)
assert r["force_authn"] is True, r
ok("a plain sign-in: corp asks for the password every time")
provider(forceAuthn="false")

say("4. groups at the company are read at every sign-in")
leave("alice", "console-admins"); join("alice", "console-viewers")
alice.forget_console()
signed_in(alice, "alice", "viewer", asked=None)
ok("alice moved from console-admins to console-viewers: the next sign-in is a viewer")
leave("alice", "console-viewers")
alice.forget_console()
r = alice.sign_in("alice")
assert r["error"] and "console_login_no_role" in r["error"], r
ok("alice taken out of both groups: refused, console_login_no_role")
join("alice", "console-admins")
alice.forget_console()
signed_in(alice, "alice", "admin", asked=None)

say("5. a person who left: disabled at the company")
dave = Browser()
signed_in(dave, "dave", "viewer")
enable("dave", False)
status, who = dave.whoami()
assert status == 200, status
ok("dave's open console session still works after corp disabled him: attenuo is not told")
req = urllib.request.Request(f"{os.environ['ADMIN']}/admin/console/sessions/revoke",
    data=json.dumps({"sub": who["sso"]["sub"]}).encode(), method="POST",
    headers={"Authorization": "Bearer " + open(os.environ["TOKEN_FILE"]).read().strip(), "Content-Type": "application/json"})
answer = json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req))
assert answer["revoked"] == 1, answer
assert dave.whoami()[0] == 401
ok("the revoke route with his sub at the bridge ends it at once")
dave.forget_console()
r = dave.sign_in("dave")
assert r["error"], r
ok(f"a new sign-in from the same browser is refused at corp ({r['error']})")
# The same with the bridge as Keycloak ships it: its own login session is reused.
bridge_cookie_step("ALTERNATIVE")
enable("dave", True)
dave = Browser()
signed_in(dave, "dave", "viewer")
enable("dave", False)
dave.forget_console()
r = dave.sign_in("dave")
assert r["error"] is None and r["password_asked"] == 0 and r["saml_requests"] == 0, r
ok("with the bridge's Cookie step left on, a disabled dave DOES get a new session, and corp is never asked")
bridge_cookie_step("DISABLED")
dave.forget_console()
r = dave.sign_in("dave")
assert r["error"], r
ok("with the Cookie step off again he is refused")

say("6. a SAML response signed with another key")
wrong = re.search(r"X509Certificate>([^<]+)<", urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
    os.environ["BRIDGE"] + "/protocol/saml/descriptor").read().decode()).group(1)
old = provider(signingCertificate=wrong)
r = Browser().sign_in("bob")
assert r["error"] and r["saml_responses"] >= 1, r
ok(f"the bridge refuses it ({r['error']})")
provider(**old)
signed_in(Browser(), "bob", "viewer")
ok("with the company's certificate back, bob signs in")
EOF
python3 "$WORK/checks.py"
echo
echo "saml bridge smoke test passed"
