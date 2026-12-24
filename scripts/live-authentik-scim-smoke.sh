#!/usr/bin/env bash
# The console's SCIM endpoint with a real identity provider: authentik, following
# docs/guides/console-scim/authentik.md.
#
#   scripts/live-authentik-scim-smoke.sh
#
# Starts one authentik (server, worker and a Postgres; pinned images, host network, 127.0.0.1
# only) and sets it up through its admin API as the guide tells a reader to: an OAuth2/OpenID
# provider for sign-in, a SCIM provider as the backchannel provider of the same application, and
# access to the application by a group. Then runs attenuo-server with the guide's config and drives
# a browser's part of the sign-in in Python.
#
# Checks: nobody signs in before the first sync; then each person gets the role of their group; a
# person taken out of a group, switched off, deleted, or taken out of the group that has the
# application loses an open session, and the others keep theirs; a person who loses the application
# with a group that is not sent keeps the session until the next full sync, also when they are
# switched off meanwhile; a person who gets the application has an account after the next full sync,
# and not before; a group that is renamed at authentik has its new name at attenuo, and one that is
# deleted ends the sessions of its members; a full sync that changes nothing and a person put into
# one more group end no session; a switch-off and a removal from a group that are made while attenuo
# is down arrive after it is back; after a restore of an older database a full sync makes both again.
#
# Not part of CI. Needs docker (the daemon running) and python3, and about five minutes.
# Skips with exit status 0 when docker is not available. Passwords and tokens are random per run
# and stay in the temp dir (mode 0700); the containers get theirs through docker's environment.
# authentik's update check, analytics, error reports and avatars from the internet are off, so after
# the image pulls nothing should leave the machine. This says nothing about another identity
# provider.
#
# Environment:
#   AUTHENTIK_IMAGE      authentik image (default: the pinned 2026.11.1 digest below)
#   POSTGRES_IMAGE       Postgres image for authentik (default: the pinned digest below)
#   ATTENUO_BIN_DIR=DIR  a prebuilt attenuo-server (default: cargo build)
#   KEEP=1               keep the temp dir (logs, config, databases)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# authentik/server:2026.11.1 (Docker Hub).
AUTHENTIK_IMAGE="${AUTHENTIK_IMAGE:-authentik/server@sha256:14657b22a2a406c7f33bf4884c6bef5ae69ac328fd9e8df183adccd9b28f1c9d}"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "skip: docker is not available (no client, or the daemon is not running)"
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-authentik-scim-smoke.XXXXXX")"
chmod 700 "$WORK"
NAME="attenuo-authentik-scim-smoke-$$"
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

cleanup() {
  local rc=$?
  [ -s "$WORK/server.pid" ] && kill -KILL "$(cat "$WORK/server.pid")" 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo >&2
    echo "authentik scim smoke test failed (exit $rc). Last server and worker log lines:" >&2
    tail -n 10 "$WORK/server.log" 2>/dev/null >&2 || true
    docker logs --tail 10 "$NAME-worker" 2>&1 | cut -c1-300 >&2 || true
  fi
  docker rm -f -v "$NAME-worker" "$NAME-server" "$NAME-postgres" >/dev/null 2>&1 || true
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

say() { printf '\n== %s\n' "$*"; }
fail() { echo "!! $*" >&2; exit 1; }
rand() { od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; }
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

if [ -n "${ATTENUO_BIN_DIR:-}" ]; then
  BIN="$ATTENUO_BIN_DIR"
else
  echo "building..." >&2
  cargo build -q -p attenuo-server
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi

PG_PORT="$(free_port)"; AK_PORT="$(free_port)"; MAIN_PORT="$(free_port)"; UI_PORT="$(free_port)"
SCIM_PORT="$(free_port)"; METRICS_PORT="$(free_port)"
export AK="http://127.0.0.1:$AK_PORT" CONSOLE="http://localhost:$UI_PORT" MAIN="http://127.0.0.1:$MAIN_PORT"
export METRICS="http://127.0.0.1:$METRICS_PORT/metrics" SCIM_URL="http://127.0.0.1:$SCIM_PORT/scim/v2" SERVER_BIN="$BIN/attenuo-server" WORK
for name in postgres authentik-key authentik-admin authentik-api user admin scim; do rand > "$WORK/$name.secret"; done
secret() { cat "$WORK/$1.secret"; }

say "authentik: $AUTHENTIK_IMAGE"
POSTGRES_PASSWORD="$(secret postgres)" \
docker run -d --name "$NAME-postgres" --network host -e POSTGRES_PASSWORD \
  -e POSTGRES_USER=authentik -e POSTGRES_DB=authentik \
  "$POSTGRES_IMAGE" -c listen_addresses=127.0.0.1 -c port="$PG_PORT" >/dev/null

authentik() { # server|worker, HTTP port
  AUTHENTIK_POSTGRESQL__PASSWORD="$(secret postgres)" AUTHENTIK_SECRET_KEY="$(secret authentik-key)" \
  AUTHENTIK_BOOTSTRAP_PASSWORD="$(secret authentik-admin)" AUTHENTIK_BOOTSTRAP_TOKEN="$(secret authentik-api)" \
  docker run -d --name "$NAME-$1" --network host \
    -e AUTHENTIK_POSTGRESQL__PASSWORD -e AUTHENTIK_SECRET_KEY \
    -e AUTHENTIK_BOOTSTRAP_PASSWORD -e AUTHENTIK_BOOTSTRAP_TOKEN \
    -e AUTHENTIK_BOOTSTRAP_EMAIL=admin@example.com \
    -e AUTHENTIK_POSTGRESQL__HOST=127.0.0.1 -e AUTHENTIK_POSTGRESQL__PORT="$PG_PORT" \
    -e AUTHENTIK_POSTGRESQL__USER=authentik -e AUTHENTIK_POSTGRESQL__NAME=authentik \
    -e AUTHENTIK_WEB__BASE_URL="$AK" -e AUTHENTIK_LISTEN__HTTP="127.0.0.1:$2" \
    -e AUTHENTIK_LISTEN__HTTPS="127.0.0.1:$(free_port)" -e AUTHENTIK_LISTEN__METRICS="127.0.0.1:$(free_port)" \
    -e AUTHENTIK_DISABLE_UPDATE_CHECK=true -e AUTHENTIK_DISABLE_STARTUP_ANALYTICS=true \
    -e AUTHENTIK_ERROR_REPORTING__ENABLED=false \
    "$AUTHENTIK_IMAGE" "$1" >/dev/null
}
authentik server "$AK_PORT"
authentik worker "$(free_port)"

cat > "$WORK/policies.cedar" <<'EOF'
@id("read")
permit (principal, action, resource);
EOF
cat > "$WORK/attenuo.toml" <<EOF
[server]
listen = "127.0.0.1:$MAIN_PORT"

[issuer]
issuer = "http://127.0.0.1:$MAIN_PORT"
audience = "attenuo"

[policy]
policies_path = "$WORK/policies.cedar"

[audit]
sqlite_path = "$WORK/attenuo.sqlite"

[admin]
token = "$(secret admin)"

[metrics]
enabled = true
listen = "127.0.0.1:$METRICS_PORT"

[admin_ui]
enabled = true
listen = "127.0.0.1:$UI_PORT"

[admin_ui.oidc]
issuer = "$AK/application/o/attenuo-console/"
client_id = "attenuo-console"
client_secret_file = "$WORK/console-client-secret"
redirect_uri = "$CONSOLE/admin/ui/callback"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-admins"
role = "admin"

[[admin_ui.oidc.roles]]
claim = "groups"
value = "console-viewers"
role = "viewer"

[admin_ui.scim]
listen = "127.0.0.1:$SCIM_PORT"
name = "authentik"
join_claim = "sub"
unknown_accounts = "refuse"

[[admin_ui.scim.tokens]]
token_sha256 = "$(printf %s "$(secret scim)" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
EOF

cat > "$WORK/ak.py" <<'EOF'
"""authentik's admin API: what the guide does by hand in the admin interface."""
import json, os, time, urllib.error, urllib.request

AK, WORK = os.environ["AK"], os.environ["WORK"]
_open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

def secret(name): return open(f"{WORK}/{name}.secret").read().strip()

def call(method, url, token, body=None):
    req = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"})
    with _open(req, timeout=60) as r:
        text = r.read().decode()
    return json.loads(text) if text else None

def api(method, path, body=None):
    try:
        return call(method, f"{AK}/api/v3{path}", secret("authentik-api"), body)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {path}: {e.code} {e.read().decode()[:1000]}")

def one(path):
    found = api("GET", path)["results"]
    assert len(found) == 1, (path, len(found))
    return found[0]
def user(name): return one(f"/core/users/?username={name}")["pk"]
def group(name): return one(f"/core/groups/?name={name}")["pk"]
def join(u, g): api("POST", f"/core/groups/{group(g)}/add_user/", {"pk": user(u)})
def leave(u, g): api("POST", f"/core/groups/{group(g)}/remove_user/", {"pk": user(u)})
def enable(u, on): api("PATCH", f"/core/users/{user(u)}/", {"is_active": on})
def rename(g, name): api("PATCH", f"/core/groups/{group(g)}/", {"name": name})

def full_sync():
    """The full sync that authentik makes every few hours, now."""
    status = f"/providers/scim/{one('/providers/scim/')['pk']}/sync/status/"
    before = api("GET", status).get("last_successful_sync")
    job = one("/tasks/schedules/?actor_name=authentik.providers.scim.tasks.scim_sync")
    api("POST", f"/tasks/schedules/{job['id']}/send/")
    for _ in range(120):
        time.sleep(0.5)
        now = api("GET", status)
        if not now["is_running"] and now.get("last_successful_sync") not in (None, before):
            return
    raise SystemExit("the full sync did not end")
EOF
cat > "$WORK/setup.py" <<'EOF'
import os, sys, urllib.error
from ak import *

for _ in range(300):  # the first start makes the database and the default flows
    try:
        flows = api("GET", "/flows/instances/?slug=default-provider-authorization-implicit-consent")["results"]
        maps = api("GET", "/propertymappings/provider/scim/?managed=goauthentik.io/providers/scim/group")["results"]
        logout = api("GET", "/flows/instances/?slug=default-provider-invalidation-flow")["results"]
        keys = api("GET", "/crypto/certificatekeypairs/?has_key=true")["results"]
        if flows and maps and logout and keys:
            break
    except (urllib.error.URLError, OSError, SystemExit):  # refused, or not made yet
        pass
    time.sleep(1)
else:
    raise SystemExit("authentik did not start")
print("authentik", api("GET", "/admin/version/")["version_current"])
api("PATCH", "/admin/settings/", {"avatars": "initials"})  # else it asks gravatar.com

mapping = lambda kind, name: one(f"/propertymappings/provider/{kind}/?managed=goauthentik.io/providers/{name}")["pk"]
def person(name, *groups):
    pk = api("POST", "/core/users/", {"username": name, "name": f"{name.title()} Test",
        "email": f"{name}@example.com", "is_active": True, "type": "internal"})["pk"]
    api("POST", f"/core/users/{pk}/set_password/", {"password": secret("user")})
    for g in groups:
        join(name, g)

for g in ("console-users", "contractors", "console-admins", "console-viewers"):
    api("POST", "/core/groups/", {"name": g})
person("alice", "console-users", "console-admins")
for name in ("bob", "carol", "dave", "erin"):
    person(name, "console-users", "console-viewers")
person("frank", "contractors", "console-viewers")  # contractors has the application and is not sent

login = api("POST", "/providers/oauth2/", {"name": "attenuo-console", "client_type": "confidential",
    "client_id": "attenuo-console", "grant_types": ["authorization_code"], "signing_key": keys[0]["pk"],
    "authorization_flow": flows[0]["pk"], "invalidation_flow": logout[0]["pk"],
    "redirect_uris": [{"matching_mode": "strict", "url": f"{os.environ['CONSOLE']}/admin/ui/callback"}],
    "property_mappings": [mapping("scope", f"oauth2/scope-{s}") for s in ("openid", "email", "profile")]})
with open(os.open(f"{WORK}/console-client-secret", os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
    f.write(login["client_secret"])
api("POST", "/providers/scim/", {"name": "attenuo-accounts", "url": os.environ["SCIM_URL"],
    "token": secret("scim"), "exclude_users_service_account": True,
    "property_mappings": [mapping("scim", "scim/user")], "property_mappings_group": [mapping("scim", "scim/group")],
    "group_filters": [group(g) for g in ("console-users", "console-admins", "console-viewers")]})
app = api("POST", "/core/applications/", {"name": "Attenuo console", "slug": "attenuo-console",
    "provider": login["pk"]})  # the check adds the SCIM provider, after it tried without it
for order, g in enumerate(("console-users", "contractors")):
    api("POST", "/policies/bindings/", {"target": app["pk"], "group": group(g), "order": order})
EOF
cat > "$WORK/browser.py" <<'EOF'
"""A browser's part of the sign-in: cookies, redirects, and authentik's pages through the API
that they use."""
import http.cookiejar, json, os, re, urllib.error, urllib.parse, urllib.request
from ak import AK, secret

CONSOLE = os.environ["CONSOLE"]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None

class Browser:
    def __init__(self, name):
        self.name, self.jar = name, http.cookiejar.CookieJar()
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect).open

    def send(self, url, body=None, headers=None):
        for c in self.jar:
            c.secure = False  # a browser sends Secure cookies to loopback, urllib does not
        try:
            r = self.open(urllib.request.Request(url, data=body, headers=headers or {}), timeout=60)
        except urllib.error.HTTPError as e:
            r = e
        return r.status, r.headers, r.read().decode()

    def flow(self, url):
        """One flow of authentik. Returns where it leads, or what stopped it."""
        parts = urllib.parse.urlsplit(url)
        slug = parts.path.strip("/").split("/")[-1]
        api = f"{AK}/api/v3/flows/executor/{slug}/?" + urllib.parse.urlencode({"query": parts.query})
        answer = None
        for _ in range(8):
            headers = {"Accept": "application/json"}
            if answer is not None:
                csrf = next((c.value for c in self.jar if c.name == "authentik_csrf"), "")
                headers |= {"Content-Type": "application/json", "X-authentik-CSRF": csrf, "Referer": url, "Origin": AK}
            status, _, body = self.send(api, None if answer is None else json.dumps(answer).encode(), headers)
            if status in (301, 302, 303):
                answer = None
                continue
            page = json.loads(body)
            kind = page.get("component")
            if page.get("response_errors"):
                return None, json.dumps(page["response_errors"])
            if kind == "xak-flow-redirect":
                return urllib.parse.urljoin(AK, page["to"]), None
            if kind == "ak-stage-identification":
                answer = {"component": kind, "uid_field": self.name}
                if page.get("password_fields"):
                    answer["password"] = secret("user")
            elif kind == "ak-stage-password":
                answer = {"component": kind, "password": secret("user")}
            elif kind == "ak-stage-user-login":
                answer = {"component": kind, "remember_me": False}
            else:
                return None, f"{kind}: {body[:400]}"
        return None, "too many steps"

    def sign_in(self):
        """Sign in to the console. Returns None, or what stopped it."""
        url = f"{CONSOLE}/admin/ui/login"
        for _ in range(20):
            if urllib.parse.urlsplit(url).path.startswith("/if/flow/"):
                url, stopped = self.flow(url)
                if stopped:
                    return f"authentik: {stopped}"
                continue
            status, headers, body = self.send(url)
            if status not in (301, 302, 303):
                return f"{status} at {url.split('?')[0]}: {re.sub('<[^>]+>', ' ', body)[:400]}"
            url = urllib.parse.urljoin(url, headers["Location"])
            if url.split("?")[0] == f"{CONSOLE}/admin/ui/":
                return None
        return "too many redirects"

    def whoami(self):
        status, _, body = self.send(f"{CONSOLE}/admin/whoami")
        return status, json.loads(body)
EOF
cat > "$WORK/checks.py" <<'EOF'
import atexit, glob, os, shutil, subprocess, time, urllib.request
from ak import *
from browser import Browser

MAIN = os.environ["MAIN"]
SERVER = None
ALL = ["console-admins", "console-users", "console-viewers"]
ADMIN, VIEWER = ["console-admins", "console-users"], ["console-users", "console-viewers"]

def read(url):
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=5) as r:
        return r.read().decode()

def start():
    global SERVER
    log = open(f"{WORK}/server.log", "a")
    SERVER = subprocess.Popen([os.environ["SERVER_BIN"], "--config", f"{WORK}/attenuo.toml"], stdout=log, stderr=log)
    open(f"{WORK}/server.pid", "w").write(str(SERVER.pid))
    for _ in range(150):
        assert SERVER.poll() is None, "attenuo-server did not start"
        try:
            read(f"{MAIN}/healthz")
            return
        except OSError:
            time.sleep(0.2)
    raise SystemExit("attenuo-server does not answer")
def stop():
    SERVER.terminate()
    try:
        SERVER.wait(30)
    except subprocess.TimeoutExpired:
        SERVER.kill()
        SERVER.wait()
    os.remove(f"{WORK}/server.pid")
atexit.register(lambda: SERVER and SERVER.poll() is None and stop())

def say(text): print(f"\n== {text}", flush=True)
def ok(text): print(f"   ok  {text}", flush=True)
def admin(path): return call("GET", f"{MAIN}{path}", secret("admin"))
def account(name):
    """What attenuo has of the person: the state and the groups. None without an account."""
    found = [a for a in admin("/admin/console/accounts?limit=1000")["accounts"] if a["user_name"] == name]
    return found and (found[0]["state"], sorted(g["display_name"] for g in found[0]["groups"])) or None
def calls():
    """How many SCIM calls about one person attenuo has answered since its start."""
    return sum(float(line.rsplit(" ", 1)[1]) for line in read(os.environ["METRICS"]).splitlines()
               if line.startswith("attenuo_http_requests_total{") and 'route="/scim/v2/Users/{id}"' in line)
def groups(): return sorted(g["display_name"] for g in admin("/admin/console/groups?limit=1000")["groups"])

def wait(what, done, seconds=60):
    """Until `done()`; authentik sends a change on its own a moment after it was made."""
    began = time.monotonic()
    while not done():
        assert time.monotonic() - began < seconds, f"not in {seconds} s: {what}"
        time.sleep(0.2)
    return time.monotonic() - began
def signed_in(name, role):
    b = Browser(name)
    stopped = b.sign_in()
    assert stopped is None, stopped
    status, who = b.whoami()
    assert (status, who["role"]) == (200, role), who
    return b
def refused(name, why):
    stopped = Browser(name).sign_in()
    assert stopped and why in stopped, (name, why, stopped)
def is_open(b):
    kept = list(b.jar)
    status, body = b.whoami()
    for c in kept:  # attenuo clears the cookie of an ended session. Step 8 asks with it again
        b.jar.set_cookie(c)
    assert status == 200 or (status, body["code"]) == (401, "console_session_invalid"), (status, body)
    return status == 200
def ends(b, what):
    ok(f"{what}: the open session ended after {wait(what, lambda: not is_open(b)):.1f} s")

say("1. the first sync")
start()
assert account("alice") is None, "authentik synced before it was asked to"
refused("alice", "console_account_unknown")
ok("before it alice is refused, console_account_unknown")
api("PATCH", f"/core/applications/attenuo-console/", {"backchannel_providers": [one("/providers/scim/")["pk"]]})
full_sync()
wait("the accounts and groups", lambda: groups() == ALL and account("alice") == ("active", ADMIN)
     and all(account(n) == ("active", VIEWER) for n in ("bob", "carol", "dave", "erin"))
     and account("frank") == ("active", ["console-viewers"]))
alice, bob, carol = signed_in("alice", "admin"), signed_in("bob", "viewer"), signed_in("carol", "viewer")
assert account("akadmin") is None, "a person without the application was sent"
ok("everyone with the application has an account, and signs in with the role of their group")
before = calls()
full_sync()
wait("the calls of the sync", lambda: calls() >= before + 6)  # one for each person
time.sleep(2)
assert all(map(is_open, (alice, bob, carol)))
ok(f"a full sync that changes nothing ends no session ({calls() - before:.0f} calls about people)")

say("2. taken out of a group")
leave("bob", "console-viewers")
ends(bob, "bob out of console-viewers")
assert is_open(alice) and is_open(carol)
refused("bob", "console_login_no_role")
join("bob", "console-viewers")
wait("bob in his group again", lambda: account("bob") == ("active", VIEWER))
bob = signed_in("bob", "viewer")
ok("his next sign-in has no role, and works again once he is back in the group")

say("3. switched off")
enable("bob", False)
ends(bob, "bob switched off")
assert account("bob")[0] == "inactive"
assert is_open(alice) and is_open(carol)
refused("bob", "Invalid password")
enable("bob", True)
wait("bob active again", lambda: account("bob")[0] == "active")
bob = signed_in("bob", "viewer")
ok("switched on again he signs in")

say("4. a group gets another name")
rename("console-viewers", "console-readers")
wait("the new name", lambda: groups() == ["console-admins", "console-readers", "console-users"])
wait("the sessions of its members end", lambda: not is_open(bob) and not is_open(carol))
assert is_open(alice)
ok("attenuo has the new name, and the sessions of the members ended")
refused("bob", "console_login_no_role")
rename("console-readers", "console-viewers")
wait("the old name", lambda: groups() == ALL)
bob, carol = signed_in("bob", "viewer"), signed_in("carol", "viewer")
ok("the new name has no role mapping; with the old name they sign in")

say("5. the application taken away")
leave("carol", "console-users")
ends(carol, "carol out of console-users, which has the application and is sent")
refused("carol", "Permission denied")
time.sleep(5)
assert account("carol") == ("active", ["console-viewers"]), account("carol")
ok("before a full sync her account is still active")
full_sync()
wait("her account goes", lambda: account("carol")[0] == "deleted")
assert is_open(bob) and is_open(alice)
ok("the full sync deletes it")
join("carol", "console-users")
wait("she is in the group again at authentik", lambda: user("carol") in one("/core/groups/?name=console-users")["users"])
time.sleep(5)
assert account("carol")[0] == "deleted", account("carol")
refused("carol", "console_account_inactive")
full_sync()
wait("she has an account again", lambda: account("carol") == ("active", VIEWER))
signed_in("carol", "viewer")
ok("with the application again she can sign in after the next full sync, and not before")
frank = signed_in("frank", "viewer")
leave("frank", "contractors")
refused("frank", "Permission denied")
enable("frank", False)
time.sleep(10)
assert is_open(frank) and account("frank") == ("active", ["console-viewers"]), account("frank")
ok("frank out of a group that is not sent, then switched off: nothing changes at attenuo, his session is open")
full_sync()
wait("his account goes", lambda: account("frank")[0] == "deleted")
assert not is_open(frank) and is_open(bob) and is_open(alice)
ok("the full sync ends his session and deletes his account")

say("6. deleted")
dave = signed_in("dave", "viewer")
api("DELETE", f"/core/users/{user('dave')}/")
ends(dave, "dave deleted")
wait("his account goes", lambda: account("dave")[0] == "deleted")
assert is_open(bob) and is_open(alice)

say("7. attenuo is down when a person is switched off")
stop()
for f in glob.glob(f"{WORK}/attenuo.sqlite*"):
    shutil.copy(f, f"{f}.before")
enable("bob", False)
leave("erin", "console-viewers")
time.sleep(3)
start()
took = wait("authentik tries again", lambda: account("bob")[0] == "inactive" and account("erin") == ("active", ["console-users"]), 240)
assert not is_open(bob) and is_open(alice)
ok(f"{took:.0f} s after the start bob is blocked, and erin is out of her group")

say("8. an older database is restored")
stop()
for f in glob.glob(f"{WORK}/attenuo.sqlite*"):
    if not f.endswith(".before"):
        os.remove(f)
for f in glob.glob(f"{WORK}/attenuo.sqlite*.before"):
    shutil.copy(f, f.removesuffix(".before"))
start()
assert account("bob")[0] == "active" and account("erin") == ("active", VIEWER)
assert is_open(bob) and is_open(alice)
ok("it has bob as active, with his session, and erin in her group")
full_sync()
wait("bob blocked again", lambda: account("bob")[0] == "inactive")
wait("erin out of her group again", lambda: account("erin") == ("active", ["console-users"]))
assert not is_open(bob) and is_open(alice)
ok("a full sync blocks him again, and takes her out again")

say("9. put into a group, and a group deleted")
join("erin", "console-viewers")
join("alice", "console-viewers")
wait("both in the group", lambda: account("erin") == ("active", VIEWER) and account("alice") == ("active", ALL))
erin = signed_in("erin", "viewer")
assert is_open(alice)
ok("alice put into one more group keeps her session")
api("DELETE", f"/core/groups/{group('console-admins')}/")
ends(alice, "the group console-admins deleted")
wait("the group goes", lambda: groups() == VIEWER)
assert is_open(erin)
EOF

say "set up authentik"
python3 "$WORK/setup.py" || fail "authentik could not be set up"
python3 "$WORK/checks.py"
echo
echo "authentik scim smoke test passed"
