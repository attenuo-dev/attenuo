#!/usr/bin/env bash
# Asks a real Keycloak how it treats the statement ADR-0046 wants attenuo to sign (PR 0 of
# docs/design/per-user-credentials-plan.md).
#
#   scripts/live-keycloak-exchange-probe.sh
#
# Starts Keycloak in dev mode (pinned image, host network, 127.0.0.1 only) and sets it up with
# kcadm.sh inside the container: realm `corp`, an identity provider of type "JWT Authorization
# Grant" that reads its keys from a JWKS this script serves on loopback, a confidential client
# `attenuo-proxy` that may use the grant, one (`other-client`) that may not, and three users
# linked to that provider: alice, bob, and carol, who is disabled. An Ed25519 key is made for
# the run, and openssl signs the assertions. No attenuo binary is built or run: this checks
# Keycloak, not attenuo.
#
# Each case prints Keycloak's status, OAuth error code and description. A case with an expected
# answer fails the script when the answer differs. Cases marked "seen" have none: their answer
# is what the design has to live with.
#
# Not part of CI. Needs docker (the daemon running), curl, python3 and openssl 3. Skips with
# exit status 0 when docker is not available. The admin password, the signing key and the
# client secrets are random per run and stay in the temp dir (mode 0700). kcadm.sh inside the
# container takes the admin password as an argument, which other local users can read in `ps`
# while it runs; run it on a machine you do not share, or accept that for these throwaway,
# loopback-only credentials. Nothing leaves the machine except the image pull.
#
# Environment:
#   KEYCLOAK_IMAGE  Keycloak image (default: the pinned 26.8.2 digest below)
#   KEEP=1          keep the temp dir

set -euo pipefail

# keycloak/keycloak:26.8.2 (Docker Hub), the digest scripts/live-keycloak-smoke.sh pins.
KEYCLOAK_IMAGE="${KEYCLOAK_IMAGE:-keycloak/keycloak@sha256:c68e286cacd87b942ac1939a0a1481461109d6acd3a57dc496969a319a76bbf0}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "skip: docker is not available (no client, or the daemon is not running)"
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-keycloak-probe.XXXXXX")"
chmod 700 "$WORK"
CONTAINER="attenuo-keycloak-probe-$$"
JWKS_PID=""
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

cleanup() {
  local rc=$?
  [ -n "$JWKS_PID" ] && kill "$JWKS_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo "keycloak probe failed (exit $rc). Last Keycloak log lines:" >&2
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

KC_PORT="$(free_port)"; JWKS_PORT="$(free_port)"
KC="http://127.0.0.1:$KC_PORT"
ISSUER="http://127.0.0.1:$JWKS_PORT"   # the issuer attenuo would have
rand > "$WORK/kc-admin.pw"

# --- the signing key and its JWKS --------------------------------------------------------------
openssl genpkey -algorithm ed25519 -out "$WORK/key.pem" 2>/dev/null
openssl genpkey -algorithm ed25519 -out "$WORK/other-key.pem" 2>/dev/null
mkdir "$WORK/www"
openssl pkey -in "$WORK/key.pem" -pubout -outform DER | python3 -c '
import base64, json, sys
x = base64.urlsafe_b64encode(sys.stdin.buffer.read()[-32:]).rstrip(b"=").decode()
print(json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "probe-1",
                            "alg": "EdDSA", "use": "sig"}]}))' > "$WORK/www/jwks.json"
python3 -m http.server "$JWKS_PORT" --bind 127.0.0.1 --directory "$WORK/www" >/dev/null 2>&1 &
JWKS_PID=$!

# --- Keycloak ----------------------------------------------------------------------------------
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

kc() { docker exec "$CONTAINER" /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server "$KC" --realm master --user admin \
  --password "$(cat "$WORK/kc-admin.pw")" >/dev/null 2>&1

say "realm, identity provider, clients, linked users (kcadm.sh)"
kc create realms -s realm=corp -s enabled=true
kc create identity-provider/instances -r corp -s alias=attenuo -s providerId=jwt-authorization-grant \
  -s enabled=true -s "config.issuer=$ISSUER" -s config.useJwksUrl=true \
  -s "config.jwksUrl=$ISSUER/jwks.json" -s config.jwtAuthorizationGrantEnabled=true
new_client() {  # name, grant enabled -> writes the secret
  local id
  id="$(kc create clients -r corp -s clientId="$1" -s protocol=openid-connect -s publicClient=false \
    -s standardFlowEnabled=false -s directAccessGrantsEnabled=false \
    -s "attributes.\"oauth2.jwt.authorization.grant.enabled\"=$2" \
    -s 'attributes."oauth2.jwt.authorization.grant.idp"=attenuo' -i)"
  kc get "clients/$id/client-secret" -r corp --fields value --format csv --noquotes > "$WORK/$1.secret"
}
new_client attenuo-proxy true
new_client other-client false
new_user() {  # name, key at the company's provider, enabled
  local id
  id="$(kc create users -r corp -s username="$1" -s enabled="$3" -s email="$1@example.com" \
    -s emailVerified=true -s firstName="$1" -s lastName=Test -i)"
  kc create "users/$id/federated-identity/attenuo" -r corp -s userId="$2" -s userName="$1"
}
new_user alice u-1001 true
new_user bob u-1002 true
new_user carol u-1003 false

# --- the cases ---------------------------------------------------------------------------------
cat > "$WORK/probe.py" <<'PY'
import base64, json, secrets, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

realm, issuer, work = sys.argv[1:]
token_url = f"{realm}/protocol/openid-connect/token"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
bad = []


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def sign(claims, typ="attenuo-user+jwt", key="key.pem"):
    header = {"alg": "EdDSA", "kid": "probe-1", "typ": typ}
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(claims).encode())}"
    with open(f"{work}/input", "w") as f:
        f.write(signing_input)
    sig = subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", f"{work}/{key}", "-in", f"{work}/input"],
        check=True, capture_output=True).stdout
    return f"{signing_input}.{b64(sig)}"


def claims(user="u-1001", **changes):
    now = int(time.time())
    c = {"iss": issuer, "sub": user, "aud": realm, "iat": now, "exp": now + 60,
         "jti": secrets.token_urlsafe(16),
         "sub_id": {"format": "iss_sub", "iss": "https://idp.example.com", "sub": user},
         "act": {"sub": "agent:triage", "act": {"sub": "agent:planner"}}}
    c.update(changes)
    return {k: v for k, v in c.items() if v is not None}


def ask(assertion, client="attenuo-proxy", secret=None, **more):
    secret = secret or open(f"{work}/{client}.secret").read().strip()
    form = {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion, **more}
    req = urllib.request.Request(token_url, urllib.parse.urlencode(form).encode())
    basic = base64.b64encode(f"{client}:{secret}".encode()).decode()
    req.add_header("Authorization", f"Basic {basic}")
    try:
        with opener.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def case(name, want, answer):
    """`want`: "ok", an OAuth error code, "refused" (any error), or None (only seen)."""
    status, body = answer
    got = "ok" if status == 200 and "access_token" in body else body.get("error", "?")
    good = want is None or got == want or (want == "refused" and got != "ok")
    mark = "seen" if want is None else ("ok  " if good else "FAIL")
    print(f"{mark} {name}: {status} {got} {body.get('error_description', '')}".rstrip())
    if not good:
        bad.append(name)
    return body


def payload(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


first = sign(claims())
body = case("Ed25519, typ attenuo-user+jwt, sub_id and act", "ok", ask(first))
if "access_token" in body:
    got = payload(body["access_token"])
    print("     answer members:", sorted(body), "expires_in", body.get("expires_in"))
    print("     access token user:", got.get("preferred_username"), "| act in it:", "act" in got)
    if got.get("preferred_username") != "alice" or "refresh_token" in body:
        bad.append("alice's token")
body = case("another user", "ok", ask(sign(claims("u-1002"))))
if "access_token" in body and payload(body["access_token"]).get("preferred_username") != "bob":
    bad.append("bob's token")
case("the same assertion again", "refused", ask(first))
case("a user who is not linked", "refused", ask(sign(claims("u-9999"))))
case("a user who is disabled", "refused", ask(sign(claims("u-1003"))))
case("signed with another key", "refused", ask(sign(claims(), key="other-key.pem")))
case("aud of an agent's token", "refused", ask(sign(claims(aud="attenuo"), typ="attenuo+jwt")))
case("aud is the client id", "refused", ask(sign(claims(aud="attenuo-proxy"))))
case("two audiences", "refused", ask(sign(claims(aud=[realm, "attenuo"]))))
case("expired", "refused", ask(sign(claims(iat=int(time.time()) - 120, exp=int(time.time()) - 60))))
case("lives 10 minutes, with iat", None, ask(sign(claims(exp=int(time.time()) + 600))))
case("wrong client secret", "refused", ask(sign(claims()), secret=secrets.token_hex(8)))
case("a client without the grant", "refused", ask(sign(claims()), client="other-client"))
case("an unknown scope", "invalid_scope", ask(sign(claims()), scope="no.such.scope"))
case("no jti", "refused", ask(sign(claims(jti=None))))
case("typ attenuo+jwt with the right aud", None, ask(sign(claims(), typ="attenuo+jwt")))
case("iat 5 s ahead of Keycloak's clock", None, ask(sign(claims(iat=int(time.time()) + 5))))

if bad:
    sys.exit("not as expected: " + ", ".join(bad))
PY
say "assertions"
python3 -I "$WORK/probe.py" "$KC/realms/corp" "$ISSUER" "$WORK"
say "done"
