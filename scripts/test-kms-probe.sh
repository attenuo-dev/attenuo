#!/usr/bin/env bash
# Test scripts/kms-probe.sh without a cloud account and without the network.
#
# The probe runs in an empty environment (env -i, a scratch HOME) with stand-ins for `aws`,
# `gcloud`, `curl` and `sleep` first on PATH. The credential variables hold values made at
# run time.
#
# Checks: without credentials it prints a skip line and exits 0; `--dry-run`, and a run
# without `--yes-create-billable-resources`, print the plan and call none of the stand-ins.
# Then, against stand-ins that answer like the services (signing with a key openssl makes for
# the run): a full run creates, probes and removes one key per backend, keeps within the
# signing cap, prints the summary and no secret; the key is removed when a later step fails;
# and a removal that fails is reported with the command to run.
#
# The stand-ins say nothing about the real services: only a live run does that.
#
# Run: scripts/test-kms-probe.sh   (needs bash, python3, openssl 3)

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
probe="$here/kms-probe.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pass=0
fail() {
    echo "FAIL: $*" >&2
    echo "--- last output:" >&2
    cat "$work/out" >&2 2>/dev/null || true
    exit 1
}
ok() {
    pass=$((pass + 1))
    echo "ok: $*"
}
has() { grep -qF -- "$1" "$work/out" || fail "output lacks: $1"; }
lacks() { if grep -qF -- "$1" "$work/out"; then fail "output holds: $1"; fi; }
called() { grep -qF -- "$1" "$work/calls" || fail "no call: $1"; }
not_called() { if grep -qF -- "$1" "$work/calls"; then fail "unexpected call: $1"; fi; }

bash -n "$probe" || fail "bash -n"
ok "bash -n"

mkdir -p "$work/bin" "$work/home" "$work/state" "$work/tmp"
ln -s "$(command -v python3)" "$work/bin/python3"

# One stand-in for all the commands. With FAKE unset it records the call and fails.
cat >"$work/bin/stub" <<'PY'
#!/usr/bin/env python3
import base64, json, os, subprocess, sys, urllib.parse

name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
state = os.environ["STATE"]

def record(line):
    with open(os.environ["CALLS"], "a") as f:
        f.write(line + "\n")

if name == "sleep":
    sys.exit(1 if os.environ.get("FAKE_SLEEP_FAIL") else 0)
if os.environ.get("FAKE") != "1":
    record("%s %s" % (name, " ".join(args)))
    sys.stderr.write("stand-in: this call would reach the network\n")
    sys.exit(97)

def flag(f):
    return args[args.index(f) + 1] if f in args else None

def secret(kind):
    with open(os.path.join(state, kind)) as f:
        return f.read()

def openssl(*a):
    return subprocess.run(["openssl", *a], check=True, capture_output=True).stdout

key = os.path.join(state, "key.pem")

def sign(message):
    path = os.path.join(state, "msg-%d" % os.getpid())
    with open(path, "wb") as f:
        f.write(message)
    return base64.b64encode(openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", path)).decode()

if name == "aws":
    record("aws " + " ".join(args))
    cmd = " ".join(args[:2])
    if cmd == "configure export-credentials":
        print(json.dumps({"Version": 1, "AccessKeyId": secret("access"),
                          "SecretAccessKey": secret("secret"), "SessionToken": secret("session")}))
    elif cmd == "kms create-key":
        print("mrk-0123abcd" if "--multi-region" in args else "0123abcd")
    elif cmd == "kms disable-key":
        open(os.path.join(state, "aws-disabled"), "w").close()
    elif cmd == "kms schedule-key-deletion":
        if os.environ.get("FAKE_DELETE_FAIL"):
            sys.exit(254)
    elif cmd == "cloudtrail lookup-events":
        print(json.dumps({"Events": [{"CloudTrailEvent": "mrk-0123abcd"}]}))
    elif cmd != "kms create-alias":
        sys.exit(2)
elif name == "gcloud":
    record("gcloud " + " ".join(args))
    cmd = " ".join(args[:3])
    if cmd.startswith("auth print-access-token"):
        print(secret("token"))
    elif cmd.startswith("kms keyrings describe"):
        sys.exit(1)
    elif cmd == "kms keys versions" and args[3] == "describe":
        print("ENABLED")
    elif cmd == "kms keys versions" and args[3] == "disable":
        open(os.path.join(state, "gcp-disabled"), "w").close()
    elif cmd.startswith("projects get-iam-policy"):
        print(json.dumps({"bindings": []}))
    elif not (cmd.startswith("kms keyrings create") or cmd.startswith("kms keys")
              or cmd.startswith("logging read")):
        sys.exit(2)
else:  # curl
    url = args[-1]
    headers = [args[i + 1] for i, a in enumerate(args) if a == "-H"]
    target = next((h.split(".")[-1] for h in headers if h.startswith("X-Amz-Target:")), "")
    data = flag("--data-binary")
    body = open(data[1:], "rb").read() if data else b""
    op = target or url.split("/")[-1]
    record("curl %s %s" % (urllib.parse.urlparse(url).netloc, op))
    status, answer = 200, {}
    if url.startswith("https://sts."):
        answer = ("<R><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey>"
                  "</Credentials></R>" % (secret("access"), secret("secret")))
    elif url.startswith("http://169.254.170.23/"):
        answer = {"AccessKeyId": secret("access"), "Token": secret("session")}
    elif url.startswith("http://169.254.169.254/"):
        if not headers:
            status, answer = 403, "no"
        else:
            answer = {"access_token": secret("token"), "expires_in": 3599, "token_type": "Bearer"}
    elif target == "Sign":
        message = base64.b64decode(json.loads(body)["Message"])
        if len(message) > 4096:
            status, answer = 400, {"__type": "ValidationException", "message": "too long"}
        else:
            answer = {"KeyId": "k", "Signature": sign(message), "SigningAlgorithm": "ED25519_SHA_512"}
    elif target == "GetPublicKey":
        if os.path.exists(os.path.join(state, "aws-disabled")):
            status, answer = 400, {"__type": "DisabledException", "message": "disabled"}
        else:
            der = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
            answer = {"PublicKey": base64.b64encode(der).decode(), "KeySpec": "ECC_NIST_EDWARDS25519",
                      "SigningAlgorithms": ["ED25519_SHA_512"]}
    elif url.endswith(":asymmetricSign"):
        message = base64.b64decode(json.loads(body)["data"])
        if len(message) > 30000:
            status, answer = 400, {"error": {"status": "INVALID_ARGUMENT"}}
        else:
            answer = {"signature": sign(message), "verifiedDataCrc32c": True}
    elif url.endswith("/publicKey"):
        if os.path.exists(os.path.join(state, "gcp-disabled")):
            status, answer = 400, {"error": {"status": "FAILED_PRECONDITION"}}
        else:
            answer = {"pem": openssl("pkey", "-in", key, "-pubout").decode(),
                      "algorithm": "EC_SIGN_ED25519", "protectionLevel": "SOFTWARE"}
    else:
        sys.exit(2)
    if flag("-D"):
        with open(flag("-D"), "w") as f:
            f.write("HTTP/1.1 %d X\r\ncontent-type: application/json\r\nx-request-id: 1\r\n\r\n" % status)
    with open(flag("-o"), "w") as f:
        f.write(answer if isinstance(answer, str) else json.dumps(answer))
    sys.stdout.write("%d 0.020 0.010" % status)
PY
chmod +x "$work/bin/stub"
for name in aws gcloud curl sleep; do ln -s stub "$work/bin/$name"; done

openssl genpkey -algorithm ed25519 -out "$work/state/key.pem" 2>/dev/null
rand() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }
for kind in access secret session token; do
    printf '%s-%s' "$kind" "$(rand)" >"$work/state/$kind"
done
printf %s "$(rand)" >"$work/web-identity"
printf %s "$(rand)" >"$work/container-token"

# run [VAR=value ...] -- [probe arguments]; the output goes to $work/out, the status to rc.
run() {
    local vars=()
    while [ "$1" != -- ]; do
        vars+=("$1")
        shift
    done
    shift
    : >"$work/calls"
    rm -f "$work/state/aws-disabled" "$work/state/gcp-disabled"
    rc=0
    env -i PATH="$work/bin:/usr/bin:/bin" HOME="$work/home" TMPDIR="$work/tmp" \
        CALLS="$work/calls" STATE="$work/state" ${vars[@]+"${vars[@]}"} \
        "$BASH" "$probe" "$@" >"$work/out" 2>&1 || rc=$?
}
no_calls() { [ ! -s "$work/calls" ] || fail "calls were made: $(cat "$work/calls")"; }

aws_env=("AWS_ACCESS_KEY_ID=$(cat "$work/state/access")" "AWS_SECRET_ACCESS_KEY=$(cat "$work/state/secret")")
gcp_env=("CLOUDSDK_AUTH_ACCESS_TOKEN=$(cat "$work/state/token")")
both=("${aws_env[@]}" "${gcp_env[@]}")
names=(--region eu-west-1 --project probe-test)
go=("${names[@]}" --yes-create-billable-resources --latency-samples 3 --burst 3 --audit-deadline 0)

# --- nothing happens -------------------------------------------------------------------------

run -- --yes-create-billable-resources
[ "$rc" = 0 ] || fail "no credentials: exit $rc"
has "skip: no cloud credentials"
no_calls
ok "no credentials: skips, exit 0, even with the flag"

run -- --dry-run
[ "$rc" = 0 ] || fail "dry run without credentials: exit $rc"
has "skip: no cloud credentials"
no_calls
ok "dry run without credentials: skips"

run "${both[@]}" -- "${names[@]}" --dry-run --yes-create-billable-resources
[ "$rc" = 0 ] || fail "dry run: exit $rc"
has "dry run: no call is made"
has "aws kms create-key"
has "gcloud kms keys create"
has "signing requests planned"
has "https://cloud.google.com/kms/pricing"
lacks "$(cat "$work/state/secret")"
lacks "$(cat "$work/state/token")"
no_calls
ok "dry run with credentials: prints the plan, calls nothing"

run "${both[@]}" -- "${names[@]}"
[ "$rc" = 0 ] || fail "no flag: exit $rc"
has "aws kms create-key"
has "nothing was created: pass --yes-create-billable-resources"
no_calls
ok "without the flag: prints the plan, creates nothing"

run "${both[@]}" -- --region 'x/../y' --dry-run
[ "$rc" = 2 ] || fail "a bad Region name: exit $rc"
no_calls
ok "a name that is not a Region is refused"

# --- against the stand-ins -------------------------------------------------------------------

run FAKE=1 "${both[@]}" AWS_ROLE_ARN=role AWS_WEB_IDENTITY_TOKEN_FILE="$work/web-identity" \
    AWS_CONTAINER_CREDENTIALS_FULL_URI=http://169.254.170.23/v1/credentials \
    AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE="$work/container-token" -- "${go[@]}"
[ "$rc" = 0 ] || fail "full run: exit $rc"
called "aws kms create-key"
called "aws kms schedule-key-deletion"
called "--pending-window-in-days 7"
called "gcloud kms keys versions destroy 1"
has "deterministic: 20 equal signatures; verifies as pure Ed25519"
has "4096 bytes: signed. 4097 bytes: HTTP 400 ValidationException."
has "30000 bytes signed, 30001 refused (HTTP 400 INVALID_ARGUMENT)"
has "p50 20.0 ms, p99 20.0 ms (3 samples)"
has "answers HTTP 400 DisabledException"
has "a multi-Region key id starts with mrk-"
has "R.Credentials.AccessKeyId(len "
has "Token(len "
has "access_token(len "
has "without the Metadata-Flavor header: HTTP 403"
has "Sign shows in CloudTrail event history"
has "AsymmetricSign did not show within 0 s; data access logs: not configured on the project"
has "| Fact | Result |"
for kind in access secret session token; do lacks "$(cat "$work/state/$kind")"; done
lacks "$(cat "$work/web-identity")"
lacks "$(cat "$work/container-token")"
[ -z "$(ls -A "$work/tmp")" ] || fail "the temporary directory was left behind"
ok "full run: both keys made, probed and removed; summary printed, no secret in it"

run FAKE=1 "${both[@]}" -- "${go[@]}" --max-sign-calls 25
[ "$rc" = 0 ] || fail "capped run: exit $rc"
signs=$(grep -cE '^curl .* (Sign|[^ ]*:asymmetricSign)$' "$work/calls")
[ "$signs" -le 25 ] || fail "$signs signing requests with a cap of 25"
has "the cap is below the plan"
has "not run: the signing cap was reached"
called "aws kms schedule-key-deletion"
called "gcloud kms keys versions destroy 1"
ok "the cap holds: $signs signing requests of 25, keys still removed"

run FAKE=1 FAKE_SLEEP_FAIL=1 "${aws_env[@]}" -- "${go[@]}" --aws
[ "$rc" != 0 ] || fail "a failing step: exit 0"
called "aws kms create-key"
called "aws kms schedule-key-deletion"
has "deterministic: 20 equal signatures"
not_called "gcloud"
ok "a step that fails after the key exists: the key is still removed (exit $rc)"

run FAKE=1 FAKE_DELETE_FAIL=1 "${aws_env[@]}" -- "${go[@]}" --aws
[ "$rc" = 1 ] || fail "a failed removal: exit $rc"
has "was NOT scheduled for deletion"
has "aws kms schedule-key-deletion --region eu-west-1 --key-id mrk-0123abcd --pending-window-in-days 7"
ok "a removal that fails: exit 1 and the command to run"

echo
echo "kms probe test passed: $pass checks"
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck "$probe" "$0"
    echo "ok: shellcheck"
else
    echo "shellcheck is not installed: not run"
fi
