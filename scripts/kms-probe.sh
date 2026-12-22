#!/usr/bin/env bash
# A live probe of AWS KMS and Google Cloud KMS with Ed25519 keys, for the facts ADR-0041
# section 10 lists as unverified. Run it by hand, against your own account. Not part of CI.
#
#   scripts/kms-probe.sh --dry-run
#   scripts/kms-probe.sh --aws --region eu-west-1 --yes-create-billable-resources
#   scripts/kms-probe.sh --gcp --project my-project --yes-create-billable-resources
#
# Without credentials it prints a skip line and exits 0. With credentials but without
# --yes-create-billable-resources it prints what it would do and exits 0. Only with both does
# it call a cloud API.
#
# What it creates:
#   AWS  one Ed25519 signing key (multi-Region primary, no replicas; a single-Region key if
#        that is refused) with the alias alias/attenuo-kms-probe-<run id> and a description
#        that starts "attenuo-kms-probe". At the end the key is disabled and scheduled for
#        deletion with the shortest waiting period, 7 days. AWS has no immediate deletion.
#        The alias stays with the key until AWS deletes it, so leftovers are easy to find.
#   GCP  one software Ed25519 signing key attenuo-kms-probe-<run id>, labelled
#        purpose=attenuo-kms-probe, in the key ring attenuo-kms-probe (made if missing). At
#        the end its version is disabled and scheduled for destruction. A key ring and a key
#        cannot be deleted in Cloud KMS: both stay, only the key version is destroyed.
#
# What it costs: a key (AWS) or key version (GCP) is billed per month and every signature per
# request. A run makes at most --max-sign-calls signatures (default 600). The cost printed
# before the run uses the figures ADR-0041 quotes, which are unverified. Check the pricing:
#   https://aws.amazon.com/kms/pricing/
#   https://cloud.google.com/kms/pricing
#
# What it reports: whether one message signed 20 times gives one signature; the AWS 4,096
# byte message limit; the GCP size limit of `data` (bisected up to 64 KiB); p50 and p99 of
# 200 signatures; the error at a small burst; KMS response headers; the answer shapes of STS,
# the container credential endpoint and the metadata server (field names and value lengths,
# never values); GetPublicKey on a disabled key; the multi-Region key id prefix; and whether a
# signature shows in CloudTrail or Cloud Audit Logs with the account's current settings.
#
# It never prints a credential or a token. Credentials and answers are held in a temporary
# directory (mode 0700) that is removed on exit. Signing calls go through curl, so that
# status codes, headers and timings are the service's own.
#
# Needs curl 7.86 or later, python3, and `aws` (version 2) or `gcloud`. openssl 3, if
# present, checks one signature against the public key.
#
# Options:
#   --aws, --gcp          which backends (default: each one that has credentials)
#   --dry-run             print the planned calls, make none
#   --yes-create-billable-resources
#   --region NAME         AWS Region (or KMS_PROBE_AWS_REGION, AWS_REGION, AWS_DEFAULT_REGION)
#   --project ID          GCP project (or KMS_PROBE_GCP_PROJECT, CLOUDSDK_CORE_PROJECT)
#   --location NAME       GCP location (or KMS_PROBE_GCP_LOCATION; default global)
#   --key-ring NAME       GCP key ring (or KMS_PROBE_GCP_KEY_RING; default attenuo-kms-probe)
#   --max-sign-calls N    cap on signing requests in the whole run (default 600)
#   --latency-samples N   signatures timed (default 200)
#   --burst N             signatures sent at once (default 50)
#   --audit-deadline SEC  how long to wait for the audit log (default 900)
#
# AWS credentials are looked for in the AWS_* credential variables and ~/.aws. On a host that
# has only an instance role, set KMS_PROBE_AWS_AMBIENT=1. GCP credentials are looked for in
# the gcloud configuration, CLOUDSDK_AUTH_ACCESS_TOKEN and GOOGLE_APPLICATION_CREDENTIALS
# (the calls use the account `gcloud` itself is signed in with).

set -euo pipefail
umask 077

NAME=attenuo-kms-probe
AWS_WANTED=0
GCP_WANTED=0
DRY_RUN=0
CONFIRMED=0
REGION="${KMS_PROBE_AWS_REGION:-${AWS_REGION:-${AWS_DEFAULT_REGION:-}}}"
PROJECT="${KMS_PROBE_GCP_PROJECT:-${CLOUDSDK_CORE_PROJECT:-}}"
LOCATION="${KMS_PROBE_GCP_LOCATION:-global}"
KEY_RING="${KMS_PROBE_GCP_KEY_RING:-$NAME}"
MAX_SIGN=600
SAMPLES=200
BURST=50
AUDIT_DEADLINE=900
AUDIT_INTERVAL=30
DETERMINISM_RUNS=20
GCP_MAX_BYTES=65536

say() { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
die() { echo "!! $*" >&2; exit 2; }

usage() { sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; }

number() {
  case "$2" in '' | *[!0-9]*) die "$1 needs a whole number" ;; esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    --aws) AWS_WANTED=1 ;;
    --gcp) GCP_WANTED=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --yes-create-billable-resources) CONFIRMED=1 ;;
    --region | --project | --location | --key-ring | --max-sign-calls | --latency-samples | --burst | --audit-deadline)
      [ $# -ge 2 ] || die "$1 needs a value"
      case "$1" in
        --region) REGION="$2" ;;
        --project) PROJECT="$2" ;;
        --location) LOCATION="$2" ;;
        --key-ring) KEY_RING="$2" ;;
        --max-sign-calls) number "$1" "$2"; MAX_SIGN="$2" ;;
        --latency-samples) number "$1" "$2"; SAMPLES="$2" ;;
        --burst) number "$1" "$2"; BURST="$2" ;;
        --audit-deadline) number "$1" "$2"; AUDIT_DEADLINE="$2" ;;
      esac
      shift
      ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

# --- which backends --------------------------------------------------------------------------

have_aws_credentials() {
  [ -n "${AWS_ACCESS_KEY_ID:-}${AWS_PROFILE:-}${AWS_WEB_IDENTITY_TOKEN_FILE:-}" ] && return 0
  [ -n "${AWS_CONTAINER_CREDENTIALS_RELATIVE_URI:-}${AWS_CONTAINER_CREDENTIALS_FULL_URI:-}" ] && return 0
  [ "${KMS_PROBE_AWS_AMBIENT:-0}" = 1 ] && return 0
  [ -f "${AWS_SHARED_CREDENTIALS_FILE:-${HOME:-/nonexistent}/.aws/credentials}" ] && return 0
  [ -f "${AWS_CONFIG_FILE:-${HOME:-/nonexistent}/.aws/config}" ]
}

have_gcp_credentials() {
  [ -n "${CLOUDSDK_AUTH_ACCESS_TOKEN:-}${GOOGLE_APPLICATION_CREDENTIALS:-}" ] && return 0
  local dir="${CLOUDSDK_CONFIG:-${HOME:-/nonexistent}/.config/gcloud}"
  [ -f "$dir/credentials.db" ] || [ -f "$dir/application_default_credentials.json" ]
}

EXPLICIT=$((AWS_WANTED + GCP_WANTED))
if [ "$EXPLICIT" -eq 0 ]; then
  AWS_WANTED=1
  GCP_WANTED=1
fi
RUN_AWS=0
RUN_GCP=0
if [ "$AWS_WANTED" = 1 ]; then
  if have_aws_credentials; then RUN_AWS=1; else echo "skip AWS: no AWS credentials found"; fi
fi
if [ "$GCP_WANTED" = 1 ]; then
  if have_gcp_credentials; then RUN_GCP=1; else echo "skip GCP: no GCP credentials found"; fi
fi
if [ "$((RUN_AWS + RUN_GCP))" -eq 0 ]; then
  echo "skip: no cloud credentials, nothing to probe"
  exit 0
fi

# Names go into URLs and resource paths: refuse anything but their own alphabets.
if [ -n "$REGION" ] && ! [[ "$REGION" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]]; then die "not an AWS Region name: $REGION"; fi
if [ -n "$PROJECT" ] && ! [[ "$PROJECT" =~ ^[a-z][a-z0-9.:-]+$ ]]; then die "not a GCP project id"; fi
[[ "$LOCATION" =~ ^[a-z0-9-]+$ ]] || die "not a GCP location name: $LOCATION"
[[ "$KEY_RING" =~ ^[A-Za-z0-9_-]{1,63}$ ]] || die "not a key ring name: $KEY_RING"

# --- the plan and the cost -------------------------------------------------------------------

# Signing requests each backend plans: determinism, the size tests, latency, the burst.
AWS_PLANNED=$((DETERMINISM_RUNS + 2 + SAMPLES + BURST))
GCP_PLANNED=$((DETERMINISM_RUNS + 17 + SAMPLES + BURST))

usd() { awk -v n="$1" -v price="$2" 'BEGIN { printf "%.4f", n * price / 10000 }'; }

print_plan() {
  local planned=0
  if [ "$RUN_AWS" = 1 ]; then
    planned=$((planned + AWS_PLANNED))
    cat <<EOF
AWS, Region ${REGION:-<none: pass --region>}:
  aws configure export-credentials
  aws kms create-key      (ECC_NIST_EDWARDS25519, SIGN_VERIFY, multi-Region)
  aws kms create-alias    (alias/$NAME-<run id>)
  KMS GetPublicKey, then Sign: $DETERMINISM_RUNS of one message, 4096 and 4097 bytes, $SAMPLES timed, $BURST at once
  STS AssumeRoleWithWebIdentity and the container endpoint, when this host has them
  aws kms disable-key, KMS GetPublicKey on the disabled key
  aws kms schedule-key-deletion   (7 days)
  aws cloudtrail lookup-events    (up to $AUDIT_DEADLINE s)
EOF
  fi
  if [ "$RUN_GCP" = 1 ]; then
    planned=$((planned + GCP_PLANNED))
    cat <<EOF
GCP, project ${PROJECT:-<none: pass --project>}, location $LOCATION, key ring $KEY_RING:
  gcloud auth print-access-token
  gcloud kms keyrings create      (when the ring is missing)
  gcloud kms keys create          (ec-sign-ed25519, software, $NAME-<run id>)
  getPublicKey, then asymmetricSign: $DETERMINISM_RUNS of one message, a bisection up to $GCP_MAX_BYTES bytes, $SAMPLES timed, $BURST at once
  the metadata server, when this host has one
  gcloud kms keys versions disable, getPublicKey on the disabled version
  gcloud kms keys versions destroy
  gcloud projects get-iam-policy, gcloud logging read   (up to $AUDIT_DEADLINE s)
EOF
  fi
  echo
  echo "signing requests planned: at most $planned, cap $MAX_SIGN"
  if [ "$planned" -gt "$MAX_SIGN" ]; then
    echo "the cap is below the plan: the tests past the cap are skipped"
  fi
  [ "$planned" -gt "$MAX_SIGN" ] && planned="$MAX_SIGN"
  echo "cost, from the unverified figures in ADR-0041 (check the pricing pages):"
  if [ "$RUN_AWS" = 1 ]; then
    echo "  AWS: 1 USD per key per month; 0.15 USD per 10,000 ECC signatures, so at most $(usd "$planned" 0.15) USD of signatures"
  fi
  if [ "$RUN_GCP" = 1 ]; then
    echo "  GCP: 0.06 USD per key version per month; 0.03 USD per 10,000 operations, so at most $(usd "$planned" 0.03) USD of signatures"
  fi
  echo "  https://aws.amazon.com/kms/pricing/ and https://cloud.google.com/kms/pricing"
}

if [ "$DRY_RUN" = 1 ]; then
  echo "dry run: no call is made and nothing is created"
  print_plan
  exit 0
fi
if [ "$CONFIRMED" != 1 ]; then
  print_plan
  echo
  echo "nothing was created: pass --yes-create-billable-resources to run the probe"
  exit 0
fi

for tool in curl python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "skip: $tool not found"; exit 0; }
done
if [ "$RUN_AWS" = 1 ] && ! command -v aws >/dev/null 2>&1; then
  echo "skip AWS: aws not found"
  RUN_AWS=0
fi
if [ "$RUN_GCP" = 1 ] && ! command -v gcloud >/dev/null 2>&1; then
  echo "skip GCP: gcloud not found"
  RUN_GCP=0
fi
# A missing Region or project is an error when the backend was asked for by name.
if [ "$RUN_AWS" = 1 ] && [ -z "$REGION" ]; then
  [ "$EXPLICIT" -gt 0 ] && die "AWS needs --region"
  echo "skip AWS: no Region (pass --region)"
  RUN_AWS=0
fi
if [ "$RUN_GCP" = 1 ] && [ -z "$PROJECT" ]; then
  [ "$EXPLICIT" -gt 0 ] && die "GCP needs --project"
  echo "skip GCP: no project (pass --project)"
  RUN_GCP=0
fi
if [ "$((RUN_AWS + RUN_GCP))" -eq 0 ]; then
  echo "skip: nothing to probe"
  exit 0
fi
print_plan

# --- working directory, helper, cleanup ------------------------------------------------------

WORK="$(mktemp -d "${TMPDIR:-/tmp}/$NAME.XXXXXX")"
chmod 700 "$WORK"
RUN_ID="$(date -u +%Y%m%d%H%M%S)-$$"
export AWS_PAGER=""

SUMMARY_DUE=0
AWS_KEY_ID=""
AWS_CREATING=0
AWS_CLEANED=0
GCP_KEY=""
GCP_CLEANED=0
CLEANUP_FAILED=0

aws_cleanup() {
  [ -n "$AWS_KEY_ID" ] && [ "$AWS_CLEANED" = 0 ] || return 0
  aws kms disable-key --region "$REGION" --key-id "$AWS_KEY_ID" >/dev/null 2>"$WORK/cleanup.err" || true
  if aws kms schedule-key-deletion --region "$REGION" --key-id "$AWS_KEY_ID" \
    --pending-window-in-days 7 >/dev/null 2>"$WORK/cleanup.err"; then
    AWS_CLEANED=1
    note "AWS key $AWS_KEY_ID disabled and scheduled for deletion in 7 days"
  else
    CLEANUP_FAILED=1
    echo "!! AWS key $AWS_KEY_ID in $REGION was NOT scheduled for deletion. Run:" >&2
    echo "!!   aws kms schedule-key-deletion --region $REGION --key-id $AWS_KEY_ID --pending-window-in-days 7" >&2
  fi
}

gcp_cleanup() {
  [ -n "$GCP_KEY" ] && [ "$GCP_CLEANED" = 0 ] || return 0
  if gcloud kms keys versions destroy 1 --key "$GCP_KEY" --keyring "$KEY_RING" --location "$LOCATION" \
    --project "$PROJECT" --quiet >/dev/null 2>"$WORK/cleanup.err"; then
    GCP_CLEANED=1
    note "GCP key $GCP_KEY version 1 scheduled for destruction (the key and its ring stay)"
  else
    CLEANUP_FAILED=1
    echo "!! GCP key $GCP_KEY version 1 was NOT destroyed (if the key exists). Run:" >&2
    echo "!!   gcloud kms keys versions destroy 1 --key $GCP_KEY --keyring $KEY_RING --location $LOCATION --project $PROJECT" >&2
  fi
}

cleanup() {
  local rc=$?
  set +e
  trap '' INT TERM
  aws_cleanup
  gcp_cleanup
  if [ "$AWS_CREATING" = 1 ]; then
    CLEANUP_FAILED=1
    echo "!! stopped while creating the AWS key. Look in $REGION for a key whose description starts \"$NAME $RUN_ID\"" >&2
  fi
  # A run that stopped early still shows what it measured: it was paid for.
  [ "$SUMMARY_DUE" = 1 ] && summary
  rm -rf "$WORK"
  [ "$CLEANUP_FAILED" = 1 ] && [ "$rc" = 0 ] && rc=1
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat > "$WORK/helper.py" <<'PY'
import base64, json, math, re, sys, urllib.parse

def load(path):
    try:
        with open(path, "rb") as f:
            return json.loads(f.read())
    except (OSError, ValueError):
        return {}

def crc32c(data):
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 & -(crc & 1))
    return crc ^ 0xFFFFFFFF

def safe(text):
    return re.sub(r"[^A-Za-z0-9_.:#/ -]", "?", str(text))[:80]

def shape(value, path, out):
    if isinstance(value, dict):
        for key in value:
            shape(value[key], path + "." + safe(key) if path else safe(key), out)
    elif isinstance(value, list):
        out.append("%s[%d items]" % (path, len(value)))
    else:
        out.append("%s(len %d)" % (path, len(str(value))))

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "message":            # size, out
    with open(args[1], "wb") as f:
        f.write((b"attenuo-kms-probe " * (int(args[0]) // 18 + 1))[: int(args[0])])
elif cmd == "aws-sign-body":    # key id, message file, out
    with open(args[1], "rb") as f:
        msg = base64.b64encode(f.read()).decode()
    with open(args[2], "w") as f:
        json.dump({"KeyId": args[0], "Message": msg, "MessageType": "RAW",
                   "SigningAlgorithm": "ED25519_SHA_512"}, f)
elif cmd == "gcp-sign-body":    # message file, out
    with open(args[0], "rb") as f:
        data = f.read()
    with open(args[1], "w") as f:
        json.dump({"data": base64.b64encode(data).decode(), "dataCrc32c": str(crc32c(data))}, f)
elif cmd == "field":            # json file, dotted path
    value = load(args[0])
    for key in args[1].split("."):
        value = value.get(key, "") if isinstance(value, dict) else ""
    if isinstance(value, list):
        value = " ".join(map(str, value))
    # base64 values are used, not shown, and pass as they are
    print(value if args[1] in ("signature", "Signature", "PublicKey") else safe(value))
elif cmd == "names":            # json file
    doc = load(args[0])
    print(", ".join(sorted(map(safe, doc))) if isinstance(doc, dict) else "not a JSON object")
elif cmd == "shape":            # json file
    out = []
    shape(load(args[0]), "", out)
    print(", ".join(out) if out else "not JSON")
elif cmd == "xml-shape":        # xml file
    import xml.etree.ElementTree as ET
    with open(args[0], "rb") as f:
        raw = f.read()
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        sys.exit(print("refused: the answer declares entities"))
    out = []
    def walk(node, path):
        tag = safe(node.tag.split("}")[-1])
        path = path + "." + tag if path else tag
        if len(node):
            for child in node:
                walk(child, path)
        else:
            out.append("%s(len %d)" % (path, len(node.text or "")))
    try:
        walk(ET.fromstring(raw), "")
    except ET.ParseError:
        out = ["not XML"]
    print(", ".join(out))
elif cmd == "header-names":     # curl -D file
    names, ctype = [], ""
    with open(args[0], errors="replace") as f:
        for line in f:
            if line.startswith("HTTP/"):
                names, ctype = [], ""
            elif ":" in line:
                key, value = line.split(":", 1)
                names.append(safe(key.strip().lower()))
                if key.strip().lower() == "content-type":
                    ctype = safe(value.strip().split(";")[0])
    print("%s (content-type %s)" % (", ".join(sorted(set(names))), ctype or "none"))
elif cmd == "percentiles":      # file with one number (seconds) per line
    with open(args[0]) as f:
        values = sorted(float(x) for x in f if x.strip())
    if not values:
        print("no sample")
    else:
        rank = lambda p: values[max(0, math.ceil(p * len(values) / 100) - 1)] * 1000
        print("p50 %.1f ms, p99 %.1f ms (%d samples)" % (rank(50), rank(99), len(values)))
elif cmd == "pem-der":          # pem text file, der out
    with open(args[0]) as f:
        body = "".join(l.strip() for l in f if not l.startswith("-----"))
    with open(args[1], "wb") as f:
        f.write(base64.b64decode(body))
elif cmd == "b64-file":         # base64 text, out
    with open(args[1], "wb") as f:
        f.write(base64.b64decode(args[0]))
elif cmd == "json-field-file":  # json file, key, out
    with open(args[2], "w") as f:
        f.write(str(load(args[0]).get(args[1], "")))
elif cmd == "spki":             # der file
    with open(args[0], "rb") as f:
        der = f.read()
    ok = len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100"))
    print("44 byte Ed25519 SubjectPublicKeyInfo" if ok else "unexpected, %d bytes" % len(der))
elif cmd == "curl-aws":         # credentials JSON (or "env"), out
    import os
    if args[0] == "env":
        creds = {"AccessKeyId": os.environ.get("AWS_ACCESS_KEY_ID", ""),
                 "SecretAccessKey": os.environ.get("AWS_SECRET_ACCESS_KEY", ""),
                 "SessionToken": os.environ.get("AWS_SESSION_TOKEN", "")}
    else:
        creds = load(args[0])
    values = [creds.get(k) or "" for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")]
    if not values[0] or not values[1] or any(c in v for v in values for c in '"\\\r\n'):
        sys.exit(1)
    with open(args[1], "w") as f:
        f.write('user = "%s:%s"\n' % (values[0], values[1]))
        if values[2]:
            f.write('header = "x-amz-security-token: %s"\n' % values[2])
elif cmd == "curl-header":      # header name, prefix, value file, out
    with open(args[2]) as f:
        value = f.read().strip()
    if not value or any(c in value for c in '"\\\r\n'):
        sys.exit(1)
    with open(args[3], "w") as f:
        f.write('header = "%s: %s%s"\n' % (args[0], args[1], value))
elif cmd == "sts-form":         # role arn, token file, out
    with open(args[1]) as f:
        token = f.read().strip()
    with open(args[2], "w") as f:
        f.write(urllib.parse.urlencode({"Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15",
            "RoleArn": args[0], "RoleSessionName": "attenuo-kms-probe", "DurationSeconds": "900",
            "WebIdentityToken": token}))
elif cmd == "audit-config":     # iam policy JSON
    doc = load(args[0])
    if not doc:
        print("unknown")
    else:
        hit = [c for c in doc.get("auditConfigs", [])
               if c.get("service") in ("allServices", "cloudkms.googleapis.com")
               and any(l.get("logType") == "DATA_READ" or l.get("logType") == "DATA_WRITE"
                       or l.get("logType") == "ADMIN_READ" for l in c.get("auditLogConfigs", []))]
        print("configured on the project" if hit else "not configured on the project (folder and organisation settings not checked)")
PY

py() { python3 -I "$WORK/helper.py" "$@"; }

SIGNS_USED=0
# Count N signing requests against the cap; false when they do not fit.
spend() {
  [ $((SIGNS_USED + $1)) -le "$MAX_SIGN" ] || return 1
  SIGNS_USED=$((SIGNS_USED + $1))
}

# --- one HTTP request: status, total and TLS handshake seconds go to <out>.meta -------------

http() { # out, curl arguments
  local out="$1"
  shift
  if ! curl --silent --show-error --max-time 30 -D "$out.hdr" -o "$out.body" \
    -w '%{http_code} %{time_total} %{time_appconnect}' "$@" >"$out.meta" 2>"$out.err"; then
    echo "000 0 0" >"$out.meta"
  fi
}
status_of() { cut -d' ' -f1 "$1.meta"; }

aws_call() { # operation, body file, out
  # unverified: the X-Amz-Target and content type are what this probe checks (ADR-0041)
  http "$3" -K "$WORK/aws.curlrc" --aws-sigv4 "aws:amz:$REGION:kms" \
    -H "X-Amz-Target: TrentService.$1" -H "Content-Type: application/x-amz-json-1.1" \
    --data-binary "@$2" "$AWS_ENDPOINT/"
}

gcp_sign_call() { # body file, out
  http "$2" -K "$WORK/gcp.curlrc" -H "Content-Type: application/json" --data-binary "@$1" \
    "https://cloudkms.googleapis.com/v1/$GCP_VERSION:asymmetricSign"
}

# sign <aws|gcp> <body file> <out>
sign() {
  if [ "$1" = aws ]; then aws_call Sign "$2" "$3"; else gcp_sign_call "$2" "$3"; fi
}
sign_body() { # backend, message file, out
  if [ "$1" = aws ]; then py aws-sign-body "$AWS_KEY_ID" "$2" "$3"; else py gcp-sign-body "$2" "$3"; fi
}
signature_of() { # backend, out
  if [ "$1" = aws ]; then py field "$2.body" Signature; else py field "$2.body" signature; fi
}
error_of() { # backend, out: the status and the service's own error name
  local kind
  if [ "$1" = aws ]; then kind="$(py field "$2.body" __type)"; else kind="$(py field "$2.body" error.status)"; fi
  echo "HTTP $(status_of "$2") ${kind:-no error name}"
}

# --- the tests both backends share -----------------------------------------------------------

determinism() { # backend
  local i first="" sig same=1 out="$WORK/$1-det"
  py message 64 "$WORK/det.msg"
  sign_body "$1" "$WORK/det.msg" "$out.req"
  for i in $(seq 1 "$DETERMINISM_RUNS"); do
    spend 1 || { DET="not run: the signing cap was reached"; return 0; }
    sign "$1" "$out.req" "$out"
    [ "$(status_of "$out")" = 200 ] || { DET="inconclusive: signature $i answered $(error_of "$1" "$out")"; return 0; }
    sig="$(signature_of "$1" "$out")"
    if [ -z "$first" ]; then
      first="$sig"
      SIGN_HEADERS="$(py header-names "$out.hdr")"
      SIGN_FIELDS="$(py names "$out.body")"
      py b64-file "$sig" "$WORK/$1.sig"
    elif [ "$sig" != "$first" ]; then
      same=0
    fi
  done
  if [ "$same" = 1 ]; then DET="deterministic: $DETERMINISM_RUNS equal signatures"; else DET="NOT deterministic: signatures differ"; fi
}

verify_signature() { # backend, public key DER
  VERIFIED="not checked (no openssl or no signature)"
  command -v openssl >/dev/null 2>&1 && [ -f "$WORK/$1.sig" ] || return 0
  if openssl pkeyutl -verify -pubin -keyform DER -inkey "$2" -rawin -in "$WORK/det.msg" \
    -sigfile "$WORK/$1.sig" >/dev/null 2>&1; then
    VERIFIED="verifies as pure Ed25519 (openssl)"
  else
    VERIFIED="DOES NOT verify as pure Ed25519 with openssl"
  fi
}

latency() { # backend
  local i out="$WORK/$1-lat" failed=0
  py message 256 "$WORK/lat.msg"
  sign_body "$1" "$WORK/lat.msg" "$out.req"
  : >"$out.total"
  : >"$out.request"
  for i in $(seq 1 "$SAMPLES"); do
    spend 1 || break
    sign "$1" "$out.req" "$out"
    if [ "$(status_of "$out")" = 200 ]; then
      awk '{print $2}' "$out.meta" >>"$out.total"
      awk '{print $2 - $3}' "$out.meta" >>"$out.request"
    else
      failed=$((failed + 1))
    fi
  done
  LAT="new connection: $(py percentiles "$out.total"); after the TLS handshake: $(py percentiles "$out.request"); $failed failed"
}

burst() { # backend
  local i n="$BURST" pids=() out="$WORK/$1-burst" ok=0 bad=0 first=""
  [ "$n" -gt 0 ] && spend "$n" || { BURST_RESULT="not run: the signing cap was reached"; return 0; }
  py message 64 "$WORK/burst.msg"
  sign_body "$1" "$WORK/burst.msg" "$out.req"
  for i in $(seq 1 "$n"); do
    sign "$1" "$out.req" "$out-$i" &
    pids+=($!)
  done
  wait "${pids[@]}" || true
  for i in $(seq 1 "$n"); do
    if [ "$(status_of "$out-$i")" = 200 ]; then
      ok=$((ok + 1))
    else
      bad=$((bad + 1))
      [ -n "$first" ] || first="$out-$i"
    fi
  done
  if [ -z "$first" ]; then
    BURST_RESULT="no error at a burst of $n: the throttling error was not seen"
  else
    BURST_RESULT="$ok ok, $bad refused at a burst of $n; first: $(error_of "$1" "$first"), body fields: $(py names "$first.body"), headers: $(py header-names "$first.hdr")"
  fi
}

# --- AWS -------------------------------------------------------------------------------------

AWS_DET="not run"; AWS_LIMIT="not run"; AWS_LAT="not run"; AWS_BURST="not run"
AWS_HEADERS="not run"; AWS_FIELDS="not run"; AWS_STS="not run"; AWS_CONTAINER="not run"
AWS_DISABLED="not run"; AWS_MRK="not run"; AWS_AUDIT="not run"; AWS_VERIFIED="not run"; AWS_SPKI="not run"

aws_shapes() {
  local out="$WORK/sts" role="${AWS_ROLE_ARN:-}" token="${AWS_WEB_IDENTITY_TOKEN_FILE:-}" suffix="" url="" auth=()
  case "$REGION" in cn-*) suffix=".cn" ;; esac # unverified: the China domain (ADR-0041)
  if [ -n "$role" ] && [ -r "$token" ]; then
    py sts-form "$role" "$token" "$out.req"
    # unverified: the regional STS endpoint of each partition (ADR-0041)
    http "$out" --data-binary "@$out.req" "https://sts.$REGION.amazonaws.com$suffix/"
    AWS_STS="https://sts.$REGION.amazonaws.com$suffix answered HTTP $(status_of "$out"): $(py xml-shape "$out.body")"
    rm -f "$out".*
  else
    AWS_STS="not checked: no web identity here (set AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE)"
  fi

  if [ -n "${AWS_CONTAINER_CREDENTIALS_RELATIVE_URI:-}" ]; then
    url="http://169.254.170.2${AWS_CONTAINER_CREDENTIALS_RELATIVE_URI}"
  else
    url="${AWS_CONTAINER_CREDENTIALS_FULL_URI:-}"
  fi
  case "$url" in
    "") AWS_CONTAINER="not checked: no container credential endpoint here"; return 0 ;;
    https://* | http://127.0.0.1[:/]* | http://169.254.170.2[:/]* | http://169.254.170.23[:/]*) ;;
    *) AWS_CONTAINER="not checked: the endpoint is not https, loopback or a container address"; return 0 ;;
  esac
  out="$WORK/container"
  if [ -r "${AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE:-}" ]; then
    cp "$AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE" "$out.token"
  else
    printf %s "${AWS_CONTAINER_AUTHORIZATION_TOKEN:-}" >"$out.token"
  fi
  if py curl-header Authorization "" "$out.token" "$out.curlrc"; then auth=(-K "$out.curlrc"); fi
  http "$out" --noproxy '*' ${auth[@]+"${auth[@]}"} "$url"
  AWS_CONTAINER="HTTP $(status_of "$out"): $(py shape "$out.body")"
  rm -f "$out".*
}

aws_get_public_key() { # out
  printf '{"KeyId":"%s"}' "$AWS_KEY_ID" >"$1.req"
  aws_call GetPublicKey "$1.req" "$1"
}

aws_probe() {
  local out suffix="" size multi=1 i
  say "AWS KMS in $REGION"
  case "$REGION" in cn-*) suffix=".cn" ;; esac # unverified: the China domain (ADR-0041)
  AWS_ENDPOINT="https://kms.$REGION.amazonaws.com$suffix"

  # unverified: `aws configure export-credentials` and its JSON field names
  if aws configure export-credentials --format process >"$WORK/aws.creds" 2>"$WORK/aws.err"; then
    py curl-aws "$WORK/aws.creds" "$WORK/aws.curlrc" || { rm -f "$WORK/aws.creds"; die "no usable AWS credentials"; }
  else
    py curl-aws env "$WORK/aws.curlrc" || die "no usable AWS credentials (aws version 2 is needed, or AWS_ACCESS_KEY_ID)"
  fi
  rm -f "$WORK/aws.creds"

  local create=(aws kms create-key --region "$REGION" --key-spec ECC_NIST_EDWARDS25519
    --key-usage SIGN_VERIFY --description "$NAME $RUN_ID (safe to delete)"
    --query KeyMetadata.KeyId --output text)
  AWS_CREATING=1
  if ! AWS_KEY_ID="$("${create[@]}" --multi-region 2>"$WORK/aws.err")"; then
    note "a multi-Region key was refused, trying a single-Region key"
    multi=0
    AWS_KEY_ID="$("${create[@]}" 2>"$WORK/aws.err")" || {
      AWS_KEY_ID=""
      AWS_CREATING=0
      echo "!! aws kms create-key failed: $(grep -o 'An error occurred ([A-Za-z]*)' "$WORK/aws.err" | head -n1)" >&2
      echo "!! if a key exists anyway, its description starts \"$NAME $RUN_ID\"" >&2
      return 1
    }
  fi
  [[ "$AWS_KEY_ID" =~ ^[A-Za-z0-9-]+$ ]] || { echo "!! unexpected key id; look for \"$NAME $RUN_ID\"" >&2; AWS_KEY_ID=""; return 1; }
  AWS_CREATING=0
  note "created key $AWS_KEY_ID"
  aws kms create-alias --region "$REGION" --alias-name "alias/$NAME-$RUN_ID" \
    --target-key-id "$AWS_KEY_ID" >/dev/null 2>"$WORK/aws.err" || note "the alias was refused"
  if [ "$multi" = 1 ]; then
    case "$AWS_KEY_ID" in
      mrk-*) AWS_MRK="a multi-Region key id starts with mrk-" ;;
      *) AWS_MRK="a multi-Region key id does NOT start with mrk-" ;;
    esac
  else
    AWS_MRK="not checked: the multi-Region key was refused"
  fi

  out="$WORK/aws-pub"
  for i in 1 2 3 4 5; do
    aws_get_public_key "$out"
    [ "$(status_of "$out")" = 200 ] && break
    sleep "$i"
  done
  if [ "$(status_of "$out")" = 200 ]; then
    py b64-file "$(py field "$out.body" PublicKey)" "$WORK/aws.der" 2>/dev/null || : >"$WORK/aws.der"
    AWS_SPKI="KeySpec $(py field "$out.body" KeySpec), SigningAlgorithms $(py field "$out.body" SigningAlgorithms), $(py spki "$WORK/aws.der")"
  else
    AWS_SPKI="GetPublicKey answered $(error_of aws "$out")"
  fi

  say "AWS: determinism"
  SIGN_HEADERS="not seen"; SIGN_FIELDS="not seen"
  determinism aws
  AWS_DET="$DET"; AWS_HEADERS="$SIGN_HEADERS"; AWS_FIELDS="$SIGN_FIELDS"
  if [ -s "$WORK/aws.der" ]; then verify_signature aws "$WORK/aws.der"; AWS_VERIFIED="$VERIFIED"; fi

  say "AWS: the message limit"
  AWS_LIMIT=""
  for size in 4096 4097; do
    spend 1 || { AWS_LIMIT="not run: the signing cap was reached"; break; }
    py message "$size" "$WORK/limit.msg"
    sign_body aws "$WORK/limit.msg" "$WORK/limit.req"
    sign aws "$WORK/limit.req" "$WORK/aws-limit"
    if [ "$(status_of "$WORK/aws-limit")" = 200 ]; then
      AWS_LIMIT="$AWS_LIMIT$size bytes: signed. "
    else
      AWS_LIMIT="$AWS_LIMIT$size bytes: $(error_of aws "$WORK/aws-limit"). "
    fi
  done

  say "AWS: latency"
  latency aws
  AWS_LAT="$LAT"
  say "AWS: burst"
  burst aws
  AWS_BURST="$BURST_RESULT"
  say "AWS: credential answer shapes"
  aws_shapes

  say "AWS: GetPublicKey on the disabled key"
  if aws kms disable-key --region "$REGION" --key-id "$AWS_KEY_ID" >/dev/null 2>"$WORK/aws.err"; then
    sleep 5 # key state changes are eventually consistent
    aws_get_public_key "$WORK/aws-disabled"
    if [ "$(status_of "$WORK/aws-disabled")" = 200 ]; then
      AWS_DISABLED="answers HTTP 200 with fields: $(py names "$WORK/aws-disabled.body")"
    else
      AWS_DISABLED="answers $(error_of aws "$WORK/aws-disabled")"
    fi
  else
    AWS_DISABLED="not checked: disable-key failed"
  fi
  aws_cleanup
  rm -f "$WORK/aws.curlrc"
}

# --- GCP -------------------------------------------------------------------------------------

GCP_DET="not run"; GCP_LIMIT="not run"; GCP_LAT="not run"; GCP_BURST="not run"
GCP_HEADERS="not run"; GCP_FIELDS="not run"; GCP_METADATA="not run"
GCP_DISABLED="not run"; GCP_AUDIT="not run"; GCP_VERIFIED="not run"; GCP_SPKI="not run"; GCP_DATA_ACCESS="unknown"

gcp_token() {
  gcloud auth print-access-token >"$WORK/gcp.token" 2>"$WORK/gcp.err" || return 1
  py curl-header Authorization "Bearer " "$WORK/gcp.token" "$WORK/gcp.curlrc" || return 1
  rm -f "$WORK/gcp.token"
}

gcp_get_public_key() { # out
  http "$1" -K "$WORK/gcp.curlrc" "https://cloudkms.googleapis.com/v1/$GCP_VERSION/publicKey"
}

gcp_metadata() {
  # unverified: the Metadata-Flavor header and the answer fields (ADR-0041)
  local out="$WORK/metadata" url="http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token" bare
  http "$out" --noproxy '*' --connect-timeout 2 -H "Metadata-Flavor: Google" "$url"
  if [ "$(status_of "$out")" = 000 ]; then
    GCP_METADATA="not checked: no metadata server here"
  else
    GCP_METADATA="HTTP $(status_of "$out"): $(py shape "$out.body")"
    http "$out-bare" --noproxy '*' --connect-timeout 2 "$url"
    bare="$(status_of "$out-bare")"
    GCP_METADATA="$GCP_METADATA; without the Metadata-Flavor header: HTTP $bare"
  fi
  rm -f "$out".* "$out-bare".*
}

# The most bytes `data` takes: bisect between 1 (signed) and 64 KiB.
gcp_limit() {
  local low=1 high="$GCP_MAX_BYTES" size refusal="" out="$WORK/gcp-limit"
  size="$high"
  while :; do
    spend 1 || { GCP_LIMIT="not finished: the signing cap was reached (at least $low bytes)"; return 0; }
    py message "$size" "$WORK/limit.msg"
    sign_body gcp "$WORK/limit.msg" "$WORK/limit.req"
    sign gcp "$WORK/limit.req" "$out"
    case "$(status_of "$out")" in
      200) low="$size" ;;
      400 | 413) high="$size"; refusal="$(error_of gcp "$out")" ;;
      *) GCP_LIMIT="inconclusive: $size bytes answered $(error_of gcp "$out") (at least $low bytes)"; return 0 ;;
    esac
    [ "$low" -ge "$GCP_MAX_BYTES" ] && { GCP_LIMIT="at least $GCP_MAX_BYTES bytes: no limit found"; return 0; }
    [ $((high - low)) -le 1 ] && break
    size=$(((low + high) / 2))
  done
  GCP_LIMIT="$low bytes signed, $high refused ($refusal)"
}

gcp_probe() {
  local out i state="" where=(--keyring "$KEY_RING" --location "$LOCATION" --project "$PROJECT")
  say "Cloud KMS in project $PROJECT, $LOCATION"
  gcp_token || { echo "!! gcloud auth print-access-token failed" >&2; return 1; }
  if ! gcloud kms keyrings describe "$KEY_RING" --location "$LOCATION" --project "$PROJECT" >/dev/null 2>&1; then
    gcloud kms keyrings create "$KEY_RING" --location "$LOCATION" --project "$PROJECT" >/dev/null 2>"$WORK/gcp.err" \
      || { echo "!! the key ring could not be made" >&2; return 1; }
    note "created key ring $KEY_RING (it cannot be deleted)"
  fi

  GCP_KEY="$NAME-$RUN_ID" # set before the call, so that cleanup runs if it half succeeds
  # unverified: check --default-algorithm and --destroy-scheduled-duration against the CLI's help before a live run
  gcloud kms keys create "$GCP_KEY" "${where[@]}" --purpose asymmetric-signing \
    --default-algorithm ec-sign-ed25519 --protection-level software \
    --destroy-scheduled-duration 1d --labels "purpose=$NAME" >/dev/null 2>"$WORK/gcp.err" \
    || { echo "!! gcloud kms keys create failed for $GCP_KEY" >&2; return 1; }
  note "created key $GCP_KEY"
  GCP_VERSION="projects/$PROJECT/locations/$LOCATION/keyRings/$KEY_RING/cryptoKeys/$GCP_KEY/cryptoKeyVersions/1"
  for i in $(seq 1 30); do
    state="$(gcloud kms keys versions describe 1 --key "$GCP_KEY" "${where[@]}" --format 'value(state)' 2>/dev/null || true)"
    [ "$state" = ENABLED ] && break
    sleep 2
  done
  [ "$state" = ENABLED ] || { echo "!! the key version did not become ENABLED" >&2; return 1; }

  out="$WORK/gcp-pub"
  gcp_get_public_key "$out"
  if [ "$(status_of "$out")" = 200 ]; then
    py json-field-file "$out.body" pem "$WORK/gcp.pem"
    py pem-der "$WORK/gcp.pem" "$WORK/gcp.der" 2>/dev/null || : >"$WORK/gcp.der"
    GCP_SPKI="algorithm $(py field "$out.body" algorithm), protectionLevel $(py field "$out.body" protectionLevel), $(py spki "$WORK/gcp.der"), fields: $(py names "$out.body")"
  else
    GCP_SPKI="getPublicKey answered $(error_of gcp "$out")"
  fi

  say "GCP: determinism"
  SIGN_HEADERS="not seen"; SIGN_FIELDS="not seen"
  determinism gcp
  GCP_DET="$DET"; GCP_HEADERS="$SIGN_HEADERS"; GCP_FIELDS="$SIGN_FIELDS"
  if [ -s "$WORK/gcp.der" ]; then verify_signature gcp "$WORK/gcp.der"; GCP_VERIFIED="$VERIFIED"; fi
  say "GCP: the data size limit"
  gcp_limit
  say "GCP: latency"
  latency gcp
  GCP_LAT="$LAT"
  say "GCP: burst"
  burst gcp
  GCP_BURST="$BURST_RESULT"
  say "GCP: the metadata server"
  gcp_metadata

  say "GCP: getPublicKey on the disabled version"
  # unverified: check `keys versions disable` against the CLI's help before a live run
  if gcloud kms keys versions disable 1 --key "$GCP_KEY" "${where[@]}" >/dev/null 2>"$WORK/gcp.err"; then
    sleep 5
    gcp_token || true
    gcp_get_public_key "$WORK/gcp-disabled"
    if [ "$(status_of "$WORK/gcp-disabled")" = 200 ]; then
      GCP_DISABLED="answers HTTP 200"
    else
      GCP_DISABLED="answers $(error_of gcp "$WORK/gcp-disabled")"
    fi
  else
    GCP_DISABLED="not checked: disabling the version failed"
  fi
  gcp_cleanup
  rm -f "$WORK/gcp.curlrc"
}

# --- audit logs, polled after the keys are already gone ---------------------------------------

aws_audit() {
  local start="$1" deadline=$((SECONDS + AUDIT_DEADLINE))
  say "AWS: looking for Sign in CloudTrail (up to $AUDIT_DEADLINE s)"
  while :; do
    # unverified: check --lookup-attributes against the CLI's help before a live run
    if ! aws cloudtrail lookup-events --region "$REGION" \
      --lookup-attributes AttributeKey=EventName,AttributeValue=Sign \
      --start-time "$start" --max-items 500 --output json >"$WORK/trail" 2>"$WORK/aws.err"; then
      AWS_AUDIT="not checked: lookup-events failed"
      return 0
    fi
    if grep -q -- "$AWS_PROBE_KEY" "$WORK/trail"; then
      AWS_AUDIT="Sign shows in CloudTrail event history"
      return 0
    fi
    [ "$SECONDS" -ge "$deadline" ] && break
    sleep "$AUDIT_INTERVAL"
  done
  AWS_AUDIT="Sign did not show within $AUDIT_DEADLINE s"
}

gcp_audit() {
  local key="$1" deadline=$((SECONDS + AUDIT_DEADLINE)) filter
  say "GCP: looking for AsymmetricSign in Cloud Audit Logs (up to $AUDIT_DEADLINE s)"
  if gcloud projects get-iam-policy "$PROJECT" --format json >"$WORK/iam" 2>"$WORK/gcp.err"; then
    GCP_DATA_ACCESS="$(py audit-config "$WORK/iam")"
  fi
  rm -f "$WORK/iam"
  # unverified: the method name AsymmetricSign in the audit log
  filter="protoPayload.serviceName=\"cloudkms.googleapis.com\" AND protoPayload.methodName=\"AsymmetricSign\" AND protoPayload.resourceName:\"$key\""
  while :; do
    if ! gcloud logging read "$filter" --project "$PROJECT" --freshness 2h --limit 1 \
      --format 'value(insertId)' >"$WORK/log" 2>"$WORK/gcp.err"; then
      GCP_AUDIT="not checked: gcloud logging read failed"
      return 0
    fi
    if [ -s "$WORK/log" ]; then
      GCP_AUDIT="AsymmetricSign shows in the logs; data access logs: $GCP_DATA_ACCESS"
      return 0
    fi
    [ "$SECONDS" -ge "$deadline" ] && break
    sleep "$AUDIT_INTERVAL"
  done
  GCP_AUDIT="AsymmetricSign did not show within $AUDIT_DEADLINE s; data access logs: $GCP_DATA_ACCESS"
}

# --- the summary, row by row as ADR-0041 section 10 ------------------------------------------

row() { printf '| %s | %s |\n' "$1" "$2"; }

summary() {
  SUMMARY_DUE=0
  say "summary (ADR-0041 section 10), $(date -u +%Y-%m-%d), $SIGNS_USED signing requests"
  row "Fact" "Result"
  row "---" "---"
  row "Measured token signing-input sizes (PR 1)" "not measured by this probe"
  row "Determinism of AWS ED25519_SHA_512, GCP EC_SIGN_ED25519, each HSM's CKM_EDDSA" "AWS: $AWS_DET; $AWS_VERIFIED. GCP: $GCP_DET; $GCP_VERIFIED. HSM: not probed"
  row "GCP asymmetricSign size limit" "$GCP_LIMIT"
  row "Whether GCP logs asymmetricSign by default or needs data access audit logs" "$GCP_AUDIT"
  row "AWS Ed25519 Sign quota and latency" "latency: $AWS_LAT. Burst: $AWS_BURST. The quota itself is not measured"
  row "GCP quotas, per-Region scope" "latency: $GCP_LAT. Burst: $GCP_BURST. The scope is not measured"
  row "GetPublicKey on a disabled AWS key" "$AWS_DISABLED"
  row "SoftHSM2 or kryoptic Ed25519 support" "not probed"
  row "mrk- prefix of multi-Region key ids" "$AWS_MRK"
  row "STS endpoints per partition" "$AWS_STS"
  if [ "$AWS_HEADERS" = "not run" ] || [ "$AWS_HEADERS" = "not seen" ]; then
    AWS_JSON="not checked: no Sign succeeded"
  else
    AWS_JSON="Sign was accepted with X-Amz-Target TrentService.Sign and application/x-amz-json-1.1; response headers: $AWS_HEADERS; response fields: $AWS_FIELDS"
  fi
  row "KMS JSON headers" "$AWS_JSON"
  row "Throttling error name" "AWS: $AWS_BURST. GCP: $GCP_BURST"
  row "Container and metadata answer shapes" "container: $AWS_CONTAINER. Metadata: $GCP_METADATA"
  echo
  echo "Also measured:"
  row "AWS message limit" "$AWS_LIMIT"
  row "AWS Sign in CloudTrail with the account's settings" "$AWS_AUDIT"
  row "AWS GetPublicKey" "$AWS_SPKI"
  row "GCP getPublicKey" "$GCP_SPKI"
  row "GCP asymmetricSign response" "headers: $GCP_HEADERS; fields: $GCP_FIELDS"
  row "GCP getPublicKey on a disabled version" "$GCP_DISABLED"
}

# --- run ---------------------------------------------------------------------------------------

AWS_PROBE_KEY=""
GCP_PROBE_KEY=""
START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SUMMARY_DUE=1
# Called plainly, so that `set -e` stays on inside. A failure in one backend ends the run and
# the EXIT trap cleans up and prints what was measured; run the other backend on its own.
if [ "$RUN_AWS" = 1 ]; then
  aws_probe
  AWS_PROBE_KEY="$AWS_KEY_ID"
fi
if [ "$RUN_GCP" = 1 ]; then
  gcp_probe
  GCP_PROBE_KEY="$GCP_KEY"
fi
if [ -n "$AWS_PROBE_KEY" ]; then aws_audit "$START"; fi
if [ -n "$GCP_PROBE_KEY" ]; then gcp_audit "$GCP_PROBE_KEY"; fi

summary
