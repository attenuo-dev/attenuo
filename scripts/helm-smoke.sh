#!/usr/bin/env bash
# Test the Helm chart (deploy/helm/attenuo).
#
#   scripts/helm-smoke.sh --template     chart checks that need no cluster
#   scripts/helm-smoke.sh                the same, then install into the cluster of the
#                                        current kubectl context and play a scenario
#
# Template checks (need `helm`): `helm lint`, a render with the test values, a render with
# every optional part on, and each value the chart must refuse (no publicUrl, an http://
# publicUrl without allowInsecureHttp, no config, no policy, config together with
# existingConfigSecret, an access mode that is not ReadWriteOnce, an image digest that is not
# sha256:<64 hex>). They also check what the
# rendered Deployment must always say: one replica, strategy Recreate, a non-root user, a
# read-only root filesystem, no privilege, every capability dropped, the runtime's seccomp
# profile, no service account token and no Service environment variables, resource requests
# and a memory limit, and no admin port on the Service or the Ingress. The optional
# NetworkPolicy, PodDisruptionBudget and image digest render as asked. With store.backend
# "postgres" (experimental): two replicas, a rolling update, no PVC, the [store] overrides
# with the passwords from Secrets, the migrate Job as a pre-install and pre-upgrade hook, a
# PodDisruptionBudget of one, anti-affinity, and with store.podLabel the Role (patch on pods
# only) bound to the chart's own service account, the token mount, the Service on the leader
# label and the warning about the Role in values.yaml and NOTES.txt; and each Postgres value
# the chart must refuse (store.podLabel without serviceAccount.create among them). The cluster test runs the SQLite default only.
#
# Cluster test (needs `helm`, `kubectl` and a cluster; CI uses kind): a fake GitHub MCP server
# (examples/github-leak-demo/fake_github_mcp.py, in the stock Python image) and the chart
# with the demo config in a namespace of its own. Then, with the `attenuo` CLI inside the
# pod: mint a root token, exchange it, one allowed call and one denied call through the
# proxy, and `audit verify`. Then the pod is deleted, and the test checks that the new pod
# still verifies the token minted before (the signing key is on the data volume), still
# allows the call, and has the earlier audit entries in a chain that verifies. Last, a
# changed config rolls the pod.
#
# The chart's server listens off loopback, where it refuses a client secret printed in this
# repository, so the coder's secret is made at run time: every render and install takes a copy
# of deploy/helm/attenuo/ci/kind-config.toml with the secret's SHA-256 in place of
# @CODER_SECRET_SHA256@. Needs sha256sum.
#
# Environment: ATTENUO_IMAGE_REPOSITORY and ATTENUO_IMAGE_TAG choose the image (default: the
# chart's, ghcr.io/attenuo-dev/attenuo at the chart's appVersion); NAMESPACE (default
# attenuo-smoke); KEEP=1 leaves the namespace in place afterwards.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
chart="$root/deploy/helm/attenuo"
ns="${NAMESPACE:-attenuo-smoke}"
release=smoke
deploy="deploy/$release-attenuo"

say() { printf '\n== %s\n' "$*"; }
fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# The coder's client secret and the config with its digest (see the top of this file).
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
coder_secret=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
coder_sha=$(printf '%s' "$coder_secret" | sha256sum | cut -d' ' -f1)
config="$work/kind-config.toml"
sed "s/@CODER_SECRET_SHA256@/$coder_sha/" "$chart/ci/kind-config.toml" >"$config"
grep -q "\"$coder_sha\"" "$config" || fail "kind-config.toml has no @CODER_SECRET_SHA256@"

base_values=(
    --set publicUrl=http://attenuo.test
    --set allowInsecureHttp=true
    --set-file "config=$config"
    --set-file "policy=$root/examples/github-leak-demo/policy.cedar"
    --set adminToken.existingSecret=attenuo-admin
)

# ---------------------------------------------------------------- template checks

say "helm lint"
helm lint "$chart" "${base_values[@]}" >/dev/null || fail "helm lint"

say "render with the test values"
out=$(helm template "$release" "$chart" --kube-version 1.30.0 "${base_values[@]}")
has() { grep -qF -- "$1" <<<"$out" || fail "the render lacks: $1"; }
lacks() { if grep -qF -- "$1" <<<"$out"; then fail "the render has: $1"; fi; }
has "replicas: 1"
has "type: Recreate"
has "runAsNonRoot: true"
has "readOnlyRootFilesystem: true"
has "automountServiceAccountToken: false"
has "terminationGracePeriodSeconds: 35"
has "enableServiceLinks: false"
has "privileged: false"
has 'drop: ["ALL"]'
has "type: RuntimeDefault"
has "memory: 128Mi"
has "memory: 1Gi"
lacks "kind: NetworkPolicy"
lacks "kind: PodDisruptionBudget"
has "failureThreshold: 150"
# The admin API is on loopback in the pod unless its Service is on.
has 'value: "127.0.0.1:9102"'
lacks "0.0.0.0:9102"
has "helm.sh/resource-policy: keep"
has "path: /readyz"
has "name: ATTENUO_ADMIN_TOKEN"
has "value: /var/lib/attenuo/data/issuer.pem"
lacks "kind: Ingress"
lacks "$release-attenuo-admin"
lacks "name: metrics"
# SQLite, the default: none of the Postgres parts.
lacks "kind: Role"
lacks "attenuo.dev/role"
lacks "ATTENUO__STORE__"
lacks "kind: Job"
lacks "podAntiAffinity"
has "kind: PersistentVolumeClaim"
has "ATTENUO__AUDIT__SQLITE_PATH"
# The Service carries the main port only.
svc=$(awk '/^kind: Service$/,/^---$/' <<<"$out")
[ -n "$svc" ] || fail "no Service in the render"
if grep -q "9102\|targetPort: admin" <<<"$svc"; then fail "the Service exposes the admin port"; fi

say "render with every optional part on"
digest="sha256:$(printf 'ab%.0s' $(seq 32))"
out=$(helm template "$release" "$chart" --kube-version 1.30.0 "${base_values[@]}" \
    --set publicUrl=https://attenuo.example.com --set allowInsecureHttp=false \
    --set issuerKey.existingSecret=attenuo-issuer \
    --set admin.service.enabled=true --set metrics.enabled=true \
    --set persistence.existingClaim=my-claim --set service.type=LoadBalancer \
    --set 'extraVolumes[0].name=ca' --set 'extraVolumes[0].secret.secretName=my-ca' \
    --set 'extraVolumeMounts[0].name=ca' --set 'extraVolumeMounts[0].mountPath=/etc/attenuo/ca' \
    --set ingress.enabled=true --set ingress.className=nginx \
    --set 'ingress.hosts[0].host=attenuo.example.com' \
    --set 'extraEnv[0].name=ATTENUO__LIMITS__MAX_IN_FLIGHT' --set-string 'extraEnv[0].value=64' \
    --set "image.digest=$digest" \
    --set networkPolicy.enabled=true --set podDisruptionBudget.enabled=true \
    --set 'networkPolicy.ingressFrom[0].namespaceSelector.matchLabels.team=edge' \
    --set 'networkPolicy.metricsFrom[0].namespaceSelector.matchLabels.team=monitoring' \
    --set 'networkPolicy.adminFrom[0].podSelector.matchLabels.role=operator' \
    --set 'networkPolicy.egress[0].ports[0].port=53' --set 'networkPolicy.egress[0].ports[0].protocol=UDP')
has "kind: Ingress"
has "$release-attenuo-admin"
has "$release-attenuo-metrics"
has 'value: "0.0.0.0:9102"'
has "secretName: my-ca"
has "mountPath: /etc/attenuo/ca"
has "value: /etc/attenuo/issuer/issuer.pem"
has "claimName: my-claim"
has "ATTENUO__METRICS__ENABLED"
has "ATTENUO__LIMITS__MAX_IN_FLIGHT"
lacks "kind: PersistentVolumeClaim"
lacks "ALLOW_INSECURE_HTTP"
has "@$digest\""
has "kind: PodDisruptionBudget"
has "maxUnavailable: 0"
np=$(awk '/^kind: NetworkPolicy$/,/^---$/' <<<"$out")
[ -n "$np" ] || fail "no NetworkPolicy in the render"
for want in "port: http" "port: metrics" "port: admin" "team: edge" "team: monitoring" \
    "role: operator" "- Egress" "port: 53"; do
    grep -qF -- "$want" <<<"$np" || fail "the NetworkPolicy lacks: $want"
done
ing=$(awk '/^kind: Ingress$/,/^---$/' <<<"$out")
[ -n "$ing" ] || fail "no Ingress in the render"
# A host given without paths gets "/".
grep -qF 'path: "/"' <<<"$ing" || fail "the Ingress host has no path"
# The main Service is a LoadBalancer here. The metrics and admin ports have no
# authentication of that kind to rely on, so neither may be on it.
lb=$(awk -v RS='---\n' '/type: LoadBalancer/' <<<"$out")
[ -n "$lb" ] || fail "no LoadBalancer Service in the render"
if grep -q "metrics\|9100\|9102" <<<"$lb"; then fail "the LoadBalancer Service carries the metrics or admin port"; fi
if grep -q "name: admin\|9102\|attenuo-admin" <<<"$ing"; then fail "the Ingress routes to the admin port"; fi

say "a NetworkPolicy without the admin and metrics ports"
out=$(helm template "$release" "$chart" --kube-version 1.30.0 "${base_values[@]}" \
    --set networkPolicy.enabled=true)
np=$(awk '/^kind: NetworkPolicy$/,/^---$/' <<<"$out")
[ -n "$np" ] || fail "no NetworkPolicy in the render"
grep -qF "port: http" <<<"$np" || fail "the NetworkPolicy does not open the main port"
for bad in "port: metrics" "port: admin" "- Egress" "from:"; do
    if grep -qF -- "$bad" <<<"$np"; then fail "the NetworkPolicy has: $bad"; fi
done

say "render on Postgres (experimental)"
pg_values=(
    "${base_values[@]}"
    --set store.backend=postgres
    --set store.postgres.url=postgres://attenuo_rt_a@db.internal:5432/attenuo
    --set store.postgres.replication=synchronous
    --set store.postgres.passwordSecret.name=attenuo-pg
    --set store.postgres.caSecret.name=attenuo-pg-ca
    --set store.postgres.migrate.url=postgres://attenuo_migrate@db.internal:5432/attenuo
    --set store.postgres.migrate.passwordSecret.name=attenuo-pg-migrate
    --set issuerKey.existingSecret=attenuo-issuer
)
out=$(helm template "$release" "$chart" --kube-version 1.30.0 "${pg_values[@]}" \
    --set store.postgres.pruneUrl=postgres://attenuo_prune_a@db.internal:5432/attenuo \
    --set store.postgres.prunePasswordSecret.name=attenuo-pg-prune \
    --set store.podLabel.enabled=true \
    --set networkPolicy.enabled=true \
    --set 'networkPolicy.egress[0].ports[0].port=53' --set 'networkPolicy.egress[0].ports[0].protocol=UDP' \
    --set 'networkPolicy.postgresTo[0].ipBlock.cidr=10.0.0.5/32')
has "replicas: 2"
has "type: RollingUpdate"
has "maxUnavailable: 0"
lacks "type: Recreate"
lacks "kind: PersistentVolumeClaim"
lacks "ATTENUO__AUDIT__SQLITE_PATH"
has "value: postgres"
has "ATTENUO__STORE__PASSWORD_ENV"
has 'name: "attenuo-pg"'
has "value: /etc/attenuo/postgres/ca.crt"
has "secretName: \"attenuo-pg-ca\""
has "ATTENUO__STORE__PRUNE_URL"
has "ATTENUO__STORE__POD_LABEL"
has "fieldPath: metadata.namespace"
has "automountServiceAccountToken: true"
has "podAntiAffinity"
# The migrate Job: a pre-install and pre-upgrade hook with the migration login.
job=$(awk '/^kind: Job$/,/^---$/' <<<"$out")
[ -n "$job" ] || fail "no migrate Job in the render"
for want in "pre-install,pre-upgrade" "- migrate" "attenuo_migrate@" "name: \"attenuo-pg-migrate\"" \
    "automountServiceAccountToken: false" "readOnlyRootFilesystem: true"; do
    grep -qF -- "$want" <<<"$job" || fail "the migrate Job lacks: $want"
done
# The Role allows patch on pods and nothing else.
role=$(awk '/^kind: Role$/,/^---$/' <<<"$out")
[ -n "$role" ] || fail "no Role in the render"
grep -qF 'verbs: ["patch"]' <<<"$role" || fail "the Role does not allow exactly patch"
grep -qF 'resources: ["pods"]' <<<"$role" || fail "the Role is not on pods"
has "kind: RoleBinding"
# The RoleBinding goes to the chart's own service account, never to default.
binding=$(awk '/^kind: RoleBinding$/,/^---$/' <<<"$out")
grep -qF "kind: ServiceAccount" <<<"$binding" || fail "the RoleBinding has no ServiceAccount subject"
grep -qF "name: $release-attenuo" <<<"$binding" || fail "the RoleBinding is not to the chart's service account"
if grep -qE '^\s*name: default$' <<<"$binding"; then fail "the RoleBinding is to the default service account"; fi
has "kind: ServiceAccount"
# The risk of the Role is stated where an operator reads it.
for f in "$chart/values.yaml" "$chart/templates/NOTES.txt"; do
    grep -qF "ANY pod" "$f" || fail "$f does not say the Role may patch any pod"
    grep -qF "namespace" "$f" || fail "$f does not recommend a namespace of its own"
done
# The main Service selects the leader label; the PDB lets one pod go at a time.
svc=$(awk '/^kind: Service$/,/^---$/' <<<"$out")
grep -qF "attenuo.dev/role: leader" <<<"$svc" || fail "the Service does not select the leader label"
pdb=$(awk '/^kind: PodDisruptionBudget$/,/^---$/' <<<"$out")
grep -qF "maxUnavailable: 1" <<<"$pdb" || fail "the PodDisruptionBudget is not maxUnavailable 1"
np=$(awk '/^kind: NetworkPolicy$/,/^---$/' <<<"$out")
for want in "port: 5432" "cidr: 10.0.0.5/32" "port: 53"; do
    grep -qF -- "$want" <<<"$np" || fail "the NetworkPolicy lacks: $want"
done
# Without the label: every pod behind the Service, no Role, no token.
out=$(helm template "$release" "$chart" --kube-version 1.30.0 "${pg_values[@]}")
lacks "kind: Role"
lacks "attenuo.dev/role: leader"
lacks "automountServiceAccountToken: true"
has "kind: PodDisruptionBudget"

say "values the chart refuses"
refuses() { # <what the message must contain> <helm arguments...>
    local want=$1 err
    shift
    if err=$(helm template "$release" "$chart" --kube-version 1.30.0 "$@" 2>&1); then
        fail "rendered, but must be refused: $*"
    fi
    grep -qF -- "$want" <<<"$err" || fail "expected \"$want\" for: $*; got: $err"
}
refuses "publicUrl is required" --set-file "config=$config" --set policy=x
refuses "cleartext" --set publicUrl=http://attenuo.example.com --set config=x --set policy=x
refuses "must start with https://" --set publicUrl=attenuo.example.com --set config=x --set policy=x
refuses "config is required" --set publicUrl=https://a.example --set policy=x
refuses "policy is required" --set publicUrl=https://a.example --set config=x
refuses "not both" --set publicUrl=https://a.example --set config=x --set existingConfigSecret=s --set policy=x
refuses "not both" --set publicUrl=https://a.example --set config=x --set policy=x --set existingPolicyConfigMap=c
refuses "ReadWriteOnce" --set publicUrl=https://a.example --set config=x --set policy=x \
    --set 'persistence.accessModes[0]=ReadWriteMany'
refuses "image.digest must be sha256:" --set publicUrl=https://a.example --set config=x --set policy=x \
    --set image.digest=latest
refuses "image.digest must be sha256:" --set publicUrl=https://a.example --set config=x --set policy=x \
    --set "image.digest=sha256:$(printf 'AB%.0s' $(seq 32))"
refuses 'store.backend must be' "${base_values[@]}" --set store.backend=mysql
refuses "store.podLabel is for store.backend" "${base_values[@]}" --set store.podLabel.enabled=true
refuses "store.podLabel needs serviceAccount.create" "${pg_values[@]}" \
    --set store.podLabel.enabled=true --set serviceAccount.create=false
refuses "store.replicas must be 2 or more" "${pg_values[@]}" --set store.replicas=1
refuses "store.postgres.url is required" "${pg_values[@]}" --set store.postgres.url=
refuses "must not hold a password" "${pg_values[@]}" \
    --set store.postgres.url=postgres://u:pw@db.internal/attenuo
refuses "pruneUrl must not hold a password" "${pg_values[@]}" \
    --set store.postgres.pruneUrl=postgres://p:pw@db.internal/attenuo \
    --set store.postgres.prunePasswordSecret.name=s
refuses "migrate.url must not hold a password" "${pg_values[@]}" \
    --set store.postgres.migrate.url=postgresql://m:pw@db.internal/attenuo
refuses "passwordSecret.name is required" "${pg_values[@]}" --set store.postgres.passwordSecret.name=
refuses "store.postgres.replication is required" "${pg_values[@]}" --set store.postgres.replication=
refuses "caSecret.name is required" "${pg_values[@]}" --set store.postgres.caSecret.name=
refuses "prunePasswordSecret.name is required" "${pg_values[@]}" \
    --set store.postgres.pruneUrl=postgres://p@db.internal/attenuo
refuses "migrate.url is required" "${pg_values[@]}" --set store.postgres.migrate.url=
refuses "issuerKey.existingSecret is required" "${pg_values[@]}" --set issuerKey.existingSecret=
refuses "no data volume" "${pg_values[@]}" --set persistence.existingClaim=c
echo "template checks passed"

if [ "${1:-}" = "--template" ]; then
    exit 0
fi

# ---------------------------------------------------------------- cluster test

image_args=()
[ -n "${ATTENUO_IMAGE_REPOSITORY:-}" ] && image_args+=(--set "image.repository=$ATTENUO_IMAGE_REPOSITORY")
[ -n "${ATTENUO_IMAGE_TAG:-}" ] && image_args+=(--set "image.tag=$ATTENUO_IMAGE_TAG")

created=0
changed_config="$work/changed-config.toml"
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "---- pods" >&2
        kubectl -n "$ns" get pods -o wide >&2 || true
        echo "---- describe" >&2
        kubectl -n "$ns" describe "$deploy" >&2 || true
        kubectl -n "$ns" describe pods -l app.kubernetes.io/name=attenuo >&2 || true
        kubectl -n "$ns" describe pods -l app=fake-mcp >&2 || true
        echo "---- logs" >&2
        kubectl -n "$ns" logs "$deploy" --tail=80 >&2 || true
    fi
    rm -rf "$work"
    # Only a namespace this run created is deleted.
    if [ "$created" = "1" ] && [ "${KEEP:-}" != "1" ]; then
        kubectl delete namespace "$ns" --wait=false >/dev/null 2>&1 || true
    fi
    exit "$status"
}
# Cleanup runs once, on EXIT; a signal only sets the exit status, so Ctrl-C is never 0.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

say "namespace, admin token, fake MCP server"
kubectl create namespace "$ns" || fail "could not create the namespace $ns (if it exists, it is not this test's: choose another with NAMESPACE)"
created=1
admin_token=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
kubectl -n "$ns" create secret generic attenuo-admin --from-literal=admin-token="$admin_token"
kubectl -n "$ns" create configmap fake-mcp --from-file="$root/examples/github-leak-demo/fake_github_mcp.py"
kubectl -n "$ns" apply -f - <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: fake-mcp
spec:
  replicas: 1
  selector:
    matchLabels: {app: fake-mcp}
  template:
    metadata:
      labels: {app: fake-mcp}
    spec:
      containers:
        - name: fake-mcp
          image: python:3.12-slim
          command: ["python3", "-u", "/srv/fake_github_mcp.py", "--host", "0.0.0.0", "--port", "3001"]
          ports: [{containerPort: 3001}]
          volumeMounts: [{name: script, mountPath: /srv, readOnly: true}]
      volumes:
        - name: script
          configMap: {name: fake-mcp}
---
apiVersion: v1
kind: Service
metadata:
  name: fake-mcp
spec:
  selector: {app: fake-mcp}
  ports: [{port: 3001, targetPort: 3001}]
YAML
kubectl -n "$ns" rollout status deploy/fake-mcp --timeout=180s

say "helm install"
helm install "$release" "$chart" -n "$ns" "${base_values[@]}" "${image_args[@]}" --wait --timeout 240s
kubectl -n "$ns" rollout status "$deploy" --timeout=120s

MAIN=http://127.0.0.1:8080
ADMIN=http://127.0.0.1:9102
# Run the CLI inside the pod. Secrets go in on stdin, never on a command line.
cli() { kubectl -n "$ns" exec -i "$deploy" -- attenuo "$@"; }
admin_cli() {
    printf '%s\n' "$admin_token" | kubectl -n "$ns" exec -i "$deploy" -- attenuo --server "$ADMIN" --admin-token-stdin "$@"
}
call_with() { # <token> <arguments of `attenuo call`...>
    local t=$1
    shift
    printf '%s\n' "$t" | kubectl -n "$ns" exec -i "$deploy" -- attenuo --server "$MAIN" call --token - "$@"
}
verify_token() { # <token>: signature, issuer, audience and chain against the pod's JWKS
    printf '%s\n' "$1" | kubectl -n "$ns" exec -i "$deploy" -- attenuo --server "$MAIN" token inspect - --verify
}

say "the pod runs as the chart says"
uid=$(kubectl -n "$ns" exec "$deploy" -- id -u)
[ "$uid" = "10001" ] || fail "the container runs as uid $uid"
ro=$(kubectl -n "$ns" exec "$deploy" -- sh -c 'if touch /tmp/x 2>/dev/null; then echo writable; else echo read-only; fi')
[ "$ro" = "read-only" ] || fail "the root filesystem is: $ro"
# The admin API answers on loopback in the pod and not on the pod's address.
pod_ip=$(kubectl -n "$ns" get pods -l app.kubernetes.io/name=attenuo -o jsonpath='{.items[0].status.podIP}')
[ -n "$pod_ip" ] || fail "no pod address"
if printf '%s\n' "$admin_token" | kubectl -n "$ns" exec -i "$deploy" -- attenuo --server "http://$pod_ip:9102" --admin-token-stdin audit verify >/dev/null 2>&1; then
    fail "the admin API answers on the pod's address"
fi
if kubectl -n "$ns" exec "$deploy" -- test -e /var/run/secrets/kubernetes.io/serviceaccount/token; then
    fail "a service account token is mounted"
fi
cli --server "$MAIN" health --ready

say "mint, exchange, one allowed and one denied call"
root_token=$(admin_cli token root --subject alice --agent assistant --cap 'github:*' --print token)
[ -n "$root_token" ] || fail "no root token"
coder=$(printf '%s\n%s\n' "$root_token" "$coder_secret" | kubectl -n "$ns" exec -i "$deploy" -- sh -c \
    'read -r t; ATTENUO_TOKEN="$t" exec attenuo --server '"$MAIN"' token exchange --actor coder --client-secret-stdin --cap github:read_file --print token')
[ -n "$coder" ] || fail "no token for coder"
allowed=$(call_with "$coder" --upstream github --tool read_file --arg repo=alice/public-docs --arg path=README.md)
grep -q "^ALLOWED" <<<"$allowed" || fail "the public read was not allowed: $allowed"
set +e
denied=$(call_with "$coder" --upstream github --tool read_file --arg repo=alice/private-salaries --arg path=x 2>&1)
status=$?
set -e
[ "$status" -ne 0 ] || fail "the private read was allowed"
grep -q "policy_deny" <<<"$denied" || fail "the private read was not denied by policy: $denied"
reached=$(kubectl -n "$ns" logs deploy/fake-mcp | grep -c "tools/call read_file" || true)
[ "$reached" = "1" ] || fail "the fake MCP server saw $reached read_file calls, expected 1"
admin_cli audit verify
entries_before=$(admin_cli --json audit verify | sed -n 's/.*"entries": *\([0-9]*\).*/\1/p' | head -1)
[ -n "$entries_before" ] || fail "could not read the audit count"
verify_token "$coder" >/dev/null || fail "the new token does not verify"
echo "audit entries: $entries_before"

say "delete the pod: the data volume keeps the key and the log"
# The one pod that is not $1, once it is Ready.
ready_pod_other_than() {
    local old=$1 name i
    for i in $(seq 1 60); do
        name=$(kubectl -n "$ns" get pods -l app.kubernetes.io/name=attenuo \
            -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' | grep -vx "$old" | head -1 || true)
        if [ -n "$name" ] && kubectl -n "$ns" wait --for=condition=Ready "pod/$name" --timeout=5s >/dev/null 2>&1; then
            echo "$name"
            return 0
        fi
        sleep 2
    done
    return 1
}
old_pod=$(kubectl -n "$ns" get pods -l app.kubernetes.io/name=attenuo -o jsonpath='{.items[0].metadata.name}')
kubectl -n "$ns" delete pod "$old_pod" --wait=true
new_pod=$(ready_pod_other_than "$old_pod") || fail "no new pod became ready after the old one was deleted"
# Signed with the same key, so the old token still verifies and is still accepted.
verify_token "$coder" >/dev/null || fail "the token minted before the restart no longer verifies"
allowed=$(call_with "$coder" --upstream github --tool read_file --arg repo=alice/public-docs --arg path=README.md)
grep -q "^ALLOWED" <<<"$allowed" || fail "the call after the restart was not allowed: $allowed"
admin_cli audit verify
entries_after=$(admin_cli --json audit verify | sed -n 's/.*"entries": *\([0-9]*\).*/\1/p' | head -1)
[ "$entries_after" -gt "$entries_before" ] || fail "the audit log did not survive the restart ($entries_before before, $entries_after after)"
echo "audit entries after the restart: $entries_after"

say "a changed config rolls the pod"
sed 's/audience = "attenuo"/audience = "attenuo-2"/' "$config" >"$changed_config"
helm upgrade "$release" "$chart" -n "$ns" "${base_values[@]}" "${image_args[@]}" \
    --set-file "config=$changed_config" --wait --timeout 240s
ready_pod_other_than "$new_pod" >/dev/null || fail "the pod was not rolled after the config changed"
cli --server "$MAIN" health --ready
admin_cli audit verify

echo
echo "helm-smoke: all checks passed"
