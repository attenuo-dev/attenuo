# Kubernetes hardening

This page lists what the Helm chart in `deploy/helm/attenuo` does by default, what to add for production, why it runs one replica on SQLite, and what changes on the experimental Postgres store ([below](#on-the-postgres-store)). The install itself is in [Deploying](deploying.md#kubernetes-helm).

**How this page was checked.** Every default below was read from the chart's templates and `values.yaml` at the commit that added this page. `helm` and `kubectl` are not installed on the machine this page was written on, so the chart was **not rendered** here. `scripts/helm-smoke.sh --template` checks the rendered output for each default named here, and CI runs it (job `helm chart`), together with an install into a kind cluster. The values marked *new* were added after 0.2.1 and are not in the chart of the 0.2.1 tag.

## What the chart does by default

| Area | Default | Notes |
|---|---|---|
| Replicas | exactly 1, `strategy: Recreate` | On SQLite, the default, no value changes it. See [Why one replica](#why-one-replica). With `store.backend=postgres`, `store.replicas` (2 or more) and a rolling update ([below](#on-the-postgres-store)). |
| User | `runAsNonRoot: true`, uid and gid 10001, `fsGroup: 10001` (`OnRootMismatch`) | The image's `attenuo` user. |
| Privilege | `allowPrivilegeEscalation: false`, `privileged: false` (*new*: explicit), `capabilities: drop: ["ALL"]` | The server needs no capability: it listens on ports above 1024. |
| Seccomp | `RuntimeDefault` on the pod | |
| Root filesystem | `readOnlyRootFilesystem: true` | The only writable place is the data volume at `/var/lib/attenuo`, which is also the working directory. SQLite falls back to the working directory for temporary files when `/tmp` is not writable, so `audit compact` and `audit backup` run inside the pod. |
| Service account | its own, `automountServiceAccountToken: false` | The server never talks to the Kubernetes API and needs no Role, unless `store.podLabel.enabled` ([below](#on-the-postgres-store)). |
| Service links | `enableServiceLinks: false` (*new*) | Before, Kubernetes put `<SERVICE>_PORT` style variables for every Service in the namespace into the container. A Service named `attenuo--<x>` makes `ATTENUO__<X>_...` variables, which the server reads as config overrides and refuses at start. This was checked by starting the server with such variables: it exits with `environment overrides refused`. |
| Admin API | listens on `127.0.0.1:9102` in the pod | No Service, no Ingress. Reach it with `kubectl port-forward`. `admin.service.enabled=true` opens it to the cluster; then add a NetworkPolicy. |
| Metrics | off; when on, port 9100 with a ClusterIP Service of its own | Never on the main Service. No authentication: restrict it with a NetworkPolicy. |
| Probes | startup `/healthz` (up to 5 minutes, for migrations), liveness `/healthz`, readiness `/readyz` | `/readyz` fails when the audit log or lease store does not answer, or the last append failed (a full disk). |
| Shutdown | `terminationGracePeriodSeconds: 35` | 10 s drain, then the checkpoint sink and notifiers. |
| Resources | *new*: requests `cpu: 100m`, `memory: 128Mi`; limit `memory: 1Gi`. Before: none. This is a breaking change for a pod that used more than 1 GiB ([upgrading](upgrading.md#every-breaking-change-in-030)). | No CPU limit, so the server is not throttled under a burst. See [capacity](capacity.md#memory) for what it used under load. |
| Secrets | config in a Secret (mode `0440`); admin token from a Secret you create, as an environment variable; issuer key from a Secret you create (mode `0440`), mounted read-only | Without `issuerKey.existingSecret` the server creates the key on the data volume. |
| Data volume | a `ReadWriteOnce` claim of 2 Gi, kept on `helm uninstall` | `ReadWriteMany` and any other mode are refused by the chart. |
| Image | `ghcr.io/attenuo-dev/attenuo` at the chart's `appVersion`, `IfNotPresent` | *new*: `image.digest` pins a digest; the render fails unless it is `sha256:` and 64 lowercase hex digits. |
| NetworkPolicy | none (*new*: optional, `networkPolicy.enabled`) | |
| PodDisruptionBudget | none (*new*: optional, `podDisruptionBudget.enabled`) | See [Disruptions](#disruptions). |

The pod as rendered meets the `restricted` Pod Security Standard by reading: non-root, no privilege escalation, all capabilities dropped, `RuntimeDefault` seccomp, and only Secret, ConfigMap, PVC and emptyDir volumes. This was not checked against an admission controller.

## What to add for production

1. **Label the namespace** for Pod Security Admission: `kubectl label ns attenuo pod-security.kubernetes.io/enforce=restricted`.
2. **Manage the issuer key yourself**: `issuerKey.existingSecret`. The default key on the data volume is lost with the volume, and then every token and every checkpoint signature stops verifying. Back it up apart from the database ([Backup and restore](backup-restore.md)).
3. **Pin the image by digest** (`image.digest=sha256:...`) after checking its signature with `cosign verify` ([0.6.0 release notes](../release/0.6.0.md#verifying-the-container-image)). A tag can be moved; a digest cannot.
4. **Turn on the NetworkPolicy** and name your peers:

   ```yaml
   networkPolicy:
     enabled: true
     ingressFrom:            # who reaches the main port; empty means everyone
       - namespaceSelector:
           matchLabels:
             kubernetes.io/metadata.name: ingress-nginx
     metricsFrom:            # who scrapes /metrics (needs metrics.enabled)
       - namespaceSelector:
           matchLabels:
             kubernetes.io/metadata.name: monitoring
     adminFrom: []           # who reaches the admin API (needs admin.service.enabled); empty means nobody
     egress:                 # empty means egress is not limited
       - ports: [{port: 53, protocol: UDP}, {port: 53, protocol: TCP}]
       - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: mcp-servers}}}]
       - to:                                 # the IdP's JWKS and the sink, outside the cluster
           - ipBlock:
               cidr: 0.0.0.0/0
               except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]   # your pod and service CIDRs
         ports: [{port: 443, protocol: TCP}]
   ```

   A plain `0.0.0.0/0` would also open port 443 of every pod and Service in the cluster. The `except` list keeps the cluster's own ranges out; put your cluster's pod and Service CIDRs there (the private ranges above are an example, and also exclude private hosts outside the cluster, such as an internal IdP, which then need a rule of their own). How a CNI treats Service IPs in `ipBlock` differs; check yours.

   With `egress` set, include DNS, every upstream MCP server, every IdP JWKS URL, the audit sink, the notifiers and the OpenTelemetry collector. Whether the kubelet's probes pass the policy depends on the CNI; most allow traffic from the node.
5. **Use `ReadWriteOncePod`** if your CSI driver supports it (`persistence.accessModes[0]=ReadWriteOncePod`). `ReadWriteOnce` lets two pods on one node mount the volume; the server's lock file still keeps a second server out, but `ReadWriteOncePod` makes the cluster refuse it too.
6. **Use an encrypted StorageClass** for the data volume. The database holds user subjects, approval arguments and the lease registry.
7. **Size the volume and watch it.** The audit log grows until you prune it ([capacity](capacity.md#database-growth)). A full disk turns every call into a deny with `audit_error`. Alert on `/readyz`, on `audit_db_size_bytes`, and on the volume's free space.
8. **Set resources for your load.** The defaults are small. Raise the memory limit if you raise `[limits]` or expect many concurrent streams.
9. **Ship checkpoints off the cluster** (`[audit.sink]`), with credentials that can add but not overwrite.
10. **Prefer named operators** (`[[admin.operators]]`) over the static admin token, so the audit log says which person acted ([Deploying](deploying.md)). Any environment variable, the admin token included, is readable by processes of the same user in the container.
11. **Set a `priorityClassName`**, so the pod is not the first one evicted under node pressure.
12. **Or hold the issuer key in Vault** (`[issuer.vault]`, since 0.3.0; [Holding the signing key outside the host](deploying.md#holding-the-signing-key-outside-the-host)). Then no Secret holds the key, and the pod needs a Vault token in a file instead. See [The Vault token file](#the-vault-token-file). On Google Cloud, `[issuer.gcp_kms]` (in no release yet) holds it in [Google Cloud KMS](deploying.md#holding-the-signing-key-in-google-cloud-kms); the pod then needs no file, but it must reach the metadata server at `169.254.169.254` and `cloudkms.googleapis.com`, so a NetworkPolicy that limits egress must let both through (a plain one takes addresses only, no names). Not tried in a cluster. An HSM (`[issuer.pkcs11]`, in no release yet) needs an image of your own: see [A key in an HSM](#a-key-in-an-hsm).

## The Vault token file

With `[issuer.vault]` and `token_path`, the server reads its Vault token from a file and reads it again when Vault refuses the token, so a Vault Agent can renew it without a restart. The server refuses a token file that is not a regular file, that other accounts can read, or that its group can write. It follows the rule of the TLS key file ([The key file's mode](deploying.md#the-key-files-mode)): owned by the server's user (uid 10001 in the chart) or by root, no access for others, group read only when root owns it. So:

- Write the token with mode `0600`, as the same user as the server: run the Vault Agent (a sidecar from the Vault Agent Injector, or your own) as uid 10001, with its file sink at `mode = 0600`. An agent default that lets the group read the file, with the agent as another user, is refused at start.
- Put the file on a volume both containers share, an `emptyDir` with `medium: Memory`, so the token is never written to the node's disk. Mount it read-only in the attenuo container with `extraVolumes` and `extraVolumeMounts`, and point `token_path` at it (for example `/vault/secrets/token`). The root filesystem stays read-only.
- The chart has no setting for a sidecar. The Vault Agent Injector adds one from pod annotations (`podAnnotations`); check the annotation names for the run-as user and the file mode in your injector's version. This setup has not been run in a cluster.
- Do not use `token_env` with a Secret in Kubernetes: a new token then needs a restart, and any environment variable is readable by processes of the same user in the container.
- With `networkPolicy.egress` set, allow the pod to reach Vault's address (and the agent's own Vault traffic, if the agent runs in the pod). Without Vault the server cannot issue tokens, and decisions stop at the next audit checkpoint ([When Vault is down](deploying.md#when-vault-is-down)).

## A key in an HSM

`[issuer.pkcs11]` ([Holding the signing key in an HSM](deploying.md#holding-the-signing-key-in-an-hsm)) is in no release yet, and the published image cannot run it: its binary is static and cannot load a library. The chart has no setting for it either, and none of this has been run in a cluster. What it takes:

- **An image of your own**, on a glibc base, with a server built with `--features pkcs11`, the vendor's module and the libraries that module needs. Keep the module in the image, owned by root and not writable by group or others, and pin the image by digest. `module_sha256` then holds the module to the digest you recorded, also when the image is built again.
- **The PIN in a file** that only the server's user (uid 10001 in the chart) or root can read, by the rules of [The Vault token file](#the-vault-token-file). A Secret mounted as a volume belongs to root, and with an `fsGroup` its group can read it, which is accepted for a file of root's. Do not put the PIN in an environment variable: attenuo reads none for it.
- **The module's own configuration** (the HSM's address, its certificates, a client key) mounted read-only. It can hold secrets too. A module that writes a log or a cache needs an `emptyDir` for it, since the root filesystem is read-only.
- **A bound on restarts.** Kubernetes restarts a server that refuses to start, with a pause that grows to five minutes, for as long as the pod exists. With a wrong PIN each start tries it once, until the token reports that one try is left or locks. Try a new PIN with the vendor's tool before you change the Secret, and alert on the first restart.
- **The network.** With `networkPolicy.egress` set, allow the pod to reach a networked HSM. A PCI card needs a device plugin, and ties the pod to the nodes that have one.

## Why one replica

One server process owns one SQLite file. At start it takes an exclusive lock on `<sqlite_path>.lock`, and a second server on the same file exits ([One process per file](deploying.md#one-process-per-file)). A second replica with its own copy of the file is worse: it would not see revocations, approvals or run-limit charges made on the first. Several things are also kept in process memory: the DPoP proof cache, the run lock that serialises a run's budgeted decisions, the MCP session table and the loaded policy. The [multi-replica design](../design/multi-replica.md) lists each one and what a second replica would break. It is proposed, not built.

So the chart has no replica count and uses `Recreate`: the old pod is gone before the new one starts. `RollingUpdate` would start the new pod first; it would fail on the lock and restart until the old pod exited.

What this costs:

- **A gap at every rollout and restart.** The old pod drains for up to 10 seconds, the volume may move to another node, the new pod runs migrations, and when it starts within about 20 seconds of the old one, `/readyz` answers 503 for up to about 20 seconds more (the DPoP restart fence). In the upgrade smoke test (`scripts/upgrade-smoke.sh`, not in Kubernetes) the new server was ready about 21 seconds after it started. attenuo fails closed, so agents see errors during the gap, not unchecked calls.
- **No horizontal scaling.** Do not add a HorizontalPodAutoscaler. Scale up the pod instead ([capacity](capacity.md)).
- **A node failure is an outage** until Kubernetes gives up on the node and the volume can attach elsewhere. For a `ReadWriteOnce` cloud volume that can take minutes.

## On the Postgres store

With `store.backend=postgres` (experimental, [high availability](high-availability.md)) the chart changes these defaults. The template tests in CI check each of them; the chart was not installed on a cluster with Postgres.

| Area | With Postgres | Notes |
|---|---|---|
| Replicas | `store.replicas`, 2 by default, at least 2; `RollingUpdate` with `maxSurge: 1`, `maxUnavailable: 0` | One pod leads, the others are standbys. A new pod starts before an old one stops. |
| Placement | a preferred `podAntiAffinity` on `kubernetes.io/hostname` | So one node's loss takes at most one pod. Replaced by `affinity` when you set it. |
| Data volume | none: an `emptyDir` for the working directory | Everything durable is in the database. `persistence.existingClaim` is refused. |
| Issuer key | `issuerKey.existingSecret` required | Every pod must sign with the same key. |
| Database credentials | `ATTENUO_STORE_PASSWORD` (and `ATTENUO_STORE_PRUNE_PASSWORD`) from Secrets you create; the CA from a Secret, mounted read-only | The config and the logs never hold the passwords. A URL with a password is refused by the chart. |
| Schema | a pre-install and pre-upgrade Job runs `attenuo store migrate` with the migration login | The runtime pods never change the schema. The Job has no service account token, a read-only root filesystem and drops every capability. |
| PodDisruptionBudget | always, `maxUnavailable: 1` | A drain takes one pod at a time and leaves one to lead. |
| Routing | with `store.podLabel.enabled`, the main Service selects `attenuo.dev/role: leader` | Readiness stays `/readyz`, which a standby passes: healthy and routable are kept apart. |
| Service account | with `store.podLabel.enabled`, the pod mounts its token, and a Role allows `patch` on `pods` in the namespace, nothing else | Kubernetes cannot limit the Role to the chart's own pods: a pod of this chart can relabel any pod of the namespace. Install the chart in a namespace of its own. |
| NetworkPolicy | with `egress` set, a rule to `networkPolicy.postgresTo` on `postgresPort` (5432) | With the pod label on, also allow the API server in `egress`. |

The database credential gives access to everything the servers keep, so protect it like the issuer key: [what a leaked runtime credential can do](high-availability.md#what-a-leaked-runtime-database-credential-can-do).

## Disruptions

On the Postgres store the budget is always on, with `maxUnavailable: 1` (above). On SQLite, with one replica, a PodDisruptionBudget can only say "never evict" (`maxUnavailable: 0`). That is what `podDisruptionBudget.enabled=true` renders. Then `kubectl drain` and unattended node upgrades wait until someone deletes the pod by hand, at a time they choose. Without it, a drain evicts the pod at once and it restarts elsewhere with the gap above. Pick the one that fits how you run node maintenance. Both are off by default because a budget that blocks drains surprises cluster operators.

## Not covered here

- `[server.tls]` (TLS in attenuo itself) is not supported by the chart: its probes use plain HTTP ([Deploying](deploying.md#tls-in-attenuo-itself)). Terminate TLS at the ingress or a gateway.
- The chart is not published to a chart repository. Install it from a checkout of the release you run.
- Not tested: a cloud provider's cluster, an ingress controller, an admission controller, a NetworkPolicy with a real CNI, and upgrades between chart versions, and `[issuer.vault]` in a cluster (the token file mount above was written from the server's file checks, not run), and `[issuer.pkcs11]` in a container.
