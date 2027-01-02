# High availability on Postgres

> **Experimental.** The Postgres store and running more than one server are new in 0.3.0 and are experimental for one release ([ADR-0037](../decisions/0037-postgres-and-high-availability.md)). SQLite with one server stays the default and does not change. Try this on a test system first, and read [Limits](#limits) before you rely on it.

With `[store] backend = "postgres"`, two or more attenuo servers share one Postgres database. One of them leads: it holds a lease in the database and serves every request. The others are standbys: they answer `503 not_leader` and wait. When the leader stops, a standby takes the lease over and serves. This guide covers what that gives you, what it needs, how to set it up, how long a failover takes, and what to do when something goes wrong.

## What it gives, and what it does not

It gives:

- **attenuo keeps serving when one server stops.** A planned stop (`SIGTERM`, a rolling update, a drained node) hands over in about a second: the new leader serves from then on. But while `[token] dpop` is on (`"optional"` by default), `GET /leaderz` and the Kubernetes leader label follow only after the new leader's DPoP fence, about 20 seconds later, so a load balancer that routes on them sends it no traffic until then. A crash hands over once the lease runs out (`[store] leader_ttl_seconds`, 5 seconds by default), and `/leaderz` follows after the same fence. See [Failover times](#failover-times).
- **One leader at a time.** Every write checks the leader's epoch in the database, so a server that lost the lead (a pause, a network cut) cannot write after another took over. It stops serving on its own before its lease runs out (the self-fence), and answers `503 not_leader` ([leader fencing](../reference/http-api.md#leader-fencing)).
- **Nothing is lost between nodes.** Leases, revocations, approvals, run limits, single-use markers and the audit log are in the database. A token issued by one node is renewed or revoked on the next.
- **The new leader enforces its own files.** At each takeover it reads its keys, policies, operators and agents again (with console sign-in on, the operators reload reads the console's role mappings too, and with `[admin_ui.scim]` the tokens of the identity provider; they count as a set of their own, `console_roles`, with the sign-in settings the node started with), and refuses to lead if they differ from what the last leader enforced, unless you accept the change ([digest check](../reference/http-api.md#leader-fencing)). So these are compared, and a difference refuses the takeover: the keys, the policies, the operators, the agents and PEPs with their CA files and CRLs, the `[server.tls]` settings, `console_roles`, and with tenancy on the platform guard, each tenant's files and the tenants' and the platform's keys. The settings that only a start reads (the root grants, the identity providers, the upstreams, the token brokers, `[token]`, the policy catalog and others) are compared too, but a difference there is only shown: it warns and refuses nothing. What a node may have of its own is not compared. [The lists](#settings-that-only-a-start-reads) are below.

It does not give:

- **High availability of Postgres itself.** attenuo has one database. Its availability, its replication and its failover are yours to run (a managed database, Patroni, or replicated storage). What a database failover may lose depends on `[store] replication` ([Postgres durability](postgres-durability.md)). After one, the leader takes its lead up again before it serves, also when its lease did not run out. Users' sign-ins at tools, which no server stores yet, can end with a failover: [when they stay](backup-restore.md#users-sign-ins-at-tools-in-a-restored-database).
- **More throughput.** Only the leader serves. Standbys add no capacity.
- **Exactly-once across a failover.** A `503 not_leader` does not prove that nothing happened: a call may have been allowed, recorded and forwarded just before the takeover. A client that retries on the new leader can make the same upstream call twice ([what a 503 can hide](../reference/http-api.md#leader-fencing)).
- **Several regions, or several active nodes.** Out of scope.

## What you need

- **Postgres 15 or newer**, with a database for attenuo alone. 17 or newer is better: `transaction_timeout` is used there.
- **A build with the Postgres store.** The release binaries and the image have it. A build from source needs `--features attenuo-server/postgres,attenuo-cli/postgres`; any other build refuses `[store] backend = "postgres"` at start.
- **Three logins, made by `roles.sql`** (below): `attenuo_migrate` owns the schema and is used only by the store commands (`attenuo store migrate`, `store import`, `store activate-format`, `store enable-tenancy`) and `attenuo tenant import`; `attenuo_runtime_a` and `attenuo_runtime_b` are the servers' logins (two, so a password can be rotated without a stop); a prune login, a member of `attenuo_prune` only, if you prune the log or ship checkpoints.
- **TLS to the database** with `tls = "verify-full"` and the CA, unless the database is on a Unix socket or on the same host.
- **Direct connections, or a pooler in session mode.** A pooler in transaction mode (PgBouncer's default) is refused at start.
- **The same files on every node:** the issuer key, the policies, the operators and the agents, and with console sign-in the same `[admin_ui.oidc]` (its role mappings and the keys listed under [changing console sign-in](#changing-console-sign-in)) and the same `[admin_ui.scim]` and its tokens, when it is on. Different files stop a standby from taking over.
- **Clocks in step** with the database's, within `[store] max_clock_skew_ms` (2 seconds by default).
- **A replication mode you can stand behind** (`synchronous`, `storage` or `async_accepted`) and, unless you attest you run without one, an `[audit.sink]` that can be read back, so a database that lost commits is found ([Postgres durability](postgres-durability.md)).

## Set it up, step by step

These steps use `psql` and the `attenuo` CLI. Replace `db.internal` with your database's host.

1. **Make the roles and the schema.** As a superuser (or a role with `CREATEROLE` that owns the database), run the role script from the repository, `crates/attenuo-audit/src/postgres/roles.sql`. It makes the group roles, the three logins with no password, and the schema `attenuo` owned by `attenuo_migrate`. For another schema name, change its `schema_name` line first.

   ```sh
   psql -v ON_ERROR_STOP=1 -h db.internal -d attenuo -f roles.sql
   ```

2. **Set the passwords**, and make the prune login if you need one:

   ```sql
   \password attenuo_migrate
   \password attenuo_runtime_a
   \password attenuo_runtime_b
   CREATE ROLE attenuo_prune_a LOGIN IN ROLE attenuo_prune;
   \password attenuo_prune_a
   ```

3. **Migrate the schema** as the schema's owner, with the CLI of the version you will run:

   ```sh
   attenuo store migrate --url postgres://attenuo_migrate@db.internal/attenuo \
     --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem
   ```

   The servers never change the schema. Run this again before each upgrade. To move an existing SQLite server's data, follow [Moving from SQLite to Postgres](migrate-sqlite-to-postgres.md) here instead of starting empty.

4. **Write the `[store]` section** of every node's config ([reference](../reference/config.md#store)). Each node may use its own runtime login:

   ```toml
   [store]
   backend = "postgres"
   url = "postgres://attenuo_runtime_a@db.internal:5432/attenuo"
   password_file = "/etc/attenuo/pg-runtime.pw"   # owner-only; or password_env
   tls = "verify-full"
   tls_ca_file = "/etc/attenuo/pg-ca.pem"
   replication = "synchronous"
   # With [audit.sink] or [audit.retention] prune = "auto":
   prune_url = "postgres://attenuo_prune_a@db.internal:5432/attenuo"
   prune_password_file = "/etc/attenuo/pg-prune.pw"
   ```

   Leave out `[audit] sqlite_path`, `durability`, `wal_checkpoint_seconds`, `allow_network_filesystem` and `[audit.retention] archive_dir`: they are SQLite settings, refused with Postgres. Give every node the same `[issuer]` key file (`private_key_pem_path`, or the same `[issuer.vault]` or `[issuer.gcp_kms]`): a key made by a node at its first start would differ on each node. With `[issuer.pkcs11]` (in no release yet) every node needs a server built with both features (`--features pkcs11,postgres`), the module, the PIN and a way to the same key in the HSM. CI builds both features together and tests the key read of a takeover, without a database; no test runs a server with an HSM on Postgres. Each node logs in on its own, so after a change of the PIN put the new one on every node: a node with the old PIN uses up a try at its next login.

   Behind a load balancer every node's `[server] public_url` names it, so every node also needs `[admin] listen` or `[admin] serve_on_main_listener = true` ([network exposure](deploying.md#network-exposure)).

5. **Start the first node.** It logs that the store is experimental, checks its login, the pooler, its clock, the schema and the replication settings (any of these can refuse the start: see [Refusals at start](#refusals-at-start)), takes the lease and serves. `GET /leaderz` answers 200.

6. **Start the other nodes.** Each one waits as a standby: `GET /healthz` and `GET /readyz` answer 200, `GET /leaderz` and every leader-only route answer 503.

7. **Route traffic to the leader.** Point the load balancer's health check for routing at `GET /leaderz` (200 on the leader only), and keep `GET /readyz` for health. On Kubernetes, the Helm chart does this with a label ([below](#on-kubernetes)).

8. **Check the cluster** on any node, with an admin credential, at the address of that node that serves the admin API (`[admin] listen`, else `[server] listen`):

   ```sh
   curl -s -H "authorization: Bearer $ATTENUO_ADMIN_TOKEN" http://127.0.0.1:9102/admin/cluster
   ```

   `node.role` is `leader` or `standby`, `lease.holder` names the leader, `drift` is empty, `replication.ok` is true. `nodes` lists every node's own report, with its files' digests and its clock gap.

`scripts/ha-smoke.sh` does all of this on one machine with two nodes, and `deploy/compose-ha/` has a demo with two containers and Postgres.

### On Kubernetes

The Helm chart (`deploy/helm/attenuo`) runs the Postgres store with `store.backend=postgres`:

```sh
helm install attenuo deploy/helm/attenuo -n attenuo --create-namespace \
  --set publicUrl=https://attenuo.example.com \
  --set-file config=attenuo.toml --set-file policy=policy.cedar \
  --set adminToken.existingSecret=attenuo-admin \
  --set issuerKey.existingSecret=attenuo-issuer \
  --set store.backend=postgres \
  --set store.postgres.url=postgres://attenuo_runtime_a@db.internal:5432/attenuo \
  --set store.postgres.passwordSecret.name=attenuo-pg \
  --set store.postgres.caSecret.name=attenuo-pg-ca \
  --set store.postgres.replication=synchronous \
  --set store.postgres.migrate.url=postgres://attenuo_migrate@db.internal:5432/attenuo \
  --set store.postgres.migrate.passwordSecret.name=attenuo-pg-migrate \
  --set store.podLabel.enabled=true
```

What it sets up:

- `store.replicas` pods (2 by default), with a preferred anti-affinity so they land on different nodes, and a rolling update that starts a new pod before it stops an old one.
- The `[store]` settings as environment overrides, the passwords from your Secrets, the database's CA mounted from a Secret. No data volume.
- A pre-install and pre-upgrade Job that runs `attenuo store migrate` with the migration login, so the schema is migrated before any pod of the new version starts.
- A PodDisruptionBudget of `maxUnavailable: 1`.
- With `store.podLabel.enabled`: the leader labels its own pod `attenuo.dev/role=leader` (the others `standby`), and the main Service selects that label, so traffic goes to the leader only. This adds a Role that may patch pods in the namespace and mounts the service account token in the pod, so it needs `serviceAccount.create` (the chart refuses it otherwise). Kubernetes cannot limit that Role to the chart's own pods: anyone who gets the token from an attenuo pod can patch any pod in the namespace, its image included, and so run their own code with that pod's secrets (for example the migrate Job's database login). Install the chart in a namespace of its own, with nothing else in it. Without it, the Service sends traffic to every ready pod and a standby answers `503 not_leader`; route on `GET /leaderz` instead.
- With `networkPolicy.egress` set, a rule to the database (`networkPolicy.postgresTo`, `postgresPort`). With `store.podLabel` on, also allow the Kubernetes API server in `egress`.

The chart's Postgres settings were checked by the chart's template tests in CI (`scripts/helm-smoke.sh`), not by an install on a cluster. The cluster test installs the SQLite default only.

## Failover times

Measured with `scripts/ha-smoke.sh` on one machine (a 4-vCPU Linux VM, Postgres 16 on the same machine, both nodes on loopback), with the default settings: `leader_ttl_seconds = 5`, `leader_renew_ms = 1000`, `[token] dpop = "optional"`. Times are from the signal to the leader until the standby serves (a leader-only route answers 200), and until its `GET /leaderz` answers 200. Ten runs of each, measured on this machine on 2026-12-03; each cell is min / median / max.

| How the leader stopped | Until the new leader serves | Until `GET /leaderz` is 200 |
| --- | --- | --- |
| `SIGTERM` (planned: it gives the lease up) | 853 / 961 / 995 ms | 19,745 / 19,959 / 20,771 ms |
| `SIGKILL` (a crash: the lease runs out) | 4,967 / 5,947 / 5,990 ms | 19,764 / 20,261 / 20,838 ms |

What sets these times:

- **`SIGTERM`.** The leader stops taking requests, drains, and gives the lease up at the end of its shutdown. A standby looks at the lease every `leader_renew_ms`, takes it, runs its takeover (reload, digest check, rollback check, promotion record) and serves.
- **A crash, `SIGKILL`, a lost network.** Nobody gives the lease up. A standby takes it once it runs out, `leader_ttl_seconds` after the last renewal, so expect about the TTL plus a renewal period.
- **`GET /leaderz` comes later than serving** while `[token] dpop` is on (its default, `"optional"`): a new leader refuses every DPoP proof made before its takeover (the [DPoP fence](../reference/http-api.md#leader-fencing)), and answers `/leaderz` 503 until the clock has passed the last leader's marker, about `dpop_future_skew_seconds` (10) plus 10 seconds. Requests without DPoP are served meanwhile, but a load balancer that routes on `/leaderz`, and the Kubernetes leader label, send no traffic to the new leader until then. With `[token] dpop = "off"`, `/leaderz` turns 200 as soon as the node serves.
- **A cut-off leader** (paused, or partitioned while it held a transaction) can hold a takeover up to `[store] idle_in_transaction_timeout_ms` (5 seconds), when the database ends its transaction.

**With delegated token keys** ([ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), no setting turns them on yet) a failover has one more cost, for verifiers of your own that check tokens with the JWKS. The new leader signs with a new key at once, since nobody else has the private half of the old one, so that key was not listed before it signs. A verifier that keeps the JWKS and reads it again when it meets a `kid` it does not know notices nothing. One that does not refuses the tokens of the new leader until it reads the JWKS again: for up to half of `jwks_publish_ahead_seconds` when it goes by the `Cache-Control` of the answer (150 s by default), and otherwise for as long as it keeps a copy. So have every verifier read the JWKS again on an unknown `kid`, not more often than every few seconds. The proxy and the other checks of attenuo itself use the keys of the leader and do not have this cost, and tokens of the old leader stay good. Only while the new leader cannot read the certificates of the old keys from the database does it refuse those tokens (`401` `invalid_token`). It shows that as `checks.delegated_key` in `/readyz` (`"none"`, or `"failing"` when the issuer key signs the tokens), and it tries again by itself, at most 60 s apart. A restart of a single server costs the same.

These numbers are from one machine. A database across a network, a managed database, or a busy machine adds to them. No failover drill was run on a managed database.

## Refusals at start

Each refusal stops the server with a message that names the key to fix.

| Message says | What to do |
| --- | --- |
| `is a superuser`, `has BYPASSRLS`, `has CREATEDB`, `has CREATEROLE` | Use a login made by `roles.sql` (`attenuo_runtime_a` or `_b`) in `url`, not the owner or a superuser. |
| `may CREATE in`, `TEMP`, `owns a table`, `owns the schema`, `session_replication_role` | Something gave the runtime login more than `roles.sql` does. Take it away (`REVOKE`, `ALTER ... OWNER TO attenuo_migrate`), or run `roles.sql` again. |
| `row-level security ... not as the migration made it` | Someone changed a tenant table's security by hand: turned it off, removed `FORCE`, or dropped, changed or added a policy. Put the table back as migration 13 made it: row-level security enabled and forced, and the two policies `tenant_rows` and `platform_read` exactly as in [migration 13](../design/server.md#schema-versions-and-migrations). The message names the table and the policy. |
| `has a role or database setting of attenuo.tenant or attenuo.scope`, `starts its sessions with attenuo.tenant or attenuo.scope set` | Remove the setting: `ALTER ROLE <login> RESET attenuo.tenant` (or `attenuo.scope`), the same with `ALTER DATABASE`, and take it out of `options` in `url`. The server sets both itself in each transaction. |
| `not a member of attenuo_prune` (`[store] prune_url`) | The prune login must be a member of `attenuo_prune`: `GRANT attenuo_prune TO <login>`. |
| `pooler in transaction mode`, `different backends` | Connect directly, or set the pooler to session mode for attenuo's database. |
| the clock gap is past 5 times `max_clock_skew_ms` | Fix the node's time sync (NTP or chrony). |
| `not migrated`, `newer than this build` | Run `attenuo store migrate` with the CLI of the version you start, or start the version the schema was migrated for. |
| `import` did not finish | Run `attenuo store import` again, or drop the schema and migrate it again ([guide](migrate-sqlite-to-postgres.md#if-the-import-stops-halfway)). |
| replication settings refused | The database does not give what `[store] replication` says ([Postgres durability](postgres-durability.md#postgres-settings-for-synchronous)). |
| rollback detected, or the reference cannot be read | The database is behind what the sink holds. See [When a rollback is detected](postgres-durability.md#when-a-rollback-is-detected). |
| `needs a server built with the postgres feature` | Use the release binary or image, or build with the feature. |
| `[store] ...` with SQLite, or `[audit] sqlite_path ...` with Postgres | Remove the keys of the other backend. |

A runtime login that is also a member of `attenuo_prune` starts with a warning: the role split then protects nothing.

## Runbook

| Alarm or sign | What it means | What to do |
| --- | --- | --- |
| `GET /leaderz` is 503 on every node for longer than a failover | No node leads. | Look at each node's log and `GET /admin/cluster`: a refused takeover says why (files, clock, replication, rollback, schema). Fix that; the node tries again on its own (1 second, doubling to 30). |
| `cluster_takeover_digest_mismatches_total{set}` rises, `drift` not empty | A standby's files differ from what the last leader enforced. | Copy the leader's files to the node. If the change is on purpose and no node leads, start the node with `--accept-cluster-digests <value>`, where the value is `accept_value` from the refusal's error log line or `in_force.accept_value` from the node's `GET /admin/cluster`. It names the files and the record it overrides, so it works for one takeover only. Take the value from a node that was started after the last change of its files. When a file changed later, restart the node first. After a refused takeover and a restart, use the value that the restarted node prints. With tenancy on, compare the digests of tenants between the nodes of one store only: a file that holds a secret counts with a value under a key of the store, so two stores show different digests for the same files ([what the digests show](../reference/http-api.md#what-the-digests-of-a-tenants-files-show)). A file counts by the name `tenant.toml` writes and by its content, so nodes that have the same files on mounted Secret or ConfigMap volumes of their own show the same digest. A record of the digests in force whose tenants' digests were made in another way differs for every tenant, and is accepted once in the same way. Remove the flag afterwards; it does no harm once spent. A refusal is also a `cluster.promote` record with decision `deny`, except with tenancy on while the store is not yet enabled (after `attenuo store enable-tenancy`, before a takeover finishes the step): that record is a platform record and has no chain to go to yet, so the refusal is only in the node's log (the error line with `cluster_digest_mismatch`, `differing` and `accept_value`) and in this counter. |
| `cluster_digest_drift{set="config"}` is 1, `drift` names `config` | A setting that only a start reads is not the leader's. This refuses no takeover: the node then leads with its own settings. (With tenancy on, look at `files.unsettled` too.) | During a rolling restart with a changed file this is as it should be, until every node has the new file and the leader was restarted. At any other time compare the config files, put the right one on the node and restart it ([what is compared](#settings-that-only-a-start-reads)). |
| `cluster_digest_drift{set}` is 1 on a standby, for another set than `config` | Its files differ from the leader's; it will not take over. Every set but `config` is 1 while `files` in its `GET /admin/cluster` is `{error}` and there are digests in force to compare with. | Same as above, before you need it. For `{error}`, fix what the error names. |
| A node logs `this node's cluster report does not have these files`, or `files.unread` in its `GET /admin/cluster` is not empty | A file did not answer within 5 seconds, often a network mount whose server is gone. `drift` says nothing about these sets meanwhile, and a takeover by this node, which reads them again, may fail on them. | Fix the mount or the file. The next report reads it again. If the file answers again and `files.unread` still names it, an earlier read may never end: restart the node. |
| A node logs `the digests in force do not verify with the keys in memory`, `in_force.verified` is null | A standby did not read its keys again (`[issuer.vault]`, `[issuer.gcp_kms]` or `[issuer.pkcs11]`, with tenancy on also `[tenancy.vault]`, or key files that did not answer), and none of those in its memory signed the record. This is most often a new key on the leader. | With Vault or Google Cloud KMS: copy the leader's `[issuer.vault]` or `[issuer.gcp_kms]` settings, `previous_key_paths` and `previous_audit_key_paths`, and with `[tenancy.vault]` its `[tenancy.vault.platform]` pin, to it, then restart it, so that it reads the keys. The log line repeats with each report until then. With an HSM: the same with the leader's `[issuer.pkcs11]` settings, `previous_key_paths` and `previous_audit_key_paths`; the restart logs in to the HSM once. If it is still null after the restart, look at the leader (next row). With key files: see the row above. |
| A node with tenancy on logs `the store's tenancy state is not known` or `could not be read`, `in_force.verified` is null | A standby that started before the leader finished turning tenancy on reads the store's tenancy state in each report. The read did not end in time or failed, or the store's marker does not agree with its chains. The log line says which. | For a read that failed or was not in time, look at the database. If the store refuses its marker, no node with tenancy on can start or take over on it: keep the leader running and look at what the log line names. |
| `in_force.verified` is false on the leader, and `cluster_digest_drift` is 1 for every set but `config` | The leader's files are in error (`files` is `{error}`), or none of the leader's keys signed the newest record of the digests in force, or the rows of `cluster_in_force_entries` (the tenants' digests; none without tenancy) are not the ones the record signs. The node logs which. | For `{error}`, fix what the error names. If `cluster_in_force_unrecorded` is 1, a reload failed, or a tenant was held during its keys reload: the next report records the digests again once the database takes them. With key files, compare `keys` (with tenancy on, also `platform-keys`) in `files.digests` and `in_memory.digests`: if one differs, put the files right or reload that key. If it stays false and none of these is the case, someone with a database credential wrote the record or changed the rows: treat it as a leaked credential (below). The leader's next record, such as that of `POST /admin/policies/reload`, puts the rows right. Do that rather than accept a node's files over changed rows: the rows also hold the last keys of tenants that are turned off, and accepting files drops them. |
| `cluster_import_pins_differing` is above 0 on a standby (with tenancy on) | Its `[tenancy.imports]` lines are not the leader's: `import_pins_differing` in its `GET /admin/cluster` names the tenants. The node can still take over, but the one without the right pin holds such a tenant with no keys. | Every node needs the same `[tenancy.imports]` lines ([reference](../reference/config.md#tenancyimportstenant)). Compare them with the output of the import, correct the node that differs, and restart it. |
| `cluster_takeover_skew_refusals_total` rises, `clock.over_bound` true | The node's clock is too far from the database's. | Fix time sync. A leader past the bound keeps leading and logs an error. |
| `cluster_takeover_reloads_total{result="failed"}` rises | A takeover's reload was refused (a file that does not load, a time-out). | Read the log line; fix the file. |
| The log line of a refused takeover says `hardlinks_unprotected` (tenancy, on Linux) | `fs.protected_hardlinks` is not 1 on this host, or the server cannot read it. Such a node cannot lead unless `[tenancy] allow_unprotected_hardlinks` is set. | Set it on every host: `sysctl -w fs.protected_hardlinks=1`, and in a file in `/etc/sysctl.d`. The next takeover reads it again. When only root can read it and it is 1, set the key and restart the node ([the hard-link rule](../reference/config.md#the-tenant-file-tenanttoml)). |
| `cluster_replication_refused` is 1 | The settings do not give what `replication` attests. The leader stepped down. | Fix `synchronous_commit` or `synchronous_standby_names`, or change `replication` and restart. |
| `cluster_replication_warning` is 1 | No synchronous standby is in `sync` or `quorum`, or the mode is `async_accepted`. | Bring the standby back. |
| `cluster_rollback_detected` is 1, `503 audit_rollback_detected` | The database lost audit entries the node had seen or shipped (a database failover that lost commits, or a restore). The node never leads again until it restarts. | [When a rollback is detected](postgres-durability.md#when-a-rollback-is-detected). There is no fork acknowledgement yet: restore the database, or set the newer checkpoints aside on purpose. |
| `cluster_lease_tick_panics_total` rises, `/healthz` 503 | The lease thread panicked or stopped. | Restart the node and report the log. |
| `cluster_key_ceiling_conflicts_total` rises | The leader stored the ceiling of a dropped key and found a lower one, or found it capped at the audit head. | The log names the key. `was there already`: the same signing key stored a lower ceiling for it before. The key was dropped then, listed again and is dropped again. After a restart or a takeover, a node trusts the key up to the ceiling `stored` in that line, or, when that is 0, up to the lowest other ceiling of the key that verifies. The metric rises again at each later keys reload under that signing key, for as long as the node trusts the key for more than `stored`. A restart or a takeover can end that. That it stops rising then does not mean that nothing was lost. What that means and what to do: [a key that is dropped a second time](postgres-durability.md#a-key-that-is-dropped-a-second-time). When the log also says `the audit log ends below what this dropped key signed`, the database lost entries: see the end of this row. A row that somebody else inserted does not come here: the log names it (`does not verify under that signer`). It can keep a second ceiling from being stored, and with no row that verifies beside it, it refuses the reload with `503 key_ceiling_unrecorded`. Delete only the row with the ceiling that the log names. `capped at the audit head`: the database holds fewer entries than the key signed for, so it lost some, or rows were inserted outside attenuo. Find out which before you go on. |
| `cluster_pod_label_patches_total{result="failed"}` rises | The leader cannot set its pod label. | Check the Role, the token mount and egress to the API server. Traffic may still go to the old pod, which answers `503 not_leader`. |
| `checks.encryption` in `/readyz` is `degraded`, `wrong_key` or `error` (once `[encryption]` can be turned on; no release accepts it yet) | The key service cannot be used, the key was withdrawn, or it has another key than the store's (`wrong_key`). No node can take over until the key works, since the record of a promotion is sealed. | Do not stop the leader. Bring the key back: [Encrypting stored data](encrypting-stored-data.md#on-postgres-do-not-restart-the-leader), or [When the encryption key is lost](lost-encryption-key.md). |
| An admin revocation answers `"audit_pending": true` | The revocation stands; its record is in the database and not yet in the chain. | Nothing; it is chained when the log takes it. If it stays pending, the audit log is failing: see `audit_append_errors_total`. |

## Upgrades and rollback with two nodes

To upgrade:

1. Back up the database ([Backup and restore](backup-restore.md#postgres)).
2. Run `attenuo store migrate` with the **new** version's CLI (the chart's Job does it). The old version keeps running if the new schema is compatible with it (its `compatible_from`); the release notes say when it is not.
3. Upgrade and restart the **standby** first. It comes back as a standby.
4. Stop the leader with `SIGTERM`. The upgraded standby takes over.
5. Upgrade and start the old leader. It comes back as a standby.
6. Only when every node runs the new version, and only if the release notes say so, run `attenuo store activate-format`. It is a one-way door: older versions refuse to lead after it.

To roll back before step 6: stop the new nodes and start the old version, if the schema is still compatible with it; otherwise restore the backup of step 1. After step 6 there is no rollback but a restore, and a restore rolls back leases, revocations and the audit log to the backup.

## Settings that only a start reads

The keys, the policies, the operators, the agents and the like have a reload, and a standby whose files differ there does not take over. Most of the config file has no reload: a node keeps the values it started with. The digest set `config` covers those settings. Each node computes it when it starts, from the settings in force (the file with the environment variables on top), and the leader records its own with the other digests.

**A difference warns and does not refuse.** A changed setting reaches a cluster by a rolling restart, so while that runs the nodes differ on purpose. Until the last node is restarted:

- `drift` in `GET /admin/cluster` names `config`, and so does the node's row in `nodes`;
- `cluster_digest_drift{set="config"}` is 1 on that node;
- the node logs that its settings differ, that this refuses no takeover, and that it would lead with its own.

A takeover by a node whose `config` differs goes ahead, as far as `config` counts. The node logs a warning with both digests, and its `cluster.promote` record has the reason `admin_action`. A takeover that finds no difference has the reason `promote_no_config_drift`, so the audit log tells the two apart. (The arguments of that record say it too, in `config_differs`, but the log keeps only the digest of a record's arguments.) After a leader of a version without this digest there is nothing to compare with: that takeover has the reason `promote_no_config_drift` and logs no warning, also when these settings differ. So do not change them in the same step as the version. A promotion record with the reason `admin_action` is not written beyond the bound of the entries that no checkpoint covers: when the chain is at that bound, the new leader signs a checkpoint first, as the first leader of a cluster does, and it serves once the record is written. While it cannot sign, it does not serve and tries again. A node with the same `config` may take over at that bound without a new checkpoint.

To change such a setting: put the new file on every node and restart the standbys. With tenancy on, look at `files.unsettled` in `GET /admin/cluster` on the standbys: it must name no tenant (see below). Then stop the leader. The standby that takes over leads with the new settings, and the old leader shows no drift once it runs with the new file too. Look at `drift` at the end: it must be empty for every node.

With tenancy on, another setting can refuse a takeover all the same, by way of a tenant. A node checks each tenant's files together with its own settings, so it may refuse files that the leader took, and then the digest of that tenant differs. Examples are a lower limit in `[tenancy]` or `[limits]`, another `egress_allow`, `[token] actor_auth = "actor_token"` for a tenant with no `[[actor_trust]]`, a `[server] public_url` on another host for a tenant that asks for approvals with no `[approvals] client_id`, and an `[issuer] default_ttl_seconds` above the `max_ttl_seconds` that the tenant's file sets. `files.unsettled` then names the tenant before the takeover. Put its files or the setting right first.

**What is compared:**

- `[policy]` but for `policies_path` (a set of its own), with the content of the files at `catalog_path` and `schema_path`;
- `[token]`, `[authzen]`, `[proxy]`, `[limits]`, `[dev]`, `[oauth_discovery]`, `[[idps]]`, `[[wag_issuers]]`, `[[actor_trust]]`, `[[root_grants]]`, `[[upstreams]]`, `[[token_brokers]]`, `[[ext_authz]]`;
- `[connect]` and `[[upstream_providers]]`, which a start refuses today. Of `extra_authorize_params` the digest has the names and not the values;
- `[approvals]` and `[leases]`, and whether each has a `notify` section;
- of `[issuer]`: `issuer`, `audience`, `max_depth`, `default_ttl_seconds`, `max_ttl_seconds` and `lease_interval_seconds`;
- of `[audit]`: `checkpoint_every`, `checkpoint_interval_seconds`, `[audit.retention]`, whether there is a `[audit.sink]`, and the names of the `[[audit.export]]` entries;
- of `[server]`: `public_url`, and whether there is a `[server.forwarded_client_cert]`. Clients reach the leader by one URL, whichever node it is: DPoP proofs are checked against it, and with tenancy on it is in the `iss` and the `aud` of the tenants' tokens;
- of `[admin]` and `[admin_ui]`: whether `[admin] token` is set, `serve_on_main_listener` and `allow_write` (with `[admin_ui.oidc]` on, `allow_write` is in the set `console_roles` too, and there a difference refuses the takeover);
- of `[tenancy]`: `egress_allow`, the limits and `[tenancy.overrides]`;
- of `[store]`: `replication` and `rollback_reference`, which say what the cluster promises of its records, whichever node leads.

**What is not:**

- **What a node may have of its own:** `listen` and `allow_insecure_http` of `[server]`, the certificate and the key of `[server.tls]`, the addresses in `[server.forwarded_client_cert]` (each node may stand behind a proxy of its own, so compare `listen` and `trusted_peers` yourself), the other keys of `[store]` (how the node reaches the database, and its limits and its lease there), `[metrics]`, `[logging]`, `[telemetry]`, the listeners of the other sections with `[admin_ui] enabled`, `allow_public` and `[admin_ui.tls]` (a node may serve the console or not), `redirect_uri` and the client secret of `[admin_ui.oidc]`, `listen`, `tls_proxy`, `requests_per_minute` and `tls` of `[admin_ui.scim]`, `own_addresses` and `allow_unprotected_hardlinks` of `[tenancy]` (the second is about the kernel the node runs on, and a node that needs it and does not have it cannot take over), and how a node writes its audit log: `sqlite_path`, `durability`, `wal_checkpoint_seconds`, `append_queue_max`, `append_timeout_seconds` and `allow_network_filesystem` of `[audit]`.
- **What one step is told to accept:** `guard_allow_empty` and `[[tenancy.reuse_names]]` of `[tenancy]`. They are set for one step, so nodes may differ. A node without `guard_allow_empty` does not take over with a guard file that holds no policy, unless the guard that this node has in memory is empty too: an empty guard on the leader is not enough.
- **The lists of dropped keys:** a keys reload and a takeover read `[issuer] dropped_audit_kids` again, so the list a node started with may not be the one it goes by. Keep it the same on every node: a takeover is refused by a node whose file lists a key that the node also reads. `[tenancy] dropped_audit_kids` does nothing on Postgres.
- **What another digest has, where a difference refuses the takeover:** `policies_path`, `[[agents]]`, `[[peps]]`, `[[admin.operators]]` and the token of `[admin]` itself (the set `operators`), `client_certificates` and `key_exchange` of `[server.tls]` and `[outgoing_tls]` (the set `tls`), the [sign-in settings](../reference/http-api.md#cluster-status) of `[admin_ui.oidc]` and `[admin_ui.scim]` (the set `console_roles`), the files of `guard_policies` and of `[tenancy] directory` (`guard` and one set per tenant, there only with `[tenancy] enabled = true`), and the keys. The digests of the keys are of the keys themselves, so where a node reads them from does not count: the key paths, `[issuer.vault]`, `[issuer.gcp_kms]`, `[issuer.pkcs11]`, `keys_directory` and `[tenancy.vault]`.
- **`[[tenancy.imports]]`:** the report compares [the import pins](../reference/http-api.md#import-pins-of-the-nodes) by itself.
- **`[encryption]`:** a start refuses the section today.
- **The values of `extra_authorize_params`** of an [`[[upstream_providers]]`](../reference/config.md#upstreamproviders) entry. The digest has the names only, so two nodes that differ in a value show no difference: compare the values yourself.
- **The content of a CA file** (`ca_pem_path`). The digest has only whether one is set, so two nodes that trust different CAs there show no difference.
- **Secrets, and the paths of files.** Nodes may keep the same file in different places. Of the paths and secrets in the sections above the digest has only whether one is set. That holds for `secret_sha256` of an `[[ext_authz]]` entry too, which each entry has. Of a URL with user info, a query or a fragment (`#`), it has the rest of the URL and which of the three is there. The path of a URL is in the digest: do not put a secret in it.
- **Where the checkpoint sink and the export sinks send to, and their other settings.** Each region may have a sink of its own, and these sections hold secrets.
- **A default that is not the same in two versions.** A key at its default is left out of the digest. So a node of a new version shows no difference only because the version has one more key, and none when a default changed either: read the release notes for that.
- **Order counts.** Two files with the same entries in another order (`[[idps]]`, `[[upstreams]]` and the like) have another digest. The order of the keys in a section does not count.
- **A file changed after the start.** The node still has the old values, and so has its digest, until it restarts.
- **A leader of a version without this digest.** Its record does not have `config`, and nothing is compared with it.

## Changing console sign-in

With `[admin_ui.oidc]` on, the cluster's digest set `console_roles` holds the role mappings and these keys: `issuer`, `client_id`, `scopes`, `tenant_claims`, `step_up_acr`, `step_up_max_age_seconds`, `allow_token_login`, `session_idle_minutes`, `session_max_hours`, `allow_unverified_email` (only when `true`), and `[admin_ui] allow_write`. Not `redirect_uri` or the client secret, which each node may have its own of. A session cookie is good only for the `redirect_uri` it was made under, so nodes behind one name need the same one; where each node has a name of its own, the browser sends the cookie to that name alone. With [`[admin_ui.scim]`](../reference/config.md#adminuiscim) on, the set also holds `name`, `join_claim`, `unknown_accounts`, `max_accounts`, `max_groups` and `max_members` of that section, and each `[[admin_ui.scim.tokens]]` entry with its `token_sha256` and `expires_at`. Not `listen`, `tls_proxy`, `requests_per_minute` or `[admin_ui.scim.tls]`, which each node may have its own of.

- **Role mappings.** Edit `[[admin_ui.oidc.roles]]` on every node, then run the operators reload on the leader. It records the new mappings in force. A standby whose file still has the old ones does not take over.
- **The identity provider's token** (`[[admin_ui.scim.tokens]]`). It is reloaded too: see [below](#changing-the-identity-providers-token).
- **The other keys, and turning `[admin_ui.oidc]` or `[admin_ui.scim]` on or off.** These are read only at start, and a reload does not change them. A rolling restart does not work on its own: the first restarted standby has values the leader did not enforce, so its takeover is refused (`cluster_digest_mismatch`, `differing` names `console_roles`). Turning sign-in on adds the set and turning it off removes it, and either one counts as a difference. So does turning the identity provider's calls on or off. Put the new file on every node and restart the standbys. Then stop the leader, and start the standby that should lead with `--accept-cluster-digests <value>`, the value being `in_force.accept_value` from its `GET /admin/cluster`, or `accept_value` from the refusal's log line. Until then no node serves. With one server on Postgres the check is the same. Stop it and start it with the new file. It refuses to take the lead, and the log line of the refusal has `accept_value`. Stop it again and start it with `--accept-cluster-digests <value>`. Take the flag out of the start command afterwards: it holds for that one change. A node keeps the values it started with: `GET /admin/cluster` shows no drift for a file changed after the start, until that node restarts.

After a failover that lost commits, an account that the identity provider had blocked can be active again. Do the [three steps](console-scim.md#after-a-restore-or-a-failover-that-lost-data) for it.

### Changing the identity provider's token

The section takes two tokens at a time, so the provider can go on calling. No node has to restart.

1. Look at `GET /admin/cluster`. `drift` must be empty for every node in `nodes`. If it is not, put that right first.
2. [Make a new token](console-scim.md#make-the-token). In the config file of **every** node, the leader too, add an entry with its digest. Leave the old entry in.
3. Run `attenuo admin operator reload` against the leader at once. The last line must be `console_scim_tokens: changed`.
4. Wait 10 seconds and look at `GET /admin/cluster` again. `drift` must be empty for every node.
5. Give the provider the new token. Wait until its own log shows a call that worked after that.
6. Take the old entry out of the file of every node, reload the leader at once, and look again, as in steps 2 to 4.

What you see on the way:

| When | `GET /admin/cluster` | If the leader stops now |
| --- | --- | --- |
| The files are changed, the leader is not reloaded | Each node whose file is changed has `console_roles` in `drift`, the leader too, and logs `this node's files differ from the digests in force`. Its `cluster_digest_drift{set="console_roles"}` is 1. The old tokens are in force | No node with a changed file takes over. Put the old file back on one node. It takes over by itself, and you begin again at step 2 |
| The leader is reloaded, one file was forgotten | Only that node has `console_roles` in `drift` | The others can take over. That node cannot, until its file is right |
| The leader is reloaded and all files are changed | `drift` is empty. `in_memory` of a standby still has the old digest of `console_roles`, because a standby reads the tokens again only when it takes the lead. That is as it should be, and nothing compares it | Any node takes over, with the new tokens |

A token that was stolen has to go at once. Then begin with the leader: put the new entry in the place of the old one in its file, and reload. The old token is dead from then on. Then change the files of the other nodes. Until that is done they do not take over, so none of them can bring the old token back.

## Changing `key_exchange`

`[server.tls] key_exchange` is part of the cluster's digest set `tls`, and it is read only at start. A standby that was restarted with another value than the leader's does not take over (`cluster_digest_mismatch`, `differing` names `tls`). Put the new file on every node and restart the standbys. Then stop the leader, and start the standby that should lead with `--accept-cluster-digests <value>`, as for [the other keys of console sign-in](#changing-console-sign-in). Until then no node serves. The same holds for `client_certificates`, and for `key_exchange` in `[outgoing_tls]`, which is in the same digest set when it is `"require_post_quantum"`, also without `[server.tls]`.

## Rotating the database password

Postgres keeps one password per role, so each node has two logins to switch between:

1. Point the node's `url` at the idle login (`attenuo_runtime_b`) and its password, and restart it (one node at a time, standby first).
2. Wait `max_connection_lifetime_seconds` (1800) for old connections to close.
3. Change the password of the login no longer used.

On a leak, `ALTER ROLE ... NOLOGIN` and `pg_terminate_backend` for its sessions stop it at once.

## What a leaked runtime database credential can do

The runtime login is the one the servers use. Someone who has it, and can reach the database, **can**:

- read every table: the leases, approvals, run-limit counters, and the audit records (who called which tool, the decisions and their reasons; arguments only as digests). That holds for every tenant's rows. Row-level security (schema 13) does not stop it, because the login can set `attenuo.tenant` and `attenuo.scope` itself; it stops a server statement that forgot its tenant, nothing more;
- test guesses at a secret file of a tenant: `budget_meta` holds the random key from which the key of the shown values is derived, and `cluster_in_force_entries` the tenants' digests;
- change enforcement state: revive a revoked lease or extend one, reset a run-limit counter, clear a single-use marker so a used credential works again, change an approval;
- append audit records at the head that link correctly. They are signed by the next checkpoint like any other record. Records added this way cannot be told apart from real ones by the chain alone;
- release the leader lease and take it in a node's name, which makes nodes fail over again and again (a denial of service);
- plant rows that the servers check and refuse (unsigned deliveries, digests in force or key ceilings). Some of these make the servers fail closed: no prune, no takeover;
- add, change or delete rows of the tenants' digests in force (`cluster_in_force_entries`, empty without tenancy). The record signs a digest over all of them, so a changed set does not count: `in_force.verified` is false and no node takes over by it, until the leader's next record writes the rows again. With very many added rows (millions) the leader cannot delete them in time and refuses each reload: log in as the schema's owner, set a longer `statement_timeout`, and run `DELETE FROM cluster_in_force_entries`, then reload. Rows that were changed and put back leave no trace.

It **cannot**:

- change or delete an audit row, a checkpoint or a prune anchor (the triggers refuse it), or prune (that needs the prune login);
- sign a checkpoint, an anchor, a record of the digests in force, or a token: the issuer key is not in the database;
- change the schema, turn the triggers off (`session_replication_role` is refused at start), create objects, or use temporary tables;
- change what a checkpoint that reached the sink covers without being found by the rollback check.

So the database, its owner and its superusers, and every holder of the runtime login are inside attenuo's trust boundary ([threat model](../spec/threat-model.md)). Keep the credential in a Secret or a file only the server reads, use TLS, limit who can reach the database on the network, and keep statement logging with parameters off for attenuo's roles (it would copy records into the Postgres log). The prune login can additionally delete what any anchor covers; holding both is holding the pod.

## Limits

- **Experimental for one release.** Settings and behaviour may change.
- **No fork acknowledgement** (`audit.fork_ack`). After a database failover that lost commits, a node refuses to lead until the database holds what the sink shipped. Recovery is a restore, or setting the newer checkpoints aside on purpose ([runbook](postgres-durability.md#when-a-rollback-is-detected)).
- **Not run on a managed database or a real S3.** The failover times above are from one machine; the rollback reference was tested against a fake S3 bucket and a webhook.
- **The pod label is a hint.** A leader cut off from the Kubernetes API keeps its last label; a node that does not lead answers `503 not_leader` whatever its label says.
- **A `SIGKILL`ed or crashed leader's lease runs out by itself**: a restarted node gets a new id and waits like any standby, up to one TTL.
- **Only the leader serves**, so a standby adds no capacity, and the bench numbers in [Capacity](capacity.md) are for SQLite.
