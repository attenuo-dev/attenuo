# Turning tenancy on

> **Experimental.** Multi-tenancy is off unless you configure it. It is on the main branch and not in a release yet: 0.6.0 and older do not have it. attenuo is pre-alpha, so this may still change. Turning it on cannot be undone for a store. Try the steps on a copy first.

This guide is for an operator who runs one attenuo server, or one Postgres cluster, and wants to serve several tenants from it. It changes a store that already has records. The records stay: they become the history of the tenant `default`.

What you get:

- The server you have today goes on as the tenant `default`. Its URLs, its config file and its issuer key stay the same.
- Each other tenant has its own agents, policies, upstreams, operators, signing key and audit log. It is served under `/t/<tenant>/`.
- One more audit log, the platform chain, records the platform's own steps. It has a key of its own.

To bring in the history of another single-tenant server as a tenant, turn tenancy on first, then follow [Importing a tenant](importing-a-tenant.md).

## Before you start

**There is no way back.** Once a store is marked for tenancy:

- a server with tenancy off refuses it (`tenancy_required_by_store`);
- every older build refuses it;
- no command takes the mark off again.

The only way back is the backup you make in step 3, and it loses everything written after it. You can still stop serving a tenant: set `enabled = false` in its `tenant.toml` and reload the tenants.

Rehearse the steps on a copy first. A restored backup on another machine is good for that, with a copy of the config that names no live sink, exporter or upstream.

Have these ready:

- **A maintenance window.** The store serves nothing from step 2 to step 6. `store enable-tenancy` reads the whole audit log since its last prune, once for the dry run and once for the real run. The dry run shows how long that takes on your store.
- **`[server] public_url`.** Each tenant's issuer URL is `<public_url>/t/<tenant>`. Choose a URL that stays: tokens carry it. `[issuer] issuer` must not be `<public_url>/t` or lie under it; the start is refused then. If you have to change it for that, the `iss` of the default tenant's tokens changes with it, and so does the `aud` its clients put in their assertions.
- **A clock skew of 600 seconds at most.** `clock_skew_seconds` of every `[[idps]]` entry; a longer one refuses the start.
- **Two directories**, neither inside the other: one for the tenants' files and one for their keys. Or, in place of the second, keys in Vault ([below](#keys-in-vault)).
- **On Linux, `fs.protected_hardlinks` at 1.** `sysctl fs.protected_hardlinks`, run as root on each host, shows it; in a container it is the host's. `sysctl -w fs.protected_hardlinks=1` sets it, and a file in `/etc/sysctl.d` keeps it. With another value the server does not start with tenancy on. Before Linux 5.19 (`uname -r`) only root can read it, so there a server under another account does not start either: when the value is 1, set `allow_unprotected_hardlinks = true` in `[tenancy]` ([reference](../reference/config.md#the-tenant-file-tenanttoml)). Trying the config in step 4 shows both for the host it is tried on, before the store is marked; on Postgres look at the other hosts yourself.
- **A scope for each operator.** Every `[[admin.operators]]` entry needs `scope = "platform"` or `tenant = "default"` ([reference](../reference/config.md#with-tenancy-on)).
- **An issuer key that works with tenancy.** A key in files or in Vault does. With `[issuer.gcp_kms]` (Google Cloud KMS) or `[issuer.pkcs11]` (an HSM) the server does not start with tenancy on. Move the issuer key first, or do not turn tenancy on.
- **Your number of tenants.** Above 896 a start needs a higher limit, and on Postgres the time of a takeover grows with them ([Known limits](#known-limits)).

In the examples the config is `/etc/attenuo/attenuo.toml`, the SQLite file `/var/lib/attenuo/attenuo.sqlite`, and the server runs as the account `attenuo`. For Postgres, `PG` stands for the connection flags of the schema's owner:

```sh
PG="--url postgres://attenuo_migrate@db.internal/attenuo --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem"
```

Add `--schema <name>` when your schema is not `attenuo`. The Postgres commands need a build with Postgres support; the release binaries have it. They also need a direct connection, or a pooler in session mode.

## The steps

| # | SQLite | Postgres |
| --- | --- | --- |
| 1 | Upgrade, still without tenancy | The same, on every node |
| 2 | Stop the server | Stop every node, standbys too |
| 3 | Back up the file and the keys | Back up the database and the keys |
| 4 | Write the config and try it | The same config on every node, tried on one |
| 5 | `store enable-tenancy` | The same, as the schema's owner |
| 6 | Start the server | Start one node, and accept its files once |
| 7 | Back up the platform key | Back it up, give it to the other nodes, start them |
| 8 | Add the first tenant | The same, on the leader |

### 1. Upgrade first, without tenancy

Install a build that has multi-tenancy and run it as before, with no `[tenancy]` section ([Upgrading](upgrading.md)). Do not join the upgrade and the switch in one step: if something goes wrong you want to know which one did it.

The upgrade brings the store to the new build's schema, which step 5 needs:

- **SQLite:** the server migrates the file at its first start.
- **Postgres:** stop the nodes, run `attenuo store migrate $PG` with the new CLI, then start them. A server never changes the schema.

### 2. Stop every server

Stop the server, or every node of the cluster, and make sure that nothing starts one again: a systemd unit, a Deployment, an autoscaler.

`store enable-tenancy` refuses `in_use` when a server has the SQLite file open or a node leads. **It does not see a Postgres standby.** Stop the standbys yourself.

### 3. Back up

- **SQLite:**

  ```sh
  attenuo audit backup --db /var/lib/attenuo/attenuo.sqlite --out /var/backups/attenuo-before-tenancy.sqlite
  ```

- **Postgres:** a snapshot or a dump, as you make them for this database ([Backup and restore](backup-restore.md)).

Back up the issuer key and the config too. Keep this backup until you are sure that you stay with tenancy.

### 4. Write the config and try it

Make the directories. The server's account owns the keys directory, and nobody else may write to it:

```sh
install -d -o root -g attenuo -m 0750 /etc/attenuo/tenants
install -d -o attenuo -g attenuo -m 0700 /var/lib/attenuo/tenant-keys
```

Set `public_url = "https://attenuo.example.com"` in the `[server]` section you have. Then add this:

```toml
[tenancy]
enabled = true
directory = "/etc/attenuo/tenants"              # one directory per tenant
keys_directory = "/var/lib/attenuo/tenant-keys" # or [tenancy.vault], not both
egress_allow = ["idp.example.com", "*.mcp.example.com", "10.20.0.0/16"]
```

- **`egress_allow`** lists the hosts and address ranges that the tenants' URLs may reach. It must not be empty. It is one list for all tenants. A host name that resolves to a private address also needs that address's range in the list. Keep the ranges narrow: `0.0.0.0/0` opens loopback and your cloud's metadata address too.
- **`own_addresses`** lists addresses that lead back to this server and are not on this host: a load balancer, a virtual IP, the other nodes of the cluster. Tenants may not reach them.
- **Operators:** give every `[[admin.operators]]` entry a `scope` or a `tenant`. An entry with neither stops the start.
- **The guard, if you want one:** `guard_policies` names one file of `forbid` policies that holds for every tenant, `default` included ([the platform guard](writing-policies.md#the-platform-guard-tenancy)). It must be outside `directory`.
- **Console sign-in, if you use it:** give every `[[admin_ui.oidc.roles]]` entry a `scope = "platform"` or a `tenant = "default"`. An entry with neither gives nobody a role.
- **A public address asks for a place for the admin API.** With the `public_url` above the server refuses to start when `/admin/*` is on the main listener. If the `[admin]` section you have sets neither key, add `listen = "127.0.0.1:9102"` there and point the CLI at it with `ATTENUO_ADMIN_SERVER`. Or keep it on the main listener with `serve_on_main_listener = true`, when your proxy does not forward `/admin/` and `/t/<tenant>/admin/` ([network exposure](deploying.md#network-exposure)).
- **A public address asks for real credentials.** With the `public_url` above the server refuses to start with a weak `[admin] token`, with a published example secret, or with policies that ask for approvals and neither `[approvals] client_id` nor `allow_unset_client_id = true` ([the rule](../reference/config.md#what-counts-as-reachable-from-another-host)). A tenant whose own policies ask for approvals needs one of the two in its `tenant.toml`, or it is refused.
- On Postgres, `[store] pool_size` must be at least 2. Take 17 or more, so that background work keeps a connection of its own.

No key of `[tenancy]` can be set from an environment variable. All keys are in the [config reference](../reference/config.md#tenancy).

**Leave the tenants directory empty for the first start.** Then a fault in a tenant's file cannot mix with this step.

**Try the config now, while there is still a way back.** Start the server once by hand, as the server's account and with its `ATTENUO__` variables, not through systemd or a Deployment. On Postgres use one node.

```sh
attenuo-server --config /etc/attenuo/attenuo.toml
```

It must stop with this error:

```text
tenancy_store_not_enabled: the store is not enabled for tenancy: run `attenuo store enable-tenancy` with every server stopped
```

Any other error names something to fix in the config. The store has not changed.

The try does not check the platform key. Check these yourself before you go on. With key files: only the server's account may write to `keys_directory`. With keys in Vault: `[issuer.vault]` is in the config, the key `<key_prefix>platform` exists, and its pin is right.

### 5. Mark the store

Run a dry run. It makes every check and writes nothing to the store:

```sh
# SQLite, as the server's account
attenuo store enable-tenancy --db /var/lib/attenuo/attenuo.sqlite --operator ops --dry-run
# Postgres
attenuo store enable-tenancy $PG --operator ops --dry-run
```

`--operator` is required. It is the name of who does this, and it is kept in the store and in two audit records. It takes 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and `-`.

When the dry run exits 0, run it for real:

```sh
attenuo store enable-tenancy --db /var/lib/attenuo/attenuo.sqlite --operator ops --acknowledge-no-way-back
```

On Postgres, use `$PG` in place of `--db`. The store is now `pending`: marked, and waiting for its first server with tenancy on.

| Exit | What it means | What to do |
| --- | --- | --- |
| 0 | The store was marked, was marked before, or passed the dry run. | Go on. |
| 1 | An error: the store cannot be read, the database does not answer, or the command line is wrong. | Fix the cause and run it again. If only the report could not be printed, the store may be marked; the next run says so. |
| 2 | A check refused. Nothing was written. | Look up the code [below](#when-the-command-refuses). |
| 4 | The commit was not confirmed. The store may or may not be marked. | Start no server. Run the same command again: it reads the mark and says which. |

### 6. Start the first server

**SQLite.** Start the server. It makes the platform key, `<keys_directory>/platform/signing.pem`, and writes two audit records: the first record of the platform chain, and one in the log of `default`. Then it serves.

**Postgres.** Start one node only, and expect its first takeover to be refused. This is normal, and it happens once:

- The leader records digests of the files it enforces. The next leader must have the same files, or it does not take over. This keeps a node with other policies or other keys from leading.
- The last leader ran without tenancy. Its record has no entry for the guard and none for the platform key, and with tenancy on every node has both. So the files differ, even when you changed nothing else.

Do this:

1. Start the node with the new config. It stays up and does not lead. It logs one error line each time it tries to take over and is refused. The first try can take up to `[leases] maintenance_interval_seconds` (a minute by default) after the start; a `GET /leaderz` to the node starts it at once. After a refusal the node tries again a second later, then after longer waits, of 30 seconds at most:

   ```text
   takeover refused: this node's files differ from the ones the last leader enforced (cluster_digest_mismatch) ... differing=... accept_value=<64 hex characters>@<epoch>.<seq>
   ```

2. Read `differing`. `guard` and `platform-keys` are always there. `operators` is there because you gave the entries a scope, and `console_roles` when you did the same for console sign-in. Each tenant directory you already have adds `tenant:<name>` and `tenant-keys:<name>`. **Any other name is a file you did not mean to change.** Compare that file with the one the last leader had before you go on.
3. Stop the node and start it once more with the value of `accept_value`, without the quotation marks:

   ```sh
   attenuo-server --config /etc/attenuo/attenuo.toml --accept-cluster-digests '<accept_value>'
   ```

   It takes the lead, writes the two records and serves.
4. Take the flag out of the unit or the manifest again. The value names these files and that one record, so it is spent. It does no harm if it stays.

The value is also in `in_force.accept_value` of the node's `GET /admin/cluster`. In this first refusal the node writes no audit record, because the platform chain does not exist yet: look in the log, or at the metric `attenuo_cluster_takeover_digest_mismatches_total`.

**Check, on both stores:**

- `GET /readyz` answers 200, and `checks.platform_chain` is `ok`. After a restart it can answer 503 for about 20 seconds (`dpop_restart_fence`). On Postgres `checks.leader` must be `leader` too: a node whose takeover was refused also answers 200.
- With `[metrics] enabled = true`, the metric `attenuo_tenancy_store_state` is 2 (0 is not enabled, 1 is pending).
- An agent of `default` can do what it did before.

If the server does not start, look up the code [below](#when-the-server-refuses-to-start). On a pending store you may start again as often as you need: the server finishes what is missing and writes each record once.

### 7. Back up the platform key

**Do this at once.** No server starts on this store without the platform key, and the key cannot be made again. If it is lost, the backup of step 3 is all you have.

```sh
install -m 0600 /var/lib/attenuo/tenant-keys/platform/signing.pem /secure/backup/platform-signing.pem
```

From now on back up the whole keys directory and the tenants directory together with the store.

**On Postgres,** give every other node the same platform key before it starts. Share the keys directory between the nodes, or copy `platform/signing.pem` to the same place on each node, with the same owner and mode 0600. A node without it does not start (`platform_key_unavailable`). Then start the other nodes with the same config. They need no `--accept-cluster-digests`: their files are the ones now in force.

Check on each of them that `drift` in `GET /admin/cluster` is empty. It does not cover keys in Vault: compare the pins in each node's config yourself. Then practise one failover before you add tenants.

### 8. Add the first tenant

1. Make a directory named after the tenant in the tenants directory, with a `tenant.toml` and the files it names. The name takes 1 to 40 characters of `a-z`, `0-9` and `-`, and starts with a letter. It cannot be `default`, `platform`, or a name that starts with `attenuo`.

   ```toml
   # /etc/attenuo/tenants/acme/tenant.toml
   display_name = "Acme"

   [policy]
   policies_path = "policy.cedar"

   [[upstreams]]
   name = "github"
   url = "https://github.mcp.example.com/mcp"

   # The tools that the policies name.
   [policy.catalog.github.read_file]
   readonly = true
   inputs = { repo = "string", path = "string" }

   [[agents]]
   id = "coder"
   secret_sha256 = "<the SHA-256 of the agent's secret, 64 hex characters>"

   [[operators]]
   name = "acme-admin"
   role = "admin"
   token_sha256 = "<from: attenuo admin operator new>"
   ```

   `attenuo admin operator new` prints an entry for the server's own config. Take only its `token_sha256`, and keep the token.

   Paths are relative to the tenant's directory, and lead to files inside it. What the file may hold is in the [reference](../reference/config.md#the-tenant-file-tenanttoml).

2. **The key.** On SQLite the server makes the tenant's key when it first loads the tenant. On Postgres every node must have the same key. With a shared keys directory the leader makes it. Without one, make it yourself and copy it to every node before you go on:

   ```sh
   (umask 077
    mkdir /var/lib/attenuo/tenant-keys/acme
    openssl genpkey -algorithm ed25519 -out /var/lib/attenuo/tenant-keys/acme/signing.pem)
   chown -R attenuo:attenuo /var/lib/attenuo/tenant-keys/acme
   ```

3. **On Postgres,** put the tenant's directory on every node, with the same bytes. Then go on at once: until the leader has reloaded, a node with the new directory cannot take the lead.
4. Reload the tenants with a platform admin credential, at the address that serves the admin API: `[admin] listen`, or `[server] listen` with `serve_on_main_listener = true`. On Postgres, ask the leader:

   ```sh
   curl -s -X POST -H "authorization: Bearer $ATTENUO_ADMIN_TOKEN" http://127.0.0.1:9102/admin/tenants/reload
   ```

5. Read the answer. **A tenant that was refused still gives a 200.** `complete` must be `true`. If it is `false`, `changes.refused`, `held` and `without_keys` say which tenant and why ([reference](../reference/http-api.md#tenants)).

The tenant's agents get their tokens from `/t/acme/token`, and its key set is at `/t/acme/.well-known/jwks.json`.

**Add tenants while a node leads, not while the cluster is down.** A tenant directory that appears while no node runs changes the files the next leader compares. Its takeover is then refused, and you need `--accept-cluster-digests` again.

## Keys in Vault

With `[tenancy.vault]` in place of `keys_directory`, attenuo never makes a key. Your issuer key must be in Vault too: the tenants' keys are reached with the address and the token of `[issuer.vault]`. Before step 4:

1. Make the platform chain's key in Vault Transit, `<key_prefix>platform`, of type `ed25519`.
2. Pin it in `[tenancy.vault.platform]` with `key_version` and `expected_kids`, in the config of every node.
3. For each tenant, make `<key_prefix><tenant>` and pin it in `[tenancy.vault.tenants.<tenant>]`. The pins are read at a start only.

A tenant with no pin is served nothing. See the [reference](../reference/config.md#tenancyvault).

## Changing a key later on Postgres

A reload on the leader changes nothing on a standby. A standby takes the lead only with the files that the last leader had, so a new key must reach every node.

- **The platform key, in files.** On every node, put the new key in `platform/signing.pem` and the old one in `platform/previous/`, under any name that ends in `.pem`. Back the new key up at once, as in step 7. Then ask the leader for `POST /admin/platform/keys/reload`. A standby needs no restart: it reads the files again when it takes the lead.
- **The issuer key.** Follow [Key rotation](deploying.md#key-rotation), and put the new `[issuer]` settings and key files on every node. When the issuer key is in Vault, restart each standby after the change.
- **A tenant's key.** On every node, put the new key in the tenant's `signing.pem` and the old one in its `previous/`, under a name that ends in `.pem`. The old one still verifies the tenant's older records. Then ask the leader for `POST /t/<tenant>/admin/keys/reload`, with the token of an admin of that tenant. A platform token gets `404 tenant_unknown`.
- **A key of the platform or of a tenant, in Vault.** The pins are read at a start only, so a new pin takes a restart of every node. Set the new `key_version` in every node's config, and keep the `kid` of the old version in `expected_kids` next to the new one. The first node that leads with the new pin needs `--accept-cluster-digests` once, as in [step 6](#6-start-the-first-server).

Do the change on all nodes in one go. Until the leader has reloaded, a node with the new files cannot take the lead. After that, a node with the old files cannot. `drift` in `GET /admin/cluster` names what differs on a node. It does not cover keys in Vault.

## When the command refuses

`store enable-tenancy` exits 2 and writes nothing. The [CLI reference](../reference/cli.md#store-enable-tenancy) has each check in full.

Some answers say to start a server without tenancy. Use the config from your backup of step 3 for that start, not the one of step 4.

| Code | What to do |
| --- | --- |
| `not_acknowledged` | Add `--acknowledge-no-way-back`, or `--dry-run`. |
| `operator_invalid` | Give `--operator` a name of 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and `-`. |
| `in_use` | Stop the server, or the node that leads. On Postgres it can also be another store command, or a pooler that kept the lock of an earlier run. |
| `schema_not_current` | SQLite: start this build's server once without tenancy, and stop it. Postgres: run `attenuo store migrate`. |
| `not_owner` | Postgres: log in as the schema's owner, `attenuo_migrate`. |
| `session_moved` | Postgres: connect to the database directly, or through a pooler in session mode. |
| `network_filesystem` | Move the SQLite file to a local disk. |
| `import_pending` | Postgres: a `store import` did not finish. Finish it, or start again with a new schema. |
| `prune_unfinished` | Postgres: start the server without tenancy until the prune is done, then stop it. |
| `latched` | Another process wrote to the SQLite file. Follow [When another process writes to the audit log](deploying.md#when-another-process-writes-to-the-audit-log) to its end. After the acknowledgement, start one server without tenancy so that it records it, and stop it. Then run this again. |
| `chain_broken` | The audit log does not verify. Do not go on. Run `attenuo audit verify` and find out why. |
| `tenant_rows`, `tenant_rows_without_tenancy`, `tenancy_marker_mismatch`, `tenancy_records_mismatch` | Something other than attenuo changed the store. Do not go on. Restore a backup. |

## When the server refuses to start

On Postgres most of these can also refuse a takeover: the node then stays up, does not lead and tries again.

| Code | What to do |
| --- | --- |
| `tenancy_store_not_enabled` | The config has tenancy on and the store is not marked. Run step 5. If you did run it, this is another store, or one restored from an older backup. |
| `tenancy_required_by_store` | The store is marked and the config has tenancy off. Set `[tenancy] enabled = true` with the directories of step 4. The store cannot be unmarked: to go on without tenancy, restore the backup of step 3 ([Going back to the backup](#going-back-to-the-backup)). |
| `platform_key_unavailable` | The platform key is missing or cannot be read, or someone other than the server's account and root may write to its directory. Put the key back from the backup of step 7, or fix the owner and the mode ([the rules](../reference/config.md#tenancyvaultplatform)). On a second Postgres node it is most often not there yet: copy it from the first node. |
| `platform_key_mismatch` | This is not the key the platform chain was started with. A key may have been taken out of `platform/previous/`: put it back. On Postgres this node may have made one of its own, when it was started before the first node was done. Stop it and copy the first node's `platform/signing.pem` to it. |
| `platform_key_shared` | The platform key is also the issuer key or a tenant's key. It must be a key of its own. |
| `tenancy_enable_unknown` | The server could not tell whether a record of step 6 was written. Fix the store's fault and start again. |
| `tenant_rows_without_tenancy`, `tenancy_marker_mismatch`, `tenancy_records_mismatch` | Something other than attenuo changed the store. Do not go on. Restore a backup. |

A message about `[tenancy]`, `[server] public_url` or `[[admin.operators]]` names the key to fix. These checks run before the store is opened, so the store is as it was.

**A fault in a tenant's files or its key does not stop the start.** That tenant is not served, and `GET /admin/tenants` shows it as not ready. For a fault in its files `last_error` says why. For a fault of its key look in the server log, and in `held` and `without_keys` of the next tenants reload.

Two things about tenants do stop the start: a `[tenancy.imports.<tenant>]` section for an import that the store does not have, and more tenants than `max_in_flight` has room for ([Known limits](#known-limits)).

## Going back to the backup

Restoring the backup of step 3 gives you the store from before tenancy, for a server without `[tenancy]`. Everything written since is gone: records, revocations, spent budgets, every tenant's data ([what a restore means](backup-restore.md#what-a-restore-of-an-older-backup-means)).

- **Postgres with a sink that can be read back:** the start is refused, because the sink holds checkpoints that the database no longer has. Follow [When a rollback is detected](postgres-durability.md#when-a-rollback-is-detected).
- **SQLite:** a server on SQLite does not ask the sink at its start, with tenancy on or off. **It does not tell you that the file is older than what the sink holds.** With tenancy still on in the config, the start is refused, because the older file is not enabled for tenancy (`tenancy_store_not_enabled`). Without tenancy it starts. A copy made with `attenuo audit backup` has [a mark](backup-restore.md#the-mark-of-a-backup): the server says that it is a restored backup and revokes every lease in it, unless somebody ran `attenuo audit restore-mark --keep-access` on the copy. For any other copy it says nothing. So after every restore of a SQLite file compare it with the shipped checkpoints yourself ([Checking a restore](backup-restore.md#checking-a-restore)).

## How long a start takes

Each start signs for the platform and for every tenant. With key files this is too short to notice. With keys in Vault each signature is a request. These numbers are from a release build on one machine with 4 CPUs, against a stand-in for Vault on the same machine that takes 50 ms for each signature. They are not a promise.

| | Signatures | 1 tenant | 20 tenants | 200 tenants |
| --- | --- | --- | --- | --- |
| SQLite, start | 7 + 2 for each tenant | 0.53 s | 2.58 s | 21.6 s |
| SQLite, tenants reload that adds as many again | 2 for each new tenant | 0.12 s | 0.25 s | 1.89 s |
| Postgres, start of a node | 5 + 2 for each tenant | 0.60 s | 2.74 s | 22.7 s |
| Postgres, takeover | 5 | 0.33 s | 0.44 s | 1.52 s |

A takeover asks for the same few signatures at any number of tenants, and for two more once for each tenant whose key this node has not tested yet. With the issuer key in a file it asks for two fewer. A reload that finds nothing new signs nothing on SQLite, and one record on Postgres.

## Known limits

- **There is no way back.** See [Before you start](#before-you-start).
- **A cluster on Postgres is tested with 2,000 tenants:** a start and a change of the leader, each tenant with an audit log of its own. With an optimized build, a database about 1 ms away and a sink that answers in 10 ms, a start took about 5 seconds and a change of the leader about 3.5. The time grows with the number of tenants and with the time one answer of the database and of the sink takes. A takeover has 60 seconds, and one that needs more is given up and tried again. Before you go above that number, or when your database or your sink answers more slowly, measure a takeover on your own setup.
- **The digests in force have room for 65,536 entries** on Postgres: two for a tenant, up to three for a disabled one, and one for a tenant that is removed until you retire its name. Past the limit a tenants reload answers `503 cluster_in_force_unrecorded` and changes nothing.
- **The default limits stop at 896 tenants.** Each tenant needs a place of its own in `[limits] max_in_flight` (1,024 by default, one eighth of it kept for the platform). Above that the start is refused and names the key. Raise the limit: 2,000 tenants need at least 2,285. `[audit] append_queue_max` has the same default and holds a place for each tenant too.
- **A tenant can use up to seven threads** on every node, when it has both notifiers and two export sinks, and a thread of a notifier or an export sink holds about five open files. The threads of `[audit.sink]` share their connections, at most about 384. Many systems allow a process 1,024 open files by default. Raise that limit before you add tenants with notifiers or export sinks ([Deploying](deploying.md)).
- **A tenant can have 10,000 agents,** and as many `[[peps]]` and `[[root_grants]]` entries. Its other lists have bounds too, such as 1,024 upstreams and 32 identity providers. Its `tenant.toml` may have 4 MiB and 200,000 keys, list entries and tables in all, and all its files together 64 MiB. A tenant that uses all of this takes up to about 800 MiB of memory on each node, and more in the container image ([how much](../reference/config.md#the-tenant-file-tenanttoml)). A tenant over one of these bounds is refused when the tenants are loaded: it keeps what it had, and the others load. The bounds are fixed ([the table](../reference/config.md#the-tenant-file-tenanttoml)).
- **`egress_allow` is one list.** A range you open for one tenant is open to all of them.
- **SQLite does not ask the sink at a start,** so it does not find an older file by itself ([above](#going-back-to-the-backup)).
- **The platform chain is never pruned.** It grows with the platform's own steps, not with the agents' calls.
- **Every platform key stays for good.** Keep each old one in `platform/previous/`. Without the first key no server starts (`platform_key_mismatch`), and without a later one the platform chain no longer verifies.
- **An issuer key in Google Cloud KMS or in an HSM does not work with tenancy yet.** The start refuses `[issuer.gcp_kms]` and `[issuer.pkcs11]`.
- **On Postgres a retired tenant name cannot be served again** with the commands of this release. Retire a name only when you are done with it.
- **A name whose audit chain was never signed cannot be served again after a retire,** on SQLite neither. The tenants reload that takes a tenant out has its chain signed first. When that fails, the reload's `warnings` name the tenant. The retire of a chain that nothing signed is refused until you accept it ([how](../reference/http-api.md#tenant-names)).
- **All tenants with keys in Vault share one `[issuer.vault] max_signatures_per_second`,** when you set it. Allow at least one signature a second for each of them, on top of the audit log's part. With less, some tenants may have no keys after a start or a takeover, until you reload the tenants. The reload's `warnings` name the lowest limit that is enough ([reference](../reference/config.md#tenancyvault)).
- **The Helm chart has no values for tenancy.** Mount the tenants' files and the keys yourself (`extraVolumes`), below the root of a volume and not at `platform` itself ([the rules](../reference/config.md#tenancyvaultplatform)).

## See also

- [Importing a tenant](importing-a-tenant.md)
- [`[tenancy]` in the config reference](../reference/config.md#tenancy) and the [tenant routes](../reference/http-api.md#tenants)
- [High availability on Postgres](high-availability.md) and its runbook
- [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md): why tenancy works this way
