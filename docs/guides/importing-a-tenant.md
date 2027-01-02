# Importing a tenant

> **Experimental.** Multi-tenancy is off unless you configure it. It is on the main branch and not in a release yet: 0.6.0 and older do not have it. attenuo is pre-alpha, so this may still change. An import cannot be undone either. Try the steps on a copy first.

This guide is for an operator who runs a server with tenancy on, and wants to bring in another attenuo server as one of its tenants. The other server (the source) has one deployment in one SQLite file. The server with tenancy on (the target) is on SQLite or on Postgres. If tenancy is not on yet, follow [Turning tenancy on](turning-tenancy-on.md) first.

## What moves, and what does not

| Moves | Does not move |
| --- | --- |
| The audit log since its last prune, with its checkpoints and prune anchors | The config: agents, operators, upstreams, policies |
| The history of leases, approvals and budgets | Live leases, and approvals that wait for an answer or for their call |
| Export cursors and open notices | Tokens. Agents must get new ones |
| | The source's private key. The tenant gets a key of its own |
| | Usage windows of single users, span indexes, MCP sessions |
| | The history of the source's signing keys. The report says how many rows stay behind |

**No command takes an import out again.** The only way back is a backup of the target.

## Before you start

- **A maintenance window for both.** The source's server and every server of the target are stopped during the import. On Postgres the command sees a node that leads. **It does not see a standby.** Stop the standbys yourself.
- **The name.** 1 to 40 characters of `a-z`, `0-9` and `-`, starting with a letter. It cannot be `default`, `platform`, or a name that starts with `attenuo`, and not a name that was retired.
- **Do not make the tenant's directory before the import.** A server that has once seen a directory with this name, at a start or a tenants reload, has taken the name, even when the tenant did not load. The import then answers `tenant_exists`, and you need another name.
- **The source is at the same schema as the target.** Start the server of the target's build on it once.
- **No live lease and no open approval in the source.** The command refuses both. An approval is open while it waits for an answer, and also after a grant until a call uses it or it expires.

In the examples the source's file is `/backup/single.sqlite`, the tenant is `gamma`, and the paths of the target are those of [Turning tenancy on](turning-tenancy-on.md).

## The steps

### 1. Prepare the source while it runs

1. Save its public keys, retired ones too. They verify the records later, so take them from the running server:

   ```sh
   curl -fsS https://single.example.com/.well-known/attenuo-audit-keys.json > single-audit-keys.json
   ```

   A source from before that document answers `404`: save its `/.well-known/jwks.json` under the same name.

2. Stop its agents. Revoke the leases that are left, by user (`attenuo lease revoke --user <sub>`), or wait until they expire. Decide each approval that waits, or let it expire. A granted one that no call used must expire too: 120 seconds after it was asked for by default (`[approvals] ttl_seconds`). The dry run below says how many are left. A lease with a reason or a user that this build does not take must be deleted by the source first, which can take days (`bad_lease` [below](#when-the-command-refuses)).
3. **Then leave the server running for one checkpoint interval** (`[audit] checkpoint_interval_seconds`, 300 by default). A checkpoint must cover the newest record, or the import refuses the file with `source_unverified`.
4. Stop it for good, except that some refusals below ask you to start it once more before the import. After the import it must not run again. Copy its file with `attenuo audit backup --db <file> --out /backup/single.sqlite`, and import the copy. The copy and the directory it is in must belong to the account that runs the target's server, and no other account may write in that directory: the command makes a lock file next to it.

### 2. Stop the target and back it up

Stop every server of the target. Back up the store, the tenants directory and the keys directory together ([Backup and restore](backup-restore.md)).

### 3. Run the command dry

```sh
attenuo tenant import --from /backup/single.sqlite --as gamma --jwks single-audit-keys.json \
    --config /etc/attenuo/attenuo.toml --db /var/lib/attenuo/attenuo.sqlite --operator ops --dry-run
```

On Postgres, use the connection flags of the schema's owner in place of `--db` (`$PG` in [Turning tenancy on](turning-tenancy-on.md#before-you-start)).

- **Run it as the server runs:** on its machine, as its account, from the directory it starts in, and with its `ATTENUO__` variables. The command reads the server's config to learn which keys the target holds. A key that signed the source must not be one of them.
- **`--operator`** is required. It is the name of who does this. It is kept in the store and in the two records of the import.
- **It reads only directories that have a tenant's name.** Under `keys_directory` it looks at `platform` and at each directory whose name is a tenant's name. Anything else there is ignored, by the command and by the server. So do not keep a tenant's keys there under another name, such as `gamma.old`: this check does not see them.
- On Postgres it sees the key files of the node it runs on, and no other.

The dry run makes every check and the whole copy, and then rolls it back. It needs as much time as the real run.

### 4. Run it for real

Run the same command without `--dry-run`. The report has:

- what was copied: the audit log with its first and last record, and each table with its number of rows and a digest;
- `warning:` lines, for example when the config names another store than the one you gave;
- `next:`, what to do now, in order;
- **two config lines at the end.** They name this import:

  ```toml
  [tenancy.imports.gamma]
  marker = "sha256:<64 hex characters>"
  ```

**Keep the report and `single-audit-keys.json` for good.** Without that key set nobody can check the imported records in a file, and the check needs the number in the report's `its head: seq` line.

Running it again is safe. The same source under the same name answers `already_imported`, writes nothing, and prints the two lines again. Every server must be stopped for that too.

| Exit | What it means | What to do |
| --- | --- | --- |
| 0 | The source was imported, was imported before, or passed the dry run. | Go on. |
| 1 | An error: a file cannot be opened, the database does not answer, or the command line is wrong. | Fix the cause and run it again. If only the report could not be printed, the import may be made; the next run says so. |
| 2 | A check refused. Nothing was written. | Look up the code [below](#when-the-command-refuses). |
| 3 | The import failed on the way and was rolled back. Nothing is kept. | Read the message, fix the cause and run it again. |
| 4 | The commit was not confirmed. The import may or may not be there. | **Start no server and run no other store command.** On SQLite, first look for a full disk or disk errors. On Postgres, wait until the database answers and `pg_stat_activity` shows no session of the import. Then run the same command again: it says which. |

### 5. Pin the import on every node

Put the two lines into the config **of every server of the target**. A server reads them at its start only, so a reload is not enough.

The lines are there because the store alone cannot vouch for itself. Whoever can write to the store could put foreign records into it. The config says which import you made, so the server serves no other.

A server without the lines does not fail. It holds the tenant: no routes, no keys, and `tenant_import_unpinned` in its log. The other tenants are served. On Postgres this is easy to miss on a standby: it writes one error line with that code when it starts, `drift` does not name it, and the tenant is gone only when that node takes the lead. So check each node's file now. When the nodes run and one leads, ask each standby for `GET /admin/cluster`: `import_pins_differing` must be `[]`. It names the tenants whose lines are not the leader's, and the gauge `cluster_import_pins_differing` counts them ([reference](../reference/http-api.md#import-pins-of-the-nodes)). It compares with the leader only, so it does not find lines that are missing on every node: step 7 does.

### 6. Write the tenant's files and give it a key

Make `/etc/attenuo/tenants/gamma/` with a `tenant.toml`: the source's agents, operators, upstreams and policies, in the form of a [tenant's file](../reference/config.md#the-tenant-file-tenanttoml).

The tenant needs a signing key of its own. **Never use the source's key.** It is refused (`tenant_key_imported`): it may only verify the imported records.

**When you do this differs between the stores:**

- **SQLite.** Write the files now, then start the server. It makes the key when it first loads the tenant, writes the two records of the import, and serves the tenant.
- **Postgres.**
  1. Start the nodes first and wait until one leads and is ready. Files that appear while no node runs change what the next leader compares, and its takeover is then refused.
  2. Put the same key on every node as `gamma/signing.pem` in `keys_directory` ([how](turning-tenancy-on.md#8-add-the-first-tenant)).
  3. Put the same tenant's directory on every node.
  4. Reload the tenants on the leader: `POST /admin/tenants/reload`. It writes the two records of the import and serves the tenant.

With keys in Vault, make the key and pin it in `[tenancy.vault.tenants.gamma]` before you start the servers in this step. That pin is read at a start only too.

### 7. Check

- `GET /admin/tenants` shows `gamma` with `ready.status` `ready`. After a reload, `complete` is `true` and `held` does not name it.
- `attenuo audit verify --tenant gamma` passes, with the token of one of the tenant's own operators. It verifies the imported records and the new ones as one chain.
- An exported file verifies too. The export takes the same token. The check needs both key sets, and the number of the last imported record from the report:

  ```sh
  attenuo --server https://attenuo.example.com audit export --tenant gamma --out gamma.jsonl
  curl -fsS https://attenuo.example.com/t/gamma/.well-known/attenuo-audit-keys.json > gamma-audit-keys.json
  attenuo audit verify --file gamma.jsonl --tenant gamma --jwks gamma-audit-keys.json \
      --source-jwks single-audit-keys.json --imported-through <seq>
  ```

- Give the agents their new tokens from `/t/gamma/token`. Tokens of the source are not accepted.

Keep the source's file until you are sure.

## When the command refuses

It exits 2 and has written nothing. The [CLI reference](../reference/cli.md#refusals) has each check in full.

Where a row asks you to start the source once more, make a new copy of its file after the last stop, under a new name, and import that one.

| Code | What to do |
| --- | --- |
| `bad_name`, `operator_invalid` | Fix `--as` or `--operator`. |
| `jwks_invalid` | Give the source's saved `/.well-known/attenuo-audit-keys.json` (or its JWKS, from a source before that document): Ed25519 public keys, at most 1 MiB. |
| `keys_missing` | The file lacks a key that signed the source. The message lists the key ids. Add the retired keys. If it says that the file holds a private key, take that out. |
| `config_invalid` | `--config` is not the config of a server with tenancy on, or not one for this kind of store. Use the target's own config. |
| `config_mismatch` | The config belongs to another deployment: its platform key is not this store's. Use the target's own config. |
| `keys_unreadable` | A key file is missing or cannot be read. The message says whose. Run the command as the server's account, on the server's machine. If it names a tenant that has no key yet, start the server once with that tenant and stop it. If no such tenant was ever served, remove its empty key directory. |
| `not_a_file`, `not_attenuo`, `integrity`, `unknown_schema`, `bad_value` | The source is damaged, or attenuo did not write it. Take another copy with `attenuo audit backup`. |
| `schema_version` | Start this build's server on the source once and stop it. |
| `opened_copy` | The file is an opened copy from `attenuo audit export --open`, not a store. Give the source's own SQLite file. |
| `encryption` | The source has encrypted values, or users' sign-ins at tools, which are always encrypted. This build cannot import them. |
| `network_filesystem` | Copy the file to a local disk. |
| `in_use` | Stop the server that runs on the source or on the target. On Postgres it can also be another store command, or a pooler that kept the lock of an earlier run. |
| `restored` | The source is marked as a restored backup whose access is to be ended, or a server ended the access in it and could not record that yet. Start the source's server on it once, so that it does that, and stop it. (A copy that `attenuo audit backup` made is taken: the import refuses live leases in any case.) |
| `latched` | Another process wrote to the source or to a SQLite target. Follow [When another process writes to the audit log](deploying.md#when-another-process-writes-to-the-audit-log) to its end: after the acknowledgement, start that store's server once and stop it. |
| `source_has_tenants` | The source has tenants of its own. Only a server without tenants can be imported. |
| `delegated_keys` | The source holds a certificate of a delegated token key. Name a new file for it with `--delegated-keys-out` and keep that file with the audit log of the source: the certificates are not copied. No server of this build writes one. |
| `live_leases` | Start the source, revoke the leases or let them expire, wait one checkpoint interval, stop it. |
| `pending_approvals` | Start the source, decide the approvals or let them expire, wait one checkpoint interval, stop it. |
| `granted_approvals` | Let the approvals expire (`[approvals] ttl_seconds` after they were asked for, 120 seconds by default), then import. The source can stay stopped. |
| `too_large` | A table has more rows than `--max-rows` (50,000,000 by default). Raise it. If the message is about the number of keys, the source cannot be imported. |
| `bad_record` | A record or lease of the source is not one that attenuo writes. Do not import this file. Find out what changed it. |
| `bad_lease` | The user of a lease, or the reason of its revocation, breaks the rules of this build. attenuo 0.6.0 and older took any reason, and older releases did not check the user, nor does the dev mint. There can be more such leases than the one the message names. A server deletes the leases of a run `[leases] retention_seconds` after the last of them ended: 7 days by default, never with 0. If that is too long, or 0, set a shorter time at the source. That deletes every run that ended longer ago than the time you set, so the tenant gets no lease rows of those. Start the source, and issue no new lease there. When the leases are gone, wait one checkpoint interval, stop it, copy its file again under a new name, and import that copy. The audit log keeps its records. |
| `future_record` | A record or a revocation is dated after this machine's clock. Check the clocks of both machines. |
| `source_unverified` | The audit log does not verify. Most often the newest record has no checkpoint yet: start the source, wait one checkpoint interval, stop it. An empty log cannot be imported. If neither is the case, run `attenuo audit verify` on the source and find out why. |
| `target_not_enabled` | Turn tenancy on first, and start the server once ([Turning tenancy on](turning-tenancy-on.md)). |
| `schema_not_current` | SQLite: start this build's server on the target once. Postgres: run `attenuo store migrate`. |
| `not_owner` | Postgres: log in as the schema's owner, `attenuo_migrate`. |
| `session_moved` | Postgres: connect to the database directly, or through a pooler in session mode. |
| `tenant_exists` | The name is taken: the target has records of it, or a server has seen a directory with this name. Take another name. |
| `tenant_name_retired` | A tenant of this name was removed for good. Take another name. |
| `key_shared` | A key that signed the source is also a key of the target. If you gave a tenant the source's key, give it another one. A source that was signed with a key the target still uses cannot be imported. This is also the answer when the same source was imported before under another name: it is there already. |
| `uuid_collision`, `event_id_collision` | The target already holds rows with the same ids. The message lists them. This source cannot be imported here. |

## When the tenant is held

A held tenant has no routes, so its own keys reload answers `404 tenant_unknown`. Fix the cause, then use the tenants reload, `POST /admin/tenants/reload`. The table says where a restart is needed instead. The code is in the server log, and in `held` of the reload's answer.

| Code | What to do |
| --- | --- |
| `tenant_import_unpinned` | The config does not have the two lines. Add them and restart the server. |
| `tenant_import_mismatch` | Read the log line first. If it names a key that is missing, put that key back in the tenant's `previous/` and reload the tenants. If the two config lines name another import, run the command again with every server stopped, correct the lines to what it prints, and start the servers. If neither is the case, something other than attenuo changed the store: restore the backup. |
| `tenant_import_unrecorded` | The store has foreign records and no trace of an import. Something other than attenuo wrote them: restore the backup. |
| `tenant_key_imported` | The tenant was given the source's key. Give it one of its own, and reload. |
| `tenant_key_shared` | The key belongs to another tenant, to the platform, or to a store that was imported. Give the tenant one of its own, and reload. |
| `tenant_import_pending` | The store was busy or failed while the two records were written. Reload the tenants. |
| `tenant_chain_unkeyed` | The store failed while the tenant's keys were put in force. Reload the tenants. |
| `tenant_chain_unjudged` | Postgres: the tenant's audit log could not be compared with the sink. Read the log line. Make the sink answer, or put a missing key back in `previous/`, then reload the tenants. Do not restart the node to end this hold ([why](postgres-durability.md#the-rollback-checks)). If the line says that the chain was rolled back, follow [When a rollback is detected](postgres-durability.md#when-a-rollback-is-detected). |

## Known limits

- **There is no way back** but the backup of step 2. On SQLite a restore of a backup made by `attenuo audit backup` also [ends every login](backup-restore.md#the-mark-of-a-backup) of the target, unless somebody ran `--keep-access` on it. When you restore it, take the two config lines out again: no server starts with lines for an import that its store does not have.
- **The source must be a SQLite file.** A source on Postgres cannot be imported.
- **A server reads the two config lines at its start only.** An import means a restart of every node.
- **On Postgres the command sees neither a standby nor the key files of another node.**
- **A renamed key directory is not read** ([step 3](#3-run-the-command-dry)).
- **Records before the source's last prune are not there.** The archive files of the source hold them. Keep those with the source's key set.
- **An import takes a tenant's place in the limits** of [Turning tenancy on](turning-tenancy-on.md#known-limits).

## See also

- [`tenant import` in the CLI reference](../reference/cli.md#tenant-import)
- [`[tenancy.imports.<tenant>]`](../reference/config.md#tenancyimportstenant)
- [Tenancy design: turning it on, and imports](../design/tenancy-enable-and-import.md)
