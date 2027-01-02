# Encrypting stored data

> **Not in any release yet.** No release accepts `[encryption]`. A server whose config has the section refuses to start, and `attenuo store enable-encryption` answers `not_available` and exits 2. This page describes what the code does once both are turned on ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md)). Use it to plan, not to run.

With `[encryption]`, attenuo encrypts ("seals") the content it stores under a key that you hold. The database, its backups and the exports of the audit log then hold ciphertext. When you take the key away, nobody can read the sealed content, and attenuo denies every call until the key is back.

Read three things before you plan for it:

- **There is no way back.** A store that has been encrypted stays encrypted.
- **A lost key is lost data.** Nobody can open the sealed content without the key, and attenuo keeps no copy of it. Read [When the encryption key is lost](lost-encryption-key.md) before you make the key.
- **The key service becomes part of your uptime.** Calls are denied when the key has been out of reach for longer than `max_unavailable_seconds` (15 minutes by default).

## The keys

| Key | What it is | Where it is |
| --- | --- | --- |
| Key encryption key (KEK) | Your key. It wraps the other keys. | Your key file, or Vault. Never in the store. |
| Data keys | They seal the records and values. A new one is made each day by default. | In the store, wrapped by the KEK. Unwrapped only in the server's memory. |
| Index keys | They make the tags that let attenuo search for a user, agent, server or tool without storing the name. A new one is made every 30 days by default. | As the data keys. |

## What it protects

Sealed, so not readable from the store without your key:

- **Audit records:** the user, the agents, the tool, the server, the digest of the arguments, and everything else that is not in the list of clear fields below.
- **Approvals:** the arguments and what the call was, and who decided.
- **Runs:** the user a run was started for, the limits of each hop, the reason of a revocation.
- **Notices** that wait to be sent.
- **Console sessions:** the operator's name and claims.
- **The three secret keys** of the run limits, which hide what a counter counts.

This helps against someone who has a copy of the database, a backup, a disk or an export, and does not have your key.

### What stays in the clear

Whoever can read the store can still see:

- For each audit record: its id, time, kind, decision and reason, the run and the leases it belongs to, its place in the chain and its hash. So they can see how many calls a run made, when, and which were denied.
- **Tags** of the user, the agents, the server and the tool. A tag does not show the name. Equal names have equal tags for as long as one index key is in use, so it shows that two records are about the same user. The number of agents shows how deep the chain was.
- The signed checkpoints, and which records are key records.
- For each lease: its id, parent, times, whether it is revoked, the key it is bound to, and its capabilities. Capabilities name servers, tools and resources.
- The counters of run limits and windows, under keyed names.
- Console sessions: the identity provider, role and times.
- The wrapped keys, and which KEK wrapped them.
- The certificates of [delegated token keys](../reference/http-api.md#certificates-of-token-keys), which are public in any case. No setting turns such keys on yet.

Not encrypted at all, because it is not in the store: the config file, the policies, the issuer key and the server's log.

### Copies that leave attenuo

These are in the clear, at places you chose: the records that go to a [SIEM sink](audit-to-siem.md#sealed-records), unless its `content` is `"sealed"`, an [opened copy](../concepts/audit-log.md#an-opened-copy) of the log, [approval](../reference/config.md#approvals) and revocation notices, [traces](observability.md), the server's log, and the answers of the API and the console. Someone who has such a copy and the database can match names to tags. Give these places the same care as before.

### Who can still read

- **The running server**, and anyone who controls its host or its account. The server has to read the data to decide. Encryption does not protect against them.
- **Whoever can use your key and has a copy of the store.** Keep the two apart. An administrator of both can read everything.
- **An operator** with access to the admin API or the console sees what the server opens for them. That is the audit log with the users, agents, servers and tools of every sealed record, the user of a run, and the arguments of an approval. A viewer sees the audit log too.

What someone read or copied while the key worked stays with them after you take the key away.

## Before you start

- **Tenancy and encryption do not go together yet.** A config with `[encryption]` and `[tenancy] enabled = true` is refused, and so is a store with tenants.
- **A store with console accounts or groups is refused.** They cannot be sealed yet.
- **Moving to Postgres?** You can encrypt before or after the move. `attenuo store import` copies an encrypted SQLite file as it is sealed, and needs the same key in the new config, which you give it with `--config` ([details](../reference/cli.md#store-import)). Like the step on this page, it is not in any release yet.
- **`:memory:`** cannot be used as the audit database with `[encryption]`.
- **Linux, or another Unix** for a key file. The server also marks its process so that other processes of its account cannot read its memory and no core dump is written. On a system that has no such mark it logs a warning.

## Choose where the key is

| | `file` | `vault` |
| --- | --- | --- |
| Where the KEK is | A file on the server's host | Vault's Transit engine. It never leaves Vault. |
| Protects a stolen database or backup | Yes, if the file is not beside it | Yes |
| Protects a stolen disk of the host | No, if the key file is on that disk | Yes, unless a Vault token that still works is on it |
| A log of each use of the key | No | Yes, Vault's audit log, if you turn it on |
| Take the key away | Remove the file on every node | Change one policy |
| What can fail | Little | Vault and the network to it |

Use Vault if you run it already. Use a file for one server, or for a trial. These are the only two backends. The key services of the cloud providers cannot be used yet.

## Make the key

### A key file

The file holds 32 random bytes in base64, with at most one newline at the end. Make it as the server's account, outside the directory of the database:

```sh
install -d -m 0700 -o attenuo -g attenuo /etc/attenuo/kek
sudo -u attenuo sh -c 'umask 077; head -c 32 /dev/urandom | base64 > /etc/attenuo/kek/kek.b64'
```

attenuo refuses the file, at start and later, unless all of this holds:

- It is a regular file, owned by the server's account with mode `0600` or `0400`, or owned by root with mode `0640` or `0440`.
- It is not in the directory of the SQLite database or below it, so that a copy of that directory does not hold both.

Then:

1. **Make a copy of the key now**, and keep it offline or in a secret store. Without it, a lost file is lost data.
2. **Keep the copy apart from the database backups.** `attenuo audit backup` does not copy the key.
3. On Postgres, put **the same file** on every node.
4. Replace the file only with a rename (`mv` in the same file system). Never write into it: the server reads it all the time.

Do not put another key in its place. attenuo does not take a new key for a store that has keys already. It treats a file with another key as if yours were withdrawn.

### A key in Vault Transit

You need Vault 1.13 or newer. Make a key for this alone:

```sh
vault secrets enable transit                                  # once
vault write -f transit/keys/attenuo-kek type=aes256-gcm96
```

Leave the other settings of the key as they are. attenuo refuses a key that can be exported or backed up in plain text, and one that is `derived`.

The policy for attenuo's token:

```hcl
path "transit/keys/attenuo-kek"    { capabilities = ["read"] }
path "transit/encrypt/attenuo-kek" { capabilities = ["update"] }
path "transit/decrypt/attenuo-kek" { capabilities = ["update"] }
```

`scripts/live-vault-smoke.sh` in the repository runs these commands and this policy against a Vault in dev mode.

Give `update` only, not `create`: with `create`, Vault makes a missing key by itself. The token must also be allowed to read `auth/token/lookup-self`. Vault's `default` policy allows that.

attenuo reads the token from a file and does not renew it. Let Vault Agent keep the file fresh, as for the [issuer key in Vault](deploying.md#set-it-up). The file has the same rules for owner and mode as a key file.

Before you go on, see to three things in Vault:

- **Leave `deletion_allowed` off**, which is Vault's default.
- **Do not raise `min_decryption_version`** on this key before attenuo has wrapped its keys again with a newer version ([the steps](#a-new-version-of-the-key)). It cannot open what an older version wrapped.
- **Back up Vault.** Who loses the Transit key loses the sealed content.

## The config

With a key file:

```toml
[encryption]
backend = "file"
key_path = "/etc/attenuo/kek/kek.b64"
```

With Vault:

```toml
[encryption]
backend = "vault"

[encryption.vault]
address = "https://vault.internal:8200"
key = "attenuo-kek"
token_path = "/run/attenuo/vault-token"
# mount = "transit"                          # the default
# ca_pem_path = "/etc/attenuo/vault-ca.pem"  # if Vault uses a private CA
```

Two more settings matter to you. The [reference](../reference/config.md#encryption) has the rest.

| Key | Default | What it decides |
| --- | --- | --- |
| `cache_seconds` | 300 | How long a key is used before the key service is asked again. So it is also how long it takes until the server notices that you took the key away. |
| `max_unavailable_seconds` | 900 | How long the server goes on when the key service does not answer. A longer time rides out longer outages. It also means that someone who cuts the server off from Vault keeps the keys in memory for that long. |

A change to the section needs a restart. Environment variables cannot set any key of it.

## Turn it on

You need a stop of the server. The command itself writes a few records and rows. It checks the whole audit log first, so a long log takes longer.

1. **Try the key service.** Every node must reach it.
2. **Stop every server**, also the standbys. On Postgres the command sees a node that leads, but it cannot see a standby.
3. **Take a backup**, as you do [before an upgrade](backup-restore.md). It holds your data in the clear. See [Copies from before](#copies-from-before-the-step).
4. **On SQLite, run [`attenuo audit compact`](../reference/cli.md#audit-compact---db-path).** The free pages of the file can hold rows that were deleted earlier. The step does not touch them, and they stay readable without your key.
5. **Put the `[encryption]` section** into the config of every node. Do not start a server.
6. **Do a dry run**, as the account the server runs as:

   ```sh
   attenuo store enable-encryption --config /etc/attenuo/attenuo.toml \
     --db /var/lib/attenuo/audit.sqlite --operator ops --dry-run
   ```

   On Postgres use `--url`, `--schema` and the password options in place of `--db` ([reference](../reference/cli.md#store-enable-encryption)). `--operator` is your name for the audit log. The dry run makes every check, writes nothing, and lists all that has to be put right.
7. **Put right what it refused** ([table below](#when-it-is-refused)), and do the dry run again until it passes.
8. **Run it**, with `--acknowledge-no-way-back` in place of `--dry-run`. Do what its report lists under `next:`. On Postgres that is `VACUUM (FULL, VERBOSE, ANALYZE) "<schema>".budget_meta` as the owner of the schema, and again until it says `0 dead row versions cannot be removed yet`: until then the file of that table and the statistics on it can hold the keys of the run limits in the clear.
9. **Take another backup now**, before a server starts, and keep it. The step makes the key that the three secret keys of the run limits are sealed under, and nothing makes it again. If its row is ever damaged, only a backup made after the step brings it back ([what happens without one](lost-encryption-key.md#when-it-is-the-key-of-the-run-limits)). Make it after the `VACUUM` of step 8 on Postgres, or after `attenuo audit compact` on SQLite. It then does not hold those three keys in the clear. On Postgres that is so for a `pg_dump`. A copy of the database's files can still hold them, in old statistics and in the write-ahead log that is copied with it ([what to do](#copies-from-before-the-step)).
10. **Start one server.** On Postgres, wait until it leads (`GET /leaderz` answers 200). Then start the others.
11. **Check.** `GET /readyz` shows `"encryption": "ok"` under `checks`. Make a call, then run `attenuo audit verify`. It reports how many entries are sealed.

If the command stops in the middle, start no server. It then exits 1 with "it began and is not finished", or it exits 4, or it was killed. Run the same command again with the same key. It goes on from where it was. On Postgres the next run can answer `in_use` for up to 15 seconds after a run that was killed. On a store that is encrypted already it says so, writes nothing and exits 0.

### When it is refused

Nothing was written when the exit code is 2.

| Code | What to do |
| --- | --- |
| `not_acknowledged` | Add `--acknowledge-no-way-back`, after a dry run. |
| `operator_invalid` | Use 1 to 64 characters of `a-z`, `0-9`, `.`, `_`, `-`. |
| `encryption_section` | Add the `[encryption]` section to the file you named with `--config`, or correct it as the message says. |
| `tenancy_config`, `tenancy` | This server or store has tenancy on. It cannot be encrypted yet. |
| `console_scim_config` | The config has `[admin_ui.scim]`. It cannot be used with `[encryption]` yet: remove the section. |
| `key_beside_store` | Move the key file out of the database's directory, and change `key_path`. |
| `key_service` | The key cannot be used, or the keys of an earlier run could not be checked with it. Read the message. Common causes: the file's owner or mode, a wrong path, Vault out of reach, a missing line in the policy, a Vault older than 1.13. |
| `other_key` | An earlier run began with another key. Use that key again. If it is gone, restore the backup from step 3 and start over. |
| `in_use` | A server or another command uses the store. Stop it. On Postgres this can be a node you forgot. |
| `session_moved` | On Postgres, connect to the database directly, or through a pooler in session mode. |
| `not_owner` | On Postgres, log in as the schema's owner (`attenuo_migrate`). |
| `network_filesystem` | Move the SQLite file to a local disk. |
| `schema_not_current` | Start this build's server once without the section, or run `attenuo store migrate` on Postgres. Then stop it. |
| `import_pending` | Finish the `attenuo store import` first. |
| `latched`, `chain_broken` | The audit log has a problem of its own. Settle it first ([bad audit row](deploying.md#when-the-checkpoint-signer-finds-a-bad-audit-row), [another writer](deploying.md#when-another-process-writes-to-the-audit-log)). |
| `prune_unfinished` | Start the server once without the section. It finishes the prune. Stop it again. |
| `console_accounts` | The store has console accounts or groups. It cannot be encrypted yet. |
| `pending_records` | A waiting audit record on Postgres is damaged or was written twice. Keep the database as it is and find out who wrote to it. |
| `run_limit_keys` | A key of the run limits is missing or was changed outside attenuo. Restore a backup in which it is whole. |

### Copies from before the step

The step seals what is stored **from now on**. It does not touch what is there. These copies stay readable without your key:

| Where | What to do |
| --- | --- |
| Audit records from before the step | They stay in the log in the clear. They leave it when you [prune](deploying.md#bounding-the-audit-log) them. The prune writes them to an archive, so encrypt or destroy the archive too. |
| Users, limits and approvals of runs from before the step | They stay as they are until attenuo deletes the rows. |
| Database backups | Keep the last one until you trust the new state. Then destroy the old ones, as your retention rules allow. |
| SQLite: free pages of the file | They can hold rows that were deleted earlier. Run [`attenuo audit compact`](../reference/cli.md#audit-compact---db-path) on the stopped server **before** the step, or after it if you did not. |
| SQLite's write-ahead log | Nothing, as a rule: the step empties it. When another process reads the file at that moment it cannot, and the report says so: stop that process and run the command again. |
| Postgres: the keys of the run limits | Run `VACUUM (FULL, VERBOSE, ANALYZE) "<schema>".budget_meta` as the owner of the schema after the step. `FULL` writes a new file for the table, and `ANALYZE` makes the statistics on it anew. Look for `0 dead row versions cannot be removed yet` in what it prints. With another number the old rows are still there: end the older transactions on the Postgres server, in any database, prepared ones too, and the queries on a standby. Drop a replication slot that holds an old `xmin` (`pg_replication_slots`) when its standby is gone. Then run it again. A statement that waits says that an open transaction has read the table: end that one. |
| Postgres: old rows of the other tables | Rows that were changed, deleted or rolled back, before the step or later, can stay in the files of their tables. The dry run of an import rolls back its rows. A plain `VACUUM` may leave the old bytes there. `VACUUM (FULL, VERBOSE, ANALYZE)` of a table writes a new file and new statistics: run it while no server runs, and again until it says `0 dead row versions cannot be removed yet`. A table with no rows keeps its old statistics until an `ANALYZE` finds rows in it. |
| Postgres: old statistics | They can stay in the file of `pg_statistic` after the new ones are made. A superuser runs `VACUUM (FULL, VERBOSE) pg_statistic` in attenuo's database, as each database has its own, to write that file anew, and again until it says `0 dead row versions cannot be removed yet`. The number for `budget_meta` says nothing about this table: a replication slot with an old `catalog_xmin` keeps rows here only. Let the reader of that slot catch up, or drop the slot when nobody reads from it. |
| Postgres: the server log | It can hold values when it logs statements with their parameters. Keep it for a shorter time, or destroy it. |
| Postgres: the write-ahead log, its archive and replicas | They hold the old rows for as long as you keep them, and so does a copy of the database's files, which has the write-ahead log in it. Shorten the retention, or wait it out. |
| Audit exports, archives and SIEM copies | attenuo cannot reach them. Treat them as clear text. |
| Disk and volume snapshots | As backups. |

If you need a store without any clear history, start with a new, empty one and encrypt it before the first call.

## What changes afterwards

**For agents:** nothing, while the key works.

**The audit log.** Each new entry is an envelope: the clear fields, the tags and the ciphertext. The hash chain and the signed checkpoints cover the envelope. So a log can be verified without your key, also after the key is gone.

| | What it gives for a sealed entry |
| --- | --- |
| `attenuo audit export` and prune archives | The envelope, as stored. |
| `attenuo audit export --open` | The record, opened by the server: [an opened copy](../concepts/audit-log.md#an-opened-copy) for a person to read. It is in the clear, and it is no evidence: nothing verifies it. |
| `attenuo audit verify` | Checks the hashes, the links, the signatures and the form of each envelope. It reports `sealed_entries`. It does not check what is inside. |
| `attenuo audit verify --file ... --open` | Opens every sealed entry of exports and archives offline, with a [key bundle](../concepts/audit-log.md#opening-a-sealed-log-offline) (`attenuo encryption export-keys`) and the auditor's own use of your key. It says how many opened, and prints none. |
| The verifiers of the Python and TypeScript SDKs | The same kind of check, without the key. They report `sealed_entries` and `sealedEntries`. Use `attenuo audit verify` as the reference. |
| [SIEM sinks](audit-to-siem.md#sealed-records) | What `content` of the sink says. By default the record, opened by the server, so the receiver holds a readable copy. With `"sealed"` the envelope: a rule that looks for a user or a tool finds nothing then, and rules on the decision, the reason, the kind and the time go on working. |
| `GET /admin/audit`, `GET /admin/audit/entries/{seq}`, `GET /admin/audit/records/{id}`, and the console's pages of the audit log | The record, opened by the server, with `content` = `opened`. When it cannot be opened: the clear fields, and why ([the values of `content`](../reference/http-api.md#querying-the-audit-log)). The filters by subject, agent, server and tool still work, since the server turns the name into its tags. |
| Lease tree, approvals, revocation by user | Opened by the server, as before. |

**New records in the log:**

| Record (`tool`) | When |
| --- | --- |
| `encryption.enable` | The step began. It names the operator. |
| `encryption.index_key_created`, `encryption.dek_created` | A key was made. A few per day is normal. |
| `encryption.key_unreachable` | The keys cannot be had: the key service does not answer, or refuses the server's token. |
| `encryption.key_withdrawn` | The key service refuses the key. |
| `encryption.key_restored` | The keys have worked again for a minute. |
| `admin.encryption.rewrap` | Somebody asked a running server to wrap the keys again. This record is sealed, as other admin actions are. |
| `encryption.rewrap` | Every key is wrapped with a newer version of your key. It names the version. |

**Backups.** A backup holds the wrapped keys, not the KEK. To restore it you need the KEK of the time of the backup. An old backup is useless without it, so keep the KEK for as long as you keep the backups.

## A new version of the key

You can make a new version of the Vault key whenever your rules ask for it. From then on Vault wraps with the new version, and still opens what the older ones wrapped. To be able to turn the older ones off, attenuo has to wrap its keys again. This does not change the keys, and nothing that was sealed is written again. It takes one or two calls to Vault for each key. There is about one key for each day, and one for each 30 days.

A key file has one version, so this section is not for it. To put another key file in its place, or to go from a file to Vault, is another thing, and attenuo cannot do it yet.

1. **Take a backup of the database**, and one of Vault.
2. **Make the new version:** `vault write -f transit/keys/attenuo-kek/rotate`. Nothing has to be restarted.
3. **Wrap the keys again.** On a running server, as an operator with role `admin`, at the address that serves the admin API (`[admin] listen`, else `[server] listen`):

   ```sh
   curl -sS -X POST -H "Authorization: Bearer $ATTENUO_ADMIN_TOKEN" \
     http://127.0.0.1:9102/admin/encryption/rewrap
   ```

   One call begins no key after 20 seconds. While `state` is `more_to_do`, call again with `{"after": "<next>"}` as the body ([the answer](../reference/http-api.md#wrapping-the-keys-again)). On Postgres, ask the node that leads (`GET /leaderz` answers 200 there). On a stopped store, `attenuo store rewrap-keys` does the same ([reference](../reference/cli.md#store-rewrap-keys)).
4. **Read the answer.** `finished` says that every key names the newest version, and the audit log now has the record `encryption.rewrap` with it. `keys_left` says that `left` keys still need an older one. Each key that was tried and stayed is named in the answer of the call that tried it, with the reason. Then stop here: [what to do](#when-keys-are-left).
5. **Run it once more a few minutes later**, before you turn anything off. A Vault cluster can have a node that saw the new version late, and a key that was made there in the meantime has the old one. The second run has to say `finished` with `rewrapped` 0.
6. **Turn the older versions off**, and keep them. For version 2 as the new one:

   ```sh
   vault write transit/keys/attenuo-kek/config min_decryption_version=2
   ```

   Then look at `GET /readyz`: `"encryption": "ok"`. If it is not, put the old number back, and the server goes on.
7. **Give out new key bundles.** A bundle from before opens with the older version only, and attenuo cannot reach it. Turning the older version off closes it for everyone who has one.

**Do not destroy an older version (Vault's `trim`) while you keep a backup of the database from before the rewrap.** The backup opens only with the version of its day. To restore one, lower `min_decryption_version` first, and wrap its keys again afterwards.

**On Postgres, look first whether every key opens.** Turning a version off can be undone, destroying it cannot. The `finished` of step 4 goes by the version that each row names. It does not notice a row that names the new version and holds bytes that open nothing, which somebody with the server's login can write. This does, at a time when every server is stopped:

```sh
attenuo store restore-keys --config /etc/attenuo/attenuo.toml \
  --url postgres://attenuo_migrate@db.internal/attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --dry-run
```

Go on only when it says `all_open` and names no older version that is needed (`oldest_version_needed` with `--json`). With `can_be_restored`, run it without `--dry-run`, and then wrap the keys again.

### When keys are left

| `reason` | What it means | What to do |
| --- | --- | --- |
| `older_version` | The node of Vault that answered has not seen the new version. | Wait a minute and run it again. |
| `key_service` | Vault does not open this key. The others did open, so either its row is damaged, or the version it needs is turned off already. | Lower `min_decryption_version` if you raised it. If the row is damaged, [put it back](lost-encryption-key.md#one-key-row-is-damaged). |
| `changed_row` | The row of the key is not the one the audit log names. | The database was changed outside attenuo, or is damaged. [Put the row back](lost-encryption-key.md#one-key-row-is-damaged). |
| `other_key` | The key that came back is not the one that was wrapped. The row stays as it was. | Run it again. When it stays, look at Vault: this must not happen. |

**A row under `not_keys`.** `restore-keys --dry-run` lists rows there that do not open and that the audit log has no record of. Nothing is sealed under them. It can be a key that attenuo made ahead and never used, whose version is turned off. If it is not, somebody else wrote it: look for who did. attenuo never deletes such a row, and one that names an older version keeps every rewrap at `keys_left`. Delete it only when it is listed under `not_keys`, with every server stopped. First save the row as text, with the `SELECT row_to_json` of [step 2 there](lost-encryption-key.md#put-the-row-back-from-a-backup) in the server's own database. Then, as the owner of the schema (`attenuo.` before the table is the schema's name):

```sql
BEGIN;
SET LOCAL attenuo.tenant = 'default';
DELETE FROM attenuo.encryption_keys WHERE tenant = 'default' AND dek_id = 'dek-made-up';
COMMIT;
```

The answer has to be `DELETE 1`.

**Never delete a row because it is listed under `lost`.** It can be a key that only needs a version you turned off, and without its row nothing tells you any more that this version is needed. Turn every version of your key on and run `restore-keys --dry-run` again. After a prune of the audit log a row that never was a key is listed there too. To tell the two apart, look for its id in a new export of the whole audit log (`attenuo audit export` without `--from`, `--to` or a filter): a key that sealed something has a record `encryption.dek_created` or `encryption.index_key_created` there, also after a prune. Destroy no version of your key while a row is under `lost`.

Count the keys that all calls named, from the first one without `after` on. When `left` is more than those, the others were made or changed while the run went on. Run it again from the first key.

Until no key is left, keep the older versions on. The server works as before meanwhile.

### What Postgres keeps of it

The server's login on Postgres can put a new wrapped key in place of an old one, and the database cannot see whether it is a good one. So each old one is kept, in the table `encryption_replaced`. The server's login cannot read, change or delete it. Only the owner of the schema can (`attenuo_migrate`), with two commands:

- **[`attenuo store restore-keys`](../reference/cli.md#store-restore-keys)** puts back what stood in the place of a key that does not open now. Use it when the server or a rewrap says that keys do not open while your key is fine, and before you go to a backup. It needs every server stopped, and the versions of the key that the kept rows were wrapped with.
- **[`attenuo store purge-replaced-keys`](../reference/cli.md#store-purge-replaced-keys)** deletes kept rows by age. The servers can run.

A kept row opens with the version of your key that it was wrapped with. Once that version is turned off it opens nothing. **Until then, a copy of the database holds the keys under both versions.** The kept row can also be the only one that opens. So delete them only after step 6 has worked for some days, and after `restore-keys --dry-run` with the servers stopped has said `all_open` and named no older version:

```sh
attenuo store purge-replaced-keys --url postgres://attenuo_migrate@db.internal/attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --older-than-days 7
```

SQLite keeps nothing of this: the server owns the whole file there, so a second table would protect nothing. A backup from before the rewrap is what brings a row back.

## When the key service is out

attenuo tells two cases apart:

- **Unreachable:** no answer, an error, or Vault refuses the server's token. The server goes on with the keys it has for up to `max_unavailable_seconds` after the last good answer. Then it denies.
- **Withdrawn:** the key service says no to this key. The server drops the keys as soon as it is told. It asks about every `cache_seconds`, so a withdrawal takes about that long.

**A key file that is gone counts as withdrawn, not as an outage.** So does a file with the wrong owner or mode, or with another key in it. There is no grace of 15 minutes. So do not put it on a mount that can go away.

### What works and what does not

While the keys cannot be used:

| | |
| --- | --- |
| **Denied** | Every tool call that reaches the policy, with the reason `encryption_key_unavailable`. Nothing is forwarded and no approval is requested. A call refused before that, such as one with a revoked token, keeps its own reason. |
| **503** | `POST /token` and `POST /token/renew`, console sign-in and use of a console session (these two are 500 when the key was withdrawn). Reloads of policies, keys and agents, and `attenuo encryption export-keys`, answer `admin_action_not_audited`. |
| **503, or 410 when withdrawn** | Revocation by user, decisions on approvals, and a budget refund that has to read a sealed record. An approval stays pending. |
| **Works** | Revocation **by lease, by chain and by session**, with an admin or operator token. `attenuo audit export` without `--tool` and `--open`, `attenuo audit verify`, the lease tree without its sealed values, and `GET /admin/audit` without a filter by subject, agent, server or tool. |

Two things to know for the day it happens:

- **To stop a user, revoke their runs by chain or lease.** `POST /admin/leases/revoke` with `user` needs the keys. The other selectors do not.
- **Use an admin token, not the console.** Console sessions are sealed. Keep an [operator token](admin-console.md#break-glass-token-login) at hand.

Denials and revocations are still recorded. Their entries hold the clear fields only: the time, the kind, the decision, the reason and the leases, not the user or the tool. For a revocation they also name the operator.

After a while without keys the audit log takes no more entries, since the server signs no checkpoint over sealed entries it could not open. With the default settings that is after about a thousand entries. Calls are denied by then anyway, and a few more revocations are still recorded.

Stored notices and prunes of the audit log wait until the keys are back.

**It comes back by itself.** When the key works again, the server notices within about half a minute. No restart is needed.

### On Postgres: do not restart the leader

A node writes a sealed record when it takes the lead. So **no node can take over while the key service is out or the key is withdrawn.** The leader that runs keeps the lease, and still revokes and exports. If you stop it, no node leads: every request answers `503 not_leader`, revocations too, until the key is back. The nodes try again by themselves.

On SQLite a server that is started during an outage starts, denies calls, and recovers when the key is back. It refuses to start only when the key it finds is the wrong one or cannot be used at all, such as a file that breaks the rules.

### Watch it

`GET /readyz` has `checks.encryption`:

| Value | Status | Meaning |
| --- | --- | --- |
| `ok` | 200 | The keys work. |
| `degraded` | 200, with `"degraded": true` | The key service fails. Calls go on with the keys in memory. The clock runs. |
| `run_limit_keys` | 200, with `"degraded": true` | The key service works, but the one key that the keys of the run limits are sealed under does not open: its row is damaged, or the key service no longer allows the old version of the key that wrapped it. Calls with run limits or per-user windows are refused, and so is the result of every call to a tool whose output is untrusted, which is the default. It does not end by itself: [do what the log says](lost-encryption-key.md#when-it-is-the-key-of-the-run-limits). |
| `error` | 503 | The keys cannot be used. Calls are denied. When the key service is well, look at the server's log: the store may have been changed, and its newest key row is gone or is not the right one ([what to do](lost-encryption-key.md#one-key-row-is-damaged)). |
| `wrong_key` | 503 | The key service answers, with another key than the one this store's keys were wrapped with. Calls are denied, and nothing is sealed with that key. Put the right one back; the server goes on by itself. |

The [metrics](../reference/http-api.md#metrics) begin with `attenuo_encryption_`. Alert before the time is up:

```yaml
groups:
  - name: attenuo-encryption
    rules:
      # The last call to the key service failed. Calls are denied max_unavailable_seconds
      # (900 by default) after the last good answer, so this has to page well before. It is 1
      # too while the keys of the run limits do not open (`run_limit_keys` above).
      - alert: AttenuoKeyServiceFailing
        expr: attenuo_encryption_kms_failing == 1
        for: 2m
      # The key service refuses the key itself. Calls are denied now.
      - alert: AttenuoKeyRefused
        expr: |
          sum(increase(attenuo_encryption_kms_requests_total{
            result=~"key_denied|key_not_found|key_disabled|unwrap_refused"}[5m])) > 0
      # Vault refuses the server's token: Vault Agent has stopped, or the token expired.
      - alert: AttenuoKeyServiceTokenRefused
        expr: |
          sum(increase(attenuo_encryption_kms_requests_total{result="credential_refused"}[5m])) > 0
```

Tune the numbers to your setup. The rules have not been run against a Prometheus server. In your SIEM, alert on the records `encryption.key_unreachable` and `encryption.key_withdrawn`.

### What to do

1. Look at `attenuo_encryption_kms_requests_total` by `result`, and at the server's log. They say what the key service answered.
2. `unavailable`, `timeout`, `bad_response`: bring the key service or the network back. If the log has Vault's words `version is too new` and they do not go away, see [Version is too new](lost-encryption-key.md#vault-says-version-is-too-new).
3. `credential_refused`: get a new token into the token file. The server reads the file again by itself.
4. `key_denied`, `key_not_found`, `key_disabled`, `unwrap_refused`: somebody or something took the key away, or the file is gone. If that was not on purpose, go to [When the encryption key is lost](lost-encryption-key.md).
5. On Postgres, leave the leader running.

## Take the key away on purpose

You can stop all reading of sealed content at any time:

- **With a file:** remove it from every node. Keep your copy.
- **With Vault:** remove the policy from attenuo's token, or take `transit/decrypt/attenuo-kek` out of it. Do not only cut the network or revoke the token: attenuo treats that as an outage and goes on for `max_unavailable_seconds`.

Within about `cache_seconds` the server drops its keys and denies calls. Give the key back and it works again. Destroy the key, with all its copies, and the sealed content is gone for good, here and in every backup.
