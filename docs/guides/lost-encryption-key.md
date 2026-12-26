# When the encryption key is lost

> **Not in any release yet.** No release accepts `[encryption]`. This runbook describes what the code does once it is turned on ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)). It has not been practised on a running deployment.

Your key (the KEK) opens everything attenuo has sealed. This page is for the day it is gone and nobody meant it to be: a deleted file, a wrong clean-up in Vault, a lost disk. [Encrypting stored data](encrypting-stored-data.md) explains the keys and what is sealed.

## First, what not to do

1. **On Postgres, do not stop or restart the leader.** No node can take the lead without the key. While the leader runs you can still revoke and export. After it stops you cannot.
2. **On SQLite, do not restart either**, until you know what is wrong. A restart drops the keys that are still in memory.
3. **Do not make a new key**, neither a new file nor a Vault key with the same name. It opens nothing. attenuo refuses it.
4. **Do not remove `[encryption]` from the config.** The server then refuses to start on this store.
5. **Do not delete the database or its backups.** The key may turn up.

## Is it lost, or only out of reach?

Look at the newest `encryption.*` record in the audit log, at the server's log, and at the `result` label of `attenuo_encryption_kms_requests_total`.

| What you see | What it means | Go to |
| --- | --- | --- |
| `encryption.key_unreachable`; `unavailable`, `timeout` or `bad_response` | An outage. The key service does not answer as it should. | [The guide](encrypting-stored-data.md#what-to-do). Your key is most likely safe. |
| `bad_response`, and the server's log has Vault's words `version is too new` | A node of Vault has not seen the last rotation yet. That ends by itself in a moment. When it stays, Vault has another key or an older one. | [Version is too new](#vault-says-version-is-too-new). When it stays, this can be a loss. |
| `credential_refused` | Vault refuses the server's token, not the key. | The guide. Renew the token. |
| `encryption.key_withdrawn`, with `key_denied` | Vault: a policy changed, or the key's settings did. File: wrong owner or mode. | [Bring it back](#bring-the-key-back). |
| `encryption.key_withdrawn`, with `key_disabled` | Vault: `min_decryption_version` was raised above the version you need. | [Bring it back](#bring-the-key-back). |
| `encryption.key_withdrawn`, with `key_not_found` | File: it is gone, or it holds another key. Vault: the key or the version is gone. | [Bring it back](#bring-the-key-back). This can be a loss. |
| `encryption.key_withdrawn`, with `unwrap_refused` | There is a key, but not the one that wrapped your data. Vault: somebody made a new key with this name. File: the server started without its file, and then another one was put there. | [Bring it back](#bring-the-key-back). This can be a loss. |

A disk or a mount that is away looks like `key_not_found` too. Check that first.

When calls go on and only some entries cannot be read, the key is not lost: [one key row is damaged](#one-key-row-is-damaged).

It is a loss only when no copy is left: no file on any node, none in your secret store, no backup of the host, no snapshot of Vault.

`GET /readyz` with `"encryption": "wrong_key"` says that the key in place is not this store's, whatever the last record says: somebody put another file there, or made the Vault key again under its name. attenuo makes and seals nothing with it. A Vault key that was made again after the old one had been rotated shows as an outage instead ([Version is too new](#vault-says-version-is-too-new)).

`GET /readyz` with `"encryption": "error"` while the key service is well can also mean that the store was changed: the newest key row is gone, or is not the one the audit log names. The server's log says so once, at `error`: `the newest keys of this store are not those its audit chain vouches for`. Nothing is wrong with your key. Put the row back as [below](#one-key-row-is-damaged), or restore the database. No record in the audit log tells of this.

## One key row is damaged

The database holds a wrapped key in each row of the table `encryption_keys`. Your key opens all of them. When one row is damaged, your key is fine: **do not replace it, and do not start with a new store.**

What you see:

- For one of the two newest keys, the server's log says at `error`: `the key of [encryption] opens this store's keys but this one`, with the key's id as `key_id`. The server makes a new key in its place and goes on. Calls are decided as before, unless it is [the key of the run limits](#when-it-is-the-key-of-the-run-limits). A server that has the key in memory does not notice the damage. It shows after a restart, after an outage, or on the Postgres node that leads next.
- For an older key there is no such line. An entry under it is `not_opened` in `GET /admin/audit`, and a request that needs it is a 500 `server_error`. The server's log then says `the key service refuses key`, with the id.
- When not the wrapped key but its `commitment` is damaged, one of the newest keys gives `"encryption": "error"` in `/readyz` (above). An older one stops the signing of checkpoints when the signer meets an entry under it: `/readyz` has `"audit_checkpoint_signer": "latched"`, and the server needs a restart after the row is right.
- When the server's log and `GET /readyz` with `"encryption": "run_limit_keys"` name the run limits, it is [the key of the run limits](#when-it-is-the-key-of-the-run-limits).
- When both of the newest keys are damaged, attenuo cannot tell this from a wrong key and says `wrong_key`.

If `kind` is `key_disabled` and not `unwrap_refused`, the row is good and Vault's `min_decryption_version` is above the version it needs. Lower it ([A Vault key](#a-vault-key)).

What cannot be read until the row is right again:

| The row's `purpose` | What is hidden |
| --- | --- |
| `dek` | The audit entries, and the values of runs, approvals and console sessions, that were sealed under this key. One key seals for a day at most, by default. One of them also holds [the keys of the run limits](#when-it-is-the-key-of-the-run-limits), for the life of the store. |
| `index` | The entries whose tags were made with it, for up to 30 days by default. And each search of the audit log by `subject`, `agent`, `server` or `tool` is a 500 until the row is right. The list without these filters works. |

What was sealed under other keys is not touched. If the log has entries under the damaged key that no checkpoint covers yet, the server signs no new checkpoint until the row is right. Calls are then denied once the log reaches its limit of unsigned entries. So do not wait.

### When it is the key of the run limits

One data key has a second task. `attenuo store enable-encryption` made it, and the three secret keys of the run limits are sealed under it. A rewrap after a [new version of your key](encrypting-stored-data.md#a-new-version-of-the-key) wraps that data key again and seals the three under the newest data key. Nothing else moves them, so the server needs the row they name at every start, however old it is.

How to know it:

- The server's log says at `error`, once, `the keys of the run limits do not open`, with the key's id as `key_id`. `GET /readyz` answers 200 with `"encryption": "run_limit_keys"` and `"degraded": true`. The server looks at each start and each time a node takes the lead.
- The store names the id. On SQLite:

  ```sql
  SELECT json_extract(value, '$.dek') FROM budget_meta WHERE key = 'value_key';
  ```

  On Postgres, as the owner of the schema:

  ```sql
  SELECT value::json ->> 'dek' FROM attenuo.budget_meta WHERE key = 'value_key';
  ```

- In the audit log it is the first `encryption.dek_created` after `encryption.enable`. When the command was stopped in the middle and run again, it can be a later one, so ask the store.

A server that opened these keys before the damage goes on until it stops. After that, until the row is back:

- **Refused:** each call that draws on a run limit or a per-user window.
- **Withheld:** the result of a tool whose output is not trusted. The server has to remember its text under one of these keys before it hands it on.
- **Stricter:** the server cannot tell any more whether an argument came from the answer of a tool, so it counts such an argument as untrusted.
- **Works:** other calls, the audit log, revocation.

Waiting does not end this, and no command makes new keys for the run limits. The log line says which of three things to do:

- **The key service refuses an old version of the key** (`key_disabled`). Nothing in the store is damaged. With Vault, somebody raised `min_decryption_version` above the version that wrapped this key: lower it again. The server goes on by itself. Then [wrap the keys again](encrypting-stored-data.md#a-new-version-of-the-key) before you raise it.
- **The key's row is damaged.** Only the row from a backup ends it: [put it back](#put-the-row-back-from-a-backup). The command made the key, so the backup from before the step does not have it. Each backup made after the step does.
- **A row of `budget_meta` is damaged.** The key opens, and one of the three sealed keys does not. Put the rows `value_key`, `span_key` and `user_key` of `budget_meta` back from a backup made after the step, and restart the server: it reads them when it starts, and on Postgres also when it takes the lead.

When not only the wrapped key is damaged but the whole row is gone, no server starts on the store any more: the start is refused with `the data key its HMAC keys are sealed under is gone`. On Postgres no node takes the lead. Then do not stop the server that still runs before the row is back.

### Put the row back from a backup

**On Postgres, first try [`attenuo store restore-keys`](../reference/cli.md#store-restore-keys)** if the keys were ever [wrapped again](encrypting-stored-data.md#a-new-version-of-the-key). It needs no backup: it puts back what a rewrap replaced. It cannot bring back a row that is gone, and it needs every server stopped. A server that still works while the row of its run-limit keys is damaged does not start again until that row is right, so have the backup at hand before you stop it. The steps with a backup below need no stop.

A key never changes after it was made. So any backup of the database that was made after the key has the right one, however old it is. A backup from before a rewrap has it wrapped with an older version of your key: with Vault, `min_decryption_version` must be low enough for it. Put the row back, and then wrap the keys again. You need only this row, not the whole backup, and the server can keep running.

`KEY_ID` stands for the id of the key. Take a new backup of the database as it is now before you write.

**On SQLite**, with the `sqlite3` tool, as the account the server runs as:

1. Look for the id in the backup (`sqlite3 /backups/attenuo.sqlite`). If it is not there, the backup is older than the key. Take a later one.

   ```sql
   SELECT dek_id, purpose, created_at FROM encryption_keys ORDER BY created_at;
   ```

2. Open the server's database (`sqlite3 /var/lib/attenuo/audit.sqlite`). Copy the wrapped key and its commitment, and nothing else: the row's state may have changed since. It has to change one row (`SELECT changes();` says how many).

   ```sql
   ATTACH '/backups/attenuo.sqlite' AS backup;
   UPDATE encryption_keys
     SET (kek_backend, kek_ref, kek_version, wrapped, commitment) =
         (SELECT b.kek_backend, b.kek_ref, b.kek_version, b.wrapped, b.commitment
            FROM backup.encryption_keys b
           WHERE b.tenant = encryption_keys.tenant AND b.dek_id = encryption_keys.dek_id)
   WHERE dek_id = 'KEY_ID'
     AND EXISTS (SELECT 1 FROM backup.encryption_keys b
                  WHERE b.tenant = encryption_keys.tenant AND b.dek_id = encryption_keys.dek_id);
   ```

3. If the whole row is gone, this puts it back instead:

   ```sql
   ATTACH '/backups/attenuo.sqlite' AS backup;
   INSERT INTO encryption_keys
     SELECT * FROM backup.encryption_keys WHERE dek_id = 'KEY_ID';
   ```

**On Postgres**, with `psql`, as the owner of the schema (`attenuo_migrate`). `attenuo` in `attenuo.encryption_keys` is the name of the schema.

Row-level security holds the owner of this table too. So each transaction has to begin with `SET LOCAL attenuo.tenant = 'default'`. **Without that line a `SELECT` shows 0 rows and an `UPDATE` changes 0 rows, whatever is in the table, and neither is an error.** So 0 rows without it mean nothing. They do not say that the backup is too old.

1. Restore the backup into another database, and look for the id there. If it is not there, the backup is older than the key. Take a later one.

   ```sql
   BEGIN;
   SET LOCAL attenuo.tenant = 'default';
   SELECT dek_id, purpose, created_at FROM attenuo.encryption_keys ORDER BY created_at;
   COMMIT;
   ```

2. In the same restored database, print the row as one line of JSON (`psql -At` prints nothing around it). It holds the wrapped key, not the key itself.

   ```sql
   BEGIN;
   SET LOCAL attenuo.tenant = 'default';
   SELECT row_to_json(k) FROM attenuo.encryption_keys k WHERE dek_id = 'KEY_ID';
   COMMIT;
   ```

3. In the server's database, put that line in place of `ROW_JSON`. This copies the wrapped key and its commitment, and nothing else: the row's state may have changed since. `psql` has to say `UPDATE 1`.

   ```sql
   BEGIN;
   SET LOCAL attenuo.tenant = 'default';
   UPDATE attenuo.encryption_keys k
     SET (kek_backend, kek_ref, kek_version, wrapped, commitment) =
         (b.kek_backend, b.kek_ref, b.kek_version, b.wrapped, b.commitment)
     FROM json_populate_record(NULL::attenuo.encryption_keys, $row$ROW_JSON$row$) b
     WHERE k.tenant = b.tenant AND k.dek_id = b.dek_id;
   COMMIT;
   ```

4. If the whole row is gone, this puts it back instead. `psql` has to say `INSERT 0 1`.

   ```sql
   BEGIN;
   SET LOCAL attenuo.tenant = 'default';
   INSERT INTO attenuo.encryption_keys
     SELECT * FROM json_populate_record(NULL::attenuo.encryption_keys, $row$ROW_JSON$row$);
   COMMIT;
   ```

**Then wait a minute.** attenuo asks for a refused key again after 60 seconds, without a restart (but for a signer that is latched, see above). Then the entries are readable, and searches and run limits work.

Nobody can use this to give you a false key: a key that is not the one the audit log names is refused.

If no backup has the key, what was sealed under it is lost, and only that. For [the key of the run limits](#when-it-is-the-key-of-the-run-limits) it means that calls with run limits stay refused on this store. Then find out what damaged the row: a disk that lost one row may have lost more. `attenuo audit verify` checks the log.

## How much time you have

The keys in memory do not live long, and nothing can write them out.

| Case | Calls are denied |
| --- | --- |
| The key was withdrawn, or its file is gone | Within about `cache_seconds` (300 by default) |
| The key service does not answer | `max_unavailable_seconds` (900 by default) after its last good answer |

You cannot make this time longer on a running server. A change to `[encryption]` needs a restart, and a restart drops the keys. If 15 minutes are too short for your on-call team, set `max_unavailable_seconds` higher **before** the day, up to 3600. It does not help for a file that is gone.

If calls still work, use the time: revoke by user if you have to, and decide the approvals that wait. Both need the key.

## What still works

- Revocation by lease, by chain and by session, with an admin or operator token.
- `attenuo audit export` without `--tool` and `--open`, and `attenuo audit verify`.
- The lease tree, without the sealed values.

Everything else is in [the table of the guide](encrypting-stored-data.md#what-works-and-what-does-not). Agents are denied, so the damage does not grow while you look for the key.

## Bring the key back

### A key file

1. Get your copy, or the file from another node or from a backup of the host.
2. Put it in the same file system under another name, and set owner and mode. Then rename it into place:

   ```sh
   install -m 0600 -o attenuo -g attenuo /secure/kek.b64 /etc/attenuo/kek/kek.b64.new
   mv /etc/attenuo/kek/kek.b64.new /etc/attenuo/kek/kek.b64
   ```

3. On Postgres, do it on every node.

### A Vault key

| What happened | What to do |
| --- | --- |
| The policy changed | Put it back ([the policy](encrypting-stored-data.md#a-key-in-vault-transit)). |
| `min_decryption_version` was raised | Lower it: `vault write transit/keys/attenuo-kek/config min_decryption_version=1`. |
| The key was deleted, or old versions were trimmed | Vault cannot undo this. Restore Vault from a snapshot that still has the key. If you must not roll back the main Vault, restore it as a separate one, point `[encryption.vault] address` at it and restart. |
| The Transit mount was disabled | As a deleted key. |

A new address in the config needs a restart. Restart only after you have checked that the restored key works: a dry run of `attenuo store enable-encryption` does not test this on a store that is encrypted already. Test with Vault's own tools that the key exists and has all its versions (`vault read transit/keys/attenuo-kek`).

### Vault says version is too new

The server's log has `version is too new`, and `result` is `bad_response`. The rows of the store name a version of the Vault key that Vault does not have. The number is in the row: `kek_version`.

- **It ends within a minute or so.** A node of Vault had not seen a rotation yet. Do nothing.
- **It stays.** Then one of two things happened. Compare `latest_version` in `vault read transit/keys/attenuo-kek` with the highest `kek_version` in `encryption_keys`: it is lower.

  On SQLite:

  ```sql
  SELECT max(kek_version) FROM encryption_keys;
  ```

  On Postgres, as the owner of the schema. Without the `SET LOCAL` line the answer is empty, and that means nothing ([why](#put-the-row-back-from-a-backup)).

  ```sql
  BEGIN;
  SET LOCAL attenuo.tenant = 'default';
  SELECT max(kek_version) FROM attenuo.encryption_keys;
  COMMIT;
  ```

  On Postgres the server's login can write a row with any number. If the highest one is far above the others, look at each row's number, and compare the highest of the rest. [`attenuo store restore-keys --dry-run`](../reference/cli.md#store-restore-keys) says what such a row is and whether it can be put back (`put_back`, `lost` or `not_keys`), but it needs every server stopped: read [the first rules](#first-what-not-to-do) before you stop the one that still works.

| What happened | What to do |
| --- | --- |
| Somebody deleted the key and made a new one under its name. The new one starts at version 1. | It opens nothing. As a deleted key, in the table above. |
| Vault was restored from a snapshot made before a rotation. | Restore it from a snapshot made after the rotation. The keys that were wrapped before the rotation still open. |

`GET /readyz` says `error` here and not `wrong_key`, and the record is `encryption.key_unreachable`, because attenuo cannot tell this from a node that is behind. It makes and seals nothing with the other key.

**Do not rotate the key to make the message go away.** The version you get has the right number and the wrong key.

### Check that it is back

1. Wait about a minute. No restart is needed when the config did not change.
2. `GET /readyz` answers 200 with `"encryption": "ok"`.
3. After about another minute the audit log has `encryption.key_restored`. If the server was restarted during the outage, the record is there only when that new process saw the outage too.
4. Run `attenuo audit verify`. New checkpoints cover the entries from the outage.

If it says `"encryption": "wrong_key"`, the key you put back is another one. A running server denies calls and keeps asking; put the right key in place and it goes on without a restart. On Postgres a node with the wrong key does not take the lead.

If the server refuses to start and says that the key "is not the one this store's keys were wrapped with", you have the wrong key. Look for the right one. Nothing was changed.

The entries that were written during the outage keep their clear fields only. The user and the tool of those denied calls are not filled in later.

## When it cannot be brought back

Accept this only when every place above has been searched. Then decide with the owner of the data.

**Lost for good:**

- The content of all sealed audit records: users, agents, tools, servers, the digests of the arguments.
- The sealed values of runs, approvals and console sessions.
- The same content in every backup, archive and export made since the step, and in the copy of a SIEM sink with `content = "sealed"`.

**Still there:**

- Every audit record from before the step, in the clear.
- The clear fields of each sealed record, the chain and the signed checkpoints.
- What left attenuo in the clear: the records at the receiver of a SIEM sink with `content = "opened"` (the default) or `"both"`, opened copies of the log, notices, traces, server logs. They can help to rebuild what happened.

**The store cannot be used any more.** No other key fits it and it cannot be decrypted. You go on with a new one.

### Save the evidence

Do this while the old server runs. On Postgres this is the last chance, since no node leads after a restart.

1. Revoke what must not go on, by chain or lease.
2. Save the public keys of the audit log: `curl -fsS $ATTENUO/.well-known/attenuo-audit-keys.json > old-audit-keys.json`. Note their `kid`s somewhere the server cannot change them.
3. Export the log: `attenuo audit export --out old-audit.jsonl`.
4. Verify the export: `attenuo audit verify --file old-audit.jsonl --jwks old-audit-keys.json --allow-unsigned-tail`. The flag is needed because the last entries have no signed checkpoint: the server does not sign what it could not open. The command names how many.
5. Keep the export, the public keys, the checkpoints of your `[audit.sink]`, the archives and the last database backup, for as long as your rules ask.

### Start with a new store

1. Stop every server.
2. **Keep the old database.** Rename the SQLite file, with its `-wal` file if there is one. On Postgres leave the old schema as it is.
3. Make a new key. This time store the copy first ([Make the key](encrypting-stored-data.md#make-the-key)). Use a new name for a Vault key, so that nobody mixes up the two.
4. Give `[audit.sink]` a new place **before the first start**: another `prefix`, or another file. The numbers of the new log start at 1, and the old checkpoints would contradict it. Give each `[[audit.export]]` sink another `name`: the receiver tells the two logs apart by it (`stream.sink`).
5. Make a new, empty store. On SQLite, set `[audit] sqlite_path` to a new file, start this build once without `[encryption]` and with no traffic, and stop it. On Postgres, make a new database with `roles.sql` and `attenuo store migrate`, as for [a new setup](high-availability.md#set-it-up-step-by-step).
6. Encrypt the new store ([Turn it on](encrypting-stored-data.md#turn-it-on)) before you let traffic in.
7. **Replace the issuer key, or wait.** The new store does not know which credentials the old one used up, nor what was spent. Do what [Backup and restore](backup-restore.md#when-the-server-does-not-end-the-old-access) says for a restore of an older backup: wait until all old tokens and logins have expired, or put in a new issuer key.
8. Start one server, then the others. Let traffic in.

What your users see: every old token is refused (`lease_unknown`), so agents log in again and runs start over. Approvals that waited have to be asked for again. Run limits and per-user windows begin at zero.

Tell the owners of the SIEM that the sequence numbers start again at 1, and when. Otherwise they see two different entries for one number.

## What to tell auditors

Say it early, in writing, with these facts:

- When the key was lost, how, and when you noticed. The records `encryption.key_withdrawn` or `encryption.key_unreachable` give the time.
- From which record to which record the content cannot be read. It starts after `encryption.enable`.
- That no call was allowed without a record: while the keys could not be used, attenuo denied.

What you can still prove, from the export, the old public keys and the shipped checkpoints:

- How many records there are, in what order, and that none was changed or left out up to the last signed checkpoint.
- For each: the time, the kind, the decision, the reason, and the run and leases.
- Which records of one period are about the same user, agent, server or tool, by their tags. Not which one it was.
- That the server could open each sealed record when it signed the checkpoint over it. It does not sign what it cannot open.

What you cannot prove: who a sealed record is about, and which tool was called. The entries after the last checkpoint are in the hash chain, but no signature covers them.

## So that it does not happen

- Keep two copies of a key file, in two places, neither of them beside the database backups.
- In Vault, leave `deletion_allowed` off, take regular snapshots, and test that a snapshot restores the key.
- Write down who may touch the key, and put this page beside that note.
- Alert on `encryption.key_withdrawn` and on `attenuo_encryption_kms_failing` ([alerts](encrypting-stored-data.md#watch-it)).
- Practise it on a test system: take the key away, watch the denials, put it back.
