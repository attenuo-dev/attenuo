# Backup and restore

This page says what state an attenuo server keeps, how to back it up while it runs, how to restore it, how to check a restore, and what a restore of an older backup gives back to an attacker. Read the last part before you need it.

`scripts/backup-restore-smoke.sh` runs every step on this page against a real server and checks the results. The integration test `crates/attenuo-cli/tests/audit_backup.rs` covers the same path in `cargo test`.

The smoke test also sends SIGKILL to its own server after revoking a lease
and restarts it on the same SQLite files. It checks that the old audit head
still has the same hash at its sequence number, a revoked lease stays
revoked, a live lease works and the chain grows. This covers loss of the
server process. A power failure can also lose writes held in the OS cache.

`attenuo audit backup` is new in 0.3.0. With 0.2.1 or older, use [stop and copy](#stop-and-copy) or SQLite's own backup.

## What to back up

| What | Where | Notes |
|---|---|---|
| The database | `[audit] sqlite_path`, with `-wal` and `-shm` next to it | One SQLite file holds the audit log, its checkpoints and prune anchors, the lease registry (leases, chain bindings, subjects, sessions, resources, token bindings), run labels, approvals, run-limit counters and charges, per-user windows, the single-use credential markers, the notice outbox and the DPoP restart marker. It also holds three HMAC keys, in the table `budget_meta`: `value_key` (run-limit `calls_per` values), `span_key` (run-span fingerprints) and `user_key` (per-user window digests); a backup carries them, and a server with another file cannot read those digests. With `[[audit.export]]` (not in 0.2.1) it holds the export cursors, one row per sink in `audit_export_cursors`, and in each row the sink's blind key, the HMAC key of the `blinded_entry_hash` an `omit_arguments` sink sends ([after a restore](#audit-export-after-a-restore)). It holds no token, no agent, operator or admin secret, and no upstream credential: the single-use markers are identifiers with an expiry, and leases are registry rows, not tokens. Back it up with `attenuo audit backup` or by stop and copy. Never copy the three files of a running server one by one. The `.lock` file is not state. |
| The issuer key (a file) | `[issuer] private_key_pem_path`, and every file in `previous_key_paths` and `previous_audit_key_paths` | The most sensitive file. It signs tokens, checkpoints and prune anchors. Without it, every token stops working and `audit verify` reports the old checkpoints invalid. With the Helm chart and no `issuerKey.existingSecret`, it is on the data volume (`/var/lib/attenuo/data/issuer.pem`), next to the database. When `private_key_pem_path` is unset, the key is new at every start and there is nothing to back up. |
| The issuer key (Vault) | `[issuer.vault]` (since 0.3.0) | With `[issuer.vault]` the private key is in Vault Transit and **is not on the host, so it is in no attenuo backup**. What you keep instead is in [With the key in Vault](#with-the-key-in-vault) below. |
| The issuer key (Google Cloud KMS) | `[issuer.gcp_kms]` (in no release yet) | The private key is at Google, in no attenuo backup, and cannot be exported from there. Keep the public file of every version that has signed ([set-up](deploying.md#set-up-the-key), step 4): once a version is destroyed, nothing else checks the log it signed. A restored server needs the config and the service account's right to sign. |
| The encryption key (not in any release yet) | the file of `[encryption] key_path`, or the Transit key in Vault | Once `[encryption]` can be turned on: a backup of an encrypted store opens only with the key of that time, and `attenuo audit backup` does not copy it. Keep it apart from the database backups, and for as long as you keep them ([Encrypting stored data](encrypting-stored-data.md)). |
| The issuer key (an HSM) | `[issuer.pkcs11]` (in no release yet) | The private key is in the HSM, not on the host, so it is in no attenuo backup. See [With the key in an HSM](#with-the-key-in-an-hsm) below. |
| The config | the file passed with `--config`, plus every `ATTENUO__...` override | It holds the agent and operator secret hashes and, unless you use the environment, the admin token. Keep the secrets it names in your secret store, not in the backup: `ATTENUO_ADMIN_TOKEN`, `ATTENUO_LEASE_NOTIFY_SECRET`, `ATTENUO_APPROVAL_NOTIFY_SECRET`, `ATTENUO_AUDIT_SINK_TOKEN`; the upstream credentials of `[upstreams.credential]` (the variables of `secret_env` and the files of `secret_path`); the S3 sink's keys (`access_key_id`, `secret_access_key`, `session_token` or `AWS_*`); and with `[issuer.vault]`, where the Vault token comes from (`token_env` or the agent behind `token_path`), and with `[issuer.pkcs11]`, the PIN in `pin_path`. |
| Policy files | `[policy] policies_path`, `catalog_path`, `schema_path` | Usually in version control already. |
| TLS files | `[server.tls]` `cert_pem_path` and `key_pem_path`; the `ca_pem_path`, `tls_client_ca_pem_path` and CRL files of agents, PEPs, upstreams, IdPs and the sink | Back up the private key like the issuer key. |
| State files | `tls_client_spiffe_bundle_state_path` (since 0.3.0) | The last SPIFFE bundle fetched. After a restore, prefer a fresh bootstrap bundle from SPIRE over an old state file: an old one may still trust a root SPIRE has removed. |
| Audit archives | `[audit.retention] archive_dir`, and the files `attenuo audit prune --archive` wrote | After a prune these are the only copy of the pruned entries. Copy them off the host. They are not in the database backup. |
| Shipped checkpoints | wherever `[audit.sink]` sends them | Not state to restore. They are the reference a restore is checked against, so keep them where the server's host cannot write. |

**Keys of the audit log.** Save [`/.well-known/attenuo-audit-keys.json`](../reference/http-api.md#keys-of-the-audit-log) with every export and every archive, and note its `kid`s where the server cannot change them. It has every public key that verifies the log, also the keys of `previous_audit_key_paths`, which the JWKS does not have. The document is in no release yet: a 0.6.0 server has its keys in `/.well-known/jwks.json`.

```sh
curl -fsS https://attenuo.example.com/.well-known/attenuo-audit-keys.json > audit-keys.json
```

Protect database backups like the database. A backup holds user subjects, the arguments of calls that asked for an approval, the run-limit HMAC keys and the whole lease registry. Anyone who can put an old backup in place can change what is in it first, so the [mark of a backup](#the-mark-of-a-backup) does not stop them from bringing back revoked leases. `attenuo audit backup` writes the copy with mode `0600`.

### With the key in Vault

With `[issuer.vault]` ([Holding the signing key outside the host](deploying.md#holding-the-signing-key-outside-the-host)) the signing key never reaches the host, so `attenuo audit backup` and stop and copy hold no key. A restored database is only useful if the keys that signed it still verify. Keep:

- **The Transit key and every version of it** that signed a token, a checkpoint or a prune anchor you keep. They live in Vault, and backing them up is a job for whoever runs Vault (Vault's own storage backup or snapshots). attenuo cannot do it for you, and Transit keys are not exportable by default.
- **The public key of each version**, as a PEM file made from a session you trust ([Moving from a key file](deploying.md#moving-from-a-key-file), step 3, shows the command), and a saved copy of `/.well-known/attenuo-audit-keys.json`. These let you verify old checkpoints offline, and let a server trust a version Vault no longer lists (in `previous_key_paths`, or `previous_audit_key_paths` once its tokens have expired).
- **`expected_kids`**, with the rest of `[issuer.vault]` in the config backup: `address`, `key`, `key_version`, `ca_pem_path` and the CA file it names.
- **How attenuo gets its Vault token**: the Vault Agent configuration and its auth method (the Kubernetes or AppRole role), or where `token_env` comes from, and the Vault policy that allows `read` on the key and `update` on `transit/sign/<key>`. Not the token itself: it is short-lived and the agent renews it.

On a restore, every key version that signed a checkpoint or anchor the restored file holds must be among the verifying keys: pinned in `expected_kids` while Vault still lists the version, or its public file in `previous_key_paths` or `previous_audit_key_paths` once Vault does not. Otherwise the server refuses to start, names the `kid`, and says which of the two to do. This matters most for an older backup taken before a rotation in Vault: its checkpoints may be signed by a version you have since retired ([Rotating a Vault key](deploying.md#rotating-a-vault-key), step 6, says to keep that version's public file first). With a key file the start asks only for the key of the newest checkpoint of the restored file ([config](../reference/config.md#a-start-with-another-signing-key)): put the key that signed it back, or list its file in `previous_audit_key_paths`. The check with Vault has been tested against a fake Vault in `cargo test`, not against a real Vault, and `scripts/backup-restore-smoke.sh` uses a key file.

### With the key in an HSM

With `[issuer.pkcs11]` ([Holding the signing key in an HSM](deploying.md#holding-the-signing-key-in-an-hsm)) the private key is in the HSM and in no attenuo backup. If the HSM is lost and there is no copy of the key in another one, the key is gone: agents log in again with a new key, and old checkpoints still verify with the old public key. Keep:

- **The key**, by the vendor's own means (a cluster, or a backup token that only another HSM reads). attenuo refuses a key that can be read out, so there is no file to copy. After a restore the key needs the same `CKA_LABEL` and `CKA_ID`, and the token the same label, or change them in the config. SoftHSM keeps its keys in the directory `directories.tokendir` of its configuration names; whoever has that directory and the PIN has the keys.
- **The public key** as a PEM file, for the key that signs now too ([Set up the HSM](deploying.md#set-up-the-hsm), step 2, makes it), and a saved copy of `/.well-known/attenuo-audit-keys.json`.
- **`[issuer.pkcs11]`** with its `expected_kids` and `module_sha256`, the vendor's package the module came from, and the module's own configuration.
- **The PIN**, and the security officer's PIN, in your secret store. Not in the backup.

On a restore, every key that signed a checkpoint or anchor the restored file holds must be among the verifying keys: the HSM's key, or a public file in `previous_key_paths` or `previous_audit_key_paths`. Otherwise the server refuses to start and names the `kid`. `cargo test` checks that refusal with SoftHSM; no restore from an HSM's own backup has been tried.

## Taking a backup

### While the server runs: `attenuo audit backup`

```sh
attenuo audit backup --db /var/lib/attenuo/attenuo.sqlite --out /backups/attenuo-$(date -u +%F).sqlite
```

Run it on the server's host, as the user the server runs as (the database is mode `0600`). It needs no token and talks to no server. Use the same attenuo version as the server: it refuses a file at another schema version.

What it does ([CLI reference](../reference/cli.md#audit-backup---db-path---out-path)):

- It opens the file as a reader. In WAL mode a reader does not block the server, so calls go on during the backup.
- In one read transaction it reads the schema version, the entry count and the chain head, and copies every page with SQLite's online backup API. The copy is one consistent snapshot, whatever the server commits meanwhile. Nothing else runs in that transaction.
- It switches the copy out of WAL mode, so the backup is one file. The server switches it back when it opens it.
- It checks the copy: `PRAGMA integrity_check`, and the schema version, entry count and chain head equal those of the snapshot. It walks each hash chain of the copy, and checks without keys that every stored checkpoint and anchor fits the entries (seq at or below the head, `head_hash` equal to the entry hash at that seq, the anchor rules after a prune), and that every run's span count equals the rows of its span index. A copy whose only problem is a span count is usable (exit status 2 all the same): a server that opens it recounts the counts from the copy's span index. Then it flushes the file and puts it at `--out`, never over an existing file, and never on one of the database's own files (`-wal`, `-shm`, `-journal`, `.lock`).
- It marks the copy as a backup (not in any release yet), so that a server started on it later knows that it is a restored one ([The mark of a backup](#the-mark-of-a-backup)). This is the one row in which the copy differs from the snapshot. The database itself is not marked.
- It prints the size, the SHA-256 of the file, the entry count and head, the newest signed checkpoint, and whether the hash chain verifies and the checkpoints fit. In a store with tenancy on it also prints how many other chains there are (the platform's and the tenants') and whether each verifies, and names each one that does not. Their heads are not printed. Keep that output with the backup. The head and the newest checkpoint are what you compare after a restore.

Exit status 0 means the copy is written, each of its chains verifies, and its checkpoints and anchors fit its entries. It does not mean the copy is known good: **the signatures of the checkpoints and anchors are not checked**, because the backup has no keys. Run `attenuo audit verify` against the server next to each backup, and keep its output with the backup's. 2 means refused (nothing written), or a chain or a checkpoint does not fit (the copy is kept as evidence; do not restore it as a good state). 1 is any other error; when it comes after the copy was put at `--out`, the message says so and the complete copy stays there.

A backup that is killed part way (Ctrl-C, a timeout, a full disk) leaves a partial file `.<name>.partial-<pid>` next to `--out`, and nothing at `--out`. The next backup to the same name removes it on Linux once that process is gone; elsewhere remove it yourself.

Cost: it reads the file twice (the copy and the check) and needs free space for one more copy. While it copies the pages, the server cannot checkpoint its WAL past the snapshot, so the `-wal` file grows for that long. If the WAL reaches the writer's backstop (128 MiB) meanwhile, audit appends wait for the copy to end, up to 5 seconds each. On a shared test machine a 240 MiB database took 4.4 seconds with the server idle and 5.6 seconds under load, and a 484 MiB one 8.1 seconds idle ([Capacity](capacity.md#backup-time)). Run it when traffic is low.

**Kubernetes.** The release image has the `attenuo` CLI, and the data volume is the only writable place in the pod:

```sh
kubectl -n attenuo exec deploy/attenuo -- \
  attenuo audit backup --db /var/lib/attenuo/data/attenuo.sqlite \
  --out /var/lib/attenuo/data/backup.sqlite
kubectl -n attenuo cp attenuo/<pod>:/var/lib/attenuo/data/backup.sqlite ./attenuo-backup.sqlite
kubectl -n attenuo exec deploy/attenuo -- rm /var/lib/attenuo/data/backup.sqlite
```

The volume needs free space for the copy. `kubectl cp` needs `tar` in the image; the release image is Debian slim and has it. These Kubernetes commands were not run in a cluster for this page.

### Stop and copy

This works with every version, 0.2.1 included.

1. Stop the server and wait until it has exited. It holds `<sqlite_path>.lock` while it runs.
2. Copy `attenuo.sqlite`, and `attenuo.sqlite-wal` if it is there and not empty, together. After a clean `SIGTERM` the server has emptied the WAL, so the main file alone is the whole state.
3. Start the server again.

Such a copy has no [mark](#the-mark-of-a-backup). Set one when you restore it.

### Other ways

None of these copies has a [mark](#the-mark-of-a-backup). Set one when you restore it.

- **`sqlite3 attenuo.sqlite ".backup '/backups/x.sqlite'"`** uses the same online backup API as `attenuo audit backup`, without the checks after the copy. The `sqlite3` tool is not in the release image. Not tested for this page.
- **A volume snapshot** (a CSI `VolumeSnapshot`, LVM, ZFS) is safe only when it captures the database, its `-wal` and its `-shm` in one atomic snapshot. SQLite then sees it as a power cut: with `durability = "normal"` the last few commits may be missing, and the log that remains is a clean prefix. Not tested for this page.
- **A plain `cp` of a running server's files is not a backup.** The newest commits are in the `-wal` file, and files copied at different moments can be torn.

### When

- Before every upgrade ([Upgrading](upgrading.md)), before `audit compact`, and before a prune if you want to be able to undo it.
- On a schedule. How often is a trade-off: an older backup brings back more of the past (next section). Ship checkpoints off the host (`[audit.sink]`) in any case. They tell you, after a restore, exactly what was lost.

## Restoring

1. **Stop the server** and wait until it has exited. In Kubernetes: `kubectl -n attenuo scale deploy/attenuo --replicas=0`, and wait for the pod to go.
2. **Move the current files aside, and keep the old server from coming back.** Move `attenuo.sqlite`, `-wal` and `-shm` to a directory that no config names. Do not delete them: they are evidence of what happened after the backup. Stop the old server for good before the new one starts: `systemctl disable --now`, or scale its Deployment to 0 and keep it there, and make sure no other host or pod mounts the old volume. An old server that restarts on the old files would serve the newer state next to the restored one.
3. **Put the backup in place** at `sqlite_path`, owned by the server's user, mode `0600`. Make sure no `-wal` or `-shm` file is left next to it. SQLite applies a `-wal` it finds on top of the file: in a test with SQLite, a stale WAL left next to a restored file was replayed onto it, so the "restored" file held the newer state, not the backup.
4. **Check the mark** (not in any release yet). A file that `attenuo audit backup` made is marked, and there is nothing to do, unless somebody ran `--keep-access` on it. For that file and for any other copy, run this before the first start:

   ```sh
   attenuo audit restore-mark --db /var/lib/attenuo/attenuo.sqlite --end-access
   ```

   Run it as the server's user: it makes the lock file next to the database, and the server cannot open one that belongs to somebody else. The server then revokes every lease in the file at its start, so every agent logs in again. Why, and when not to, is in [The mark of a backup](#the-mark-of-a-backup).
5. **Restore the issuer key** if it was lost, and every key in `previous_key_paths` and `previous_audit_key_paths`. The server logs `issuer public key ... kid=...` at start; check that the `kid` is the one from before. A new key means old tokens fail and old checkpoints do not verify, and on SQLite the server does not start with it until the config names the old key ([config](../reference/config.md#a-start-with-another-signing-key)). With `[issuer.vault]` there is no key file to restore: check that the start logs the same Vault key and signing version, and that every `kid` the restored log's checkpoints name is among the verifying keys ([With the key in Vault](#with-the-key-in-vault)); the server refuses to start otherwise. With `[issuer.pkcs11]` the same holds, with the HSM's key and its label in the log ([With the key in an HSM](#with-the-key-in-an-hsm)).
6. **Check the clock** of the restore host (NTP synchronised, the same time as your other hosts). A clock behind the time the backup was taken puts the file's DPoP restart marker far ahead of it: the server then logs `the DPoP liveness marker in this database is far ahead of the clock` and refuses every DPoP proof (`invalid_dpop_proof`) until the clock passes the marker. Fix the clock and restart; delete the marker as that log line says only when the clock is right.
7. **Start the same attenuo version**, or a newer one. A newer one migrates the file. An older one refuses a file a newer one wrote ([Upgrading](upgrading.md#downgrade)).
8. **Expect `/readyz` to answer 503 for up to about 20 seconds** when the backup is recent. The file holds the DPoP restart marker of the server that wrote it, and the server holds back until that has passed (the log says `a server used this database moments ago`). In the smoke script this took 18 seconds.
9. **A backup of a latched file restores latched.** The single-writer latch marker ([ADR-0038](../decisions/0038-single-writer-latch.md)) is a row in the file, so `attenuo audit backup` and stop and copy carry it, and a server started on the restored file starts latched (`/readyz` 503, `checks.audit_single_writer` `"latched"`). Follow [When another process writes to the audit log](deploying.md#when-another-process-writes-to-the-audit-log), or restore a backup taken before the latch. A test checks that a backup of a latched file opens latched.

### The mark of a backup

A restored file cannot say what happened after the backup was taken. A lease that was revoked since is live in it. So `attenuo audit backup` marks the copy, and the first server that starts on a marked file, before it answers any request:

- revokes every lease in the file, of every tenant, whether it had been revoked after the backup or not. Every token from before is refused with `lease_revoked`, and agents log in again;
- ends every console session and every console sign-in in progress, and marks every console group [`incomplete`](console-scim.md#incomplete-groups);
- deletes every sign-in of a user at a tool (`user_connections`, which no server stores yet), of every tenant, with the token in it. The users sign in at their tools again. This needs no encryption key, since nothing is opened. **attenuo does not ask the tools to end these logins**: without the key it cannot read the tokens, and nobody knows whether they are the current ones. A user or an administrator of the tool can end them there;
- logs a warning (`this database is a restored backup`) with the time of the backup and what it ended;
- writes one record into the audit log (a second one if the server stops at that very moment): kind `admin`, tool `admin.store.restored`, subject `urn:attenuo:restore`, reason `restored_access_ended`. With tenancy on it is in the platform chain. The record holds a digest of its details, as every admin record does. The time of the backup and the numbers of leases, console sessions and users' sign-ins are in the server's log only, so keep that. When the audit log cannot take the record, as in a latched file, the server starts all the same, and a later start writes it;
- removes the mark. The next start is a normal one.

A start that fails after this, for example because its port is in use, has ended the access already. That is right for a restore. If you wanted to keep the access, put the backup in place again and use `--keep-access` first. A start that the server refuses for its [signing key](../reference/config.md#a-start-with-another-signing-key) has ended nothing: that check comes first.

`attenuo audit restore-mark --db <file>` ([CLI reference](../reference/cli.md#audit-restore-mark---db-path)) shows the mark, with every server stopped, and changes it:

- **`--end-access`** marks a file that has no mark: stop and copy, a volume snapshot, a copy made by another tool or by attenuo 0.6.0 or older. It also takes back a `--keep-access`, which you need when you restore such a copy later. And it helps when a server ran on such a file already: stop it, set the mark, start it again. The leases made since are then revoked too.
- **`--keep-access`** lets the server keep the leases, the console sessions and the users' sign-ins at tools in a marked file. Use it only when nothing was written after the backup: you stopped the server, then took the backup, and that server never ran again, for example to move to another host. The next server logs `an operator kept the access in this copy`, and records it with the reason `restored_access_kept`. If you are not sure, leave the mark: a new login costs an agent little.

The mark is a row in the file. It helps you not to bring old access back by mistake. It does not protect against somebody who can write the file.

A leases notice (`[leases.notify]`) is not sent for these revocations. A PEP learns of them when it next asks. The leases show no reason (`revoke_reason` is empty).

An [import into Postgres](migrate-sqlite-to-postgres.md) ends no access, so it refuses a marked file (`restored`). Start a SQLite server on the file once, stop it, and import the file after that. If nothing was written after the backup, `--keep-access` lets the import copy its leases as they are, and the report says so. A dry run takes a file that `audit backup` marked, so that you can rehearse with a backup. No import, and no dry run, takes a file you marked with `--end-access` before a server has started on it, or one where a server ended the access and could not record that yet. [An import as a tenant](importing-a-tenant.md) takes no file with live leases at all.

## Checking a restore

1. `attenuo audit verify` must exit 0. It walks the hash chain and checks every stored checkpoint with the server's keys.
2. The log must hold the backup's head. `attenuo audit show <head seq>` must show the `entry_hash` that `audit backup` printed. The record of the restore normally comes right after it, or, with tenancy on, in the platform chain.
3. Compare with the checkpoints you shipped off the host. Export the log and verify the export against them, with keys of the audit log that you saved yourself:

   ```sh
   attenuo audit export --out restored.jsonl
   attenuo audit verify --file restored.jsonl --jwks audit-keys.json --allow-unsigned-tail \
     --checkpoints shipped.jsonl
   ```

   This shows the rewind. The old server shipped checkpoints for entries the backup does not have. Once the restored server signs a checkpoint at one of those seqs, the check fails with `MISMATCH: RE-SIGNED after shipping` and exits 2, and it will keep failing. Until then it prints a note that shipped checkpoints are newer than the export; with `--expect-head` they fail the check at once. That is the design working: shipped checkpoints make a rewind visible. Do not wait for the sink to show it by itself: the restored server usually sends nothing new at its start ([after a restore of an older copy](../concepts/audit-log.md#shipping-checkpoints-off-the-host)).

4. Record the restore: the time, the backup's head seq and hash, and the last seq the old server shipped. Then split the shipped file at the backup's head. Keep the part after it as the record of what was lost, and verify from now on against the part up to the head plus what the restored server ships:

   ```sh
   jq -c --argjson n <backup head seq> 'select(.checkpoint.seq <= $n)' shipped.jsonl > shipped-baseline.jsonl
   cat shipped-after-restore.jsonl >> shipped-baseline.jsonl
   attenuo audit verify --file restored.jsonl --jwks audit-keys.json --allow-unsigned-tail \
     --checkpoints shipped-baseline.jsonl
   ```

   Point `[audit.sink]` at a new file or prefix for the restored server, so the two histories do not mix. This filter keeps checkpoint lines only. If the old server pruned after the backup, also keep only the anchor lines whose `through_seq` is at or below the head. The smoke script runs both checks.

## Audit export after a restore

With `[[audit.export]]` ([Audit export to a SIEM](audit-to-siem.md)), the cursors are in the database, so a restore brings back each sink's cursor as it was at the backup, with the log. What follows was checked by the test `a_restored_backup_brings_back_the_cursor_and_the_blind_key_of_its_time` (`crates/attenuo-audit/tests/export_cursors.rs`) and by reading the exporter (`crates/attenuo-server/src/audit_export/mod.rs`); it has not been run against a real SIEM.

- **Sent again.** Every record after the backup's cursor up to the backup's head is sent again. The receiver normally has them already (the old server sent them after the backup was taken), with the same `seq` and the same `entry_hash` (or `blinded_entry_hash`), and drops them as duplicates. A batch that was in flight at the backup (`inflight_through`) is among them.
- **Seqs reused with other contents.** Records the server writes after the restore take the seqs after the backup's head, which the receiver already holds from the lost history with other hashes. The sink does not notice: the restored log continues from its own cursor, so it does not halt. The receiver sees a known `seq` with another hash, as the [SIEM guide](audit-to-siem.md#restoring-a-backup) says; treat those alarms as the record of what the restore took away.
- **The blind key travels with the backup.** Each sink's blind key is in its cursor row, so the restored server blinds with the same key, and the receiver's stored blinded hashes still compare. It also means anyone with the backup can recompute the blinded hashes and test guesses at the omitted arguments: protect database backups like the database. A sink under a new name gets a new key.
- **Pruning is held back by the restored cursor.** The `export_behind` prune guard reads the cursors in the file. After a restore, a prune is refused (409 `export_behind`) through any seq the restored cursor has not delivered, even if the lost history had delivered it, until the sink sends those records again (or its `max_lag_records` lets the prune drop them). With a receiver that is up, this clears as soon as the records above are sent again.
- **A sink added after the backup** has no row in it: the restored server creates one at start, at the beginning of the retained log or at the head, as its `start` says.

## What a restore of an older backup means

A restore puts the whole database back to the moment of the backup. Everything below follows from that. The table is for a file with a [mark](#the-mark-of-a-backup), whose leases the server revoked at its start. Without one, or after `--keep-access`, the rows that say "revoked" do not hold: what was revoked is live again, and what a run spent can be spent again.

| State | After the restore |
|---|---|
| **Revocations made after the backup** | Gone from the file. That is why the server revokes every lease in it: a token from before the backup is refused with `lease_revoked`, the one you had revoked and all others. Without the mark, a lease revoked after the backup is live again, and its token works until its own `exp`; if the lease lapsed meanwhile (`[issuer] lease_interval_seconds`, 300 by default), a renewal (`POST /token/renew`) brings it back while the token is valid. The smoke script shows both. |
| **Tokens issued after the backup** | Refused with `lease_unknown`: their leases are not in the backup. This fails closed. Agents get new tokens. |
| **Delegated token keys** (no setting turns them on yet) | A key withdrawn after the backup is trusted again, until the `verify_until` of its certificate. So withdraw the keys again ([below](#what-to-do-about-it)). A key made after the backup is not in it: this server refuses the tokens it signed, and a verifier that reads only the JWKS does so once it reads the JWKS again. Nobody can sign with it any more, because its private half was in the memory of the old server only, unless somebody copied it there. Its audit record is gone with the others. |
| **The audit log** | Ends at the backup's head. Entries after it are gone from the server. The restored server continues from the backup's head, so new entries reuse those seq numbers. The shipped checkpoints show it (above). So do your SIEM, log pipeline and trace backend: they will hold two different entries for each reused seq. Tell their owners the restore time and the backup's head, and key on the entry hash or the decision id, not the seq alone. |
| **Run-limit counters and charges** | Rolled back. No run from before the backup goes on, because its leases are revoked, so none of them spends its limit twice. A new run starts with new limits. |
| **Per-user windows** | Rolled back. A user can use again, in the current window, what they used after the backup. These are not tied to a token, so waiting for tokens to expire does not end this. |
| **Run labels** | Labels a run picked up after the backup (for example `untrusted` from a tool result) are gone, and so is the run: its leases are revoked. |
| **Approvals** | Rolled back. An approval from before the backup cannot be used: the lease it was asked for is revoked. Approvals asked for or granted after the backup are gone. |
| **Single-use credentials** | Markers written after the backup are gone. **An ID token, ID-JAG or actor token used after the backup can be used once more, until it expires, and gives a new token with a new lease.** Revoking the old leases does not help here ([below](#what-to-do-about-it)). |
| **DPoP proofs** | The proof cache is in memory and every restart forgets it. The restart fence uses the marker in the file, and an older file has an older marker, so it does not fence proofs the old server saw after the backup. Such a proof is accepted only within `[token] dpop_max_age_seconds` (300 by default) of its `iat`, so this matters only when the restore is that quick. |
| **Console sessions** | With [console sign-in](admin-console.md#console-sign-in): all ended at the start. Without the mark, a session that was ended after the backup is back, if by the times in the backup it is still alive: last used within `session_idle_minutes` (15 by default), and not older than `session_max_hours`. `POST /admin/console/sessions/revoke` with `{"all": true}` ends them. |
| **Users' sign-ins at tools** (no server stores one yet) | All deleted at the start, and each user signs in at each tool again. Without the mark, a sign-in that was ended after the backup is back, and the others have the tokens of the time of the backup. A tool that gives a new refresh token at each use refuses an older one, and can end the user's login when it sees one. |
| **Retired tenant names** | With [tenancy](turning-tenancy-on.md): a name you retired after the backup is no longer refused, and the audit records of the retirement are gone. An enabled tenant directory under that name is served, with the old tenant's data. No old lease works there. Retire the name again, and never give it to another party. |
| **Console accounts and groups** | With [SCIM](console-scim.md): a person whom the identity provider blocked after the backup may sign in again, and a member who was taken out of a group is back in it. The provider does not know. Keep the console closed and do [three steps](console-scim.md#after-a-restore-or-a-failover-that-lost-data). |
| **Notices** | Notices queued after the backup are lost. Notices queued before it and delivered after it are sent again. Receivers should drop duplicates by event id. A `lease.revoked` notice for a revocation after the backup is not sent again. |

### What to do about it

1. **Check that the leases were revoked.** The log of the first start on the restored file says `this database is a restored backup` with the number of `leases`. Later starts say nothing. If the first one does not say it, the file had no mark, or somebody ran `--keep-access` on it: stop the server, set the mark with `attenuo audit restore-mark --db <file> --end-access`, and start again.
2. **Wait for the credentials of your IdPs.** Keep the restored server away from agents (do not route traffic to it, or keep the ingress closed) until the longest lifetime of the credentials your IdPs sign and agents present has passed since the old server last served: ID tokens, ID-JAGs, actor tokens, approval ID tokens. One used after the backup can otherwise be redeemed once more. Often that is 15 minutes or less. If you had blocked somebody, block them at the IdP too.
3. **Per-user windows** stay rolled back for the rest of the current window. Nothing brings the lost counts back.
4. With SCIM, do the [three steps](console-scim.md#after-a-restore-or-a-failover-that-lost-data) before you open the console.
5. **Withdraw the delegated token keys again** if they were withdrawn after the backup, or if you cannot say: `attenuo admin key reload --withdraw-delegated-keys`, before you route traffic to the restored server. Look at the clock of the server first, and at `withdrawn` in the answer, which names the keys. The command has nothing to do where delegated keys never signed.
6. **Retire tenant names again** that you retired after the backup. A retire that answers `409 tenant_chain_unsigned` found no signature on the tenant's audit chain, as when the backup is older than the first one: [the two ways to go on](../reference/http-api.md#tenant-names).

Either way, record the restore as an incident: when, which backup, its head, and what was lost.

### When the server does not end the old access

That is so with Postgres, and with attenuo 0.6.0 or older, which does not mark a backup and does nothing at the start on a restored one. On SQLite with this version, set the mark instead ([step 1](#what-to-do-about-it)). The list also holds when you replace an issuer key for another reason. Pick one of these, strongest first:

1. **Wait out the old tokens.** Keep the restored server away from agents (do not route traffic to it, or keep the ingress closed) until the longest lifetime of any token the old server issued has passed since it last served. That is `[issuer] max_ttl_seconds`, which is `default_ttl_seconds` (900 by default) unless set: no root token lives longer, whatever its request asked for, and a child token never outlives its parent. After that, every token from before has expired, so no revoked lease, rolled-back counter, label or approval can be used. Also wait for the longest lifetime of the credentials your IdPs sign and agents present (ID tokens, ID-JAGs, actor tokens, approval ID tokens): their single-use markers rolled back too, so one used after the backup can be redeemed once more until its own `exp`. Per-user windows stay rolled back for the rest of the current window. With default settings and IdP credentials of 15 minutes or less, this is 15 minutes.
2. **Re-apply what you know.** Revoke again every lease, user or session revoked after the backup: `attenuo lease revoke <lease>` works, because those leases are in the backup (the smoke script does this). Find them in what you kept off the host: the `lease.revoked` notices (`[leases.notify]`), the server's logs (`lease revoked lease=...` at warn level), an OpenTelemetry export, or your ticket system. Anything you missed stays live until its token expires.
3. **Replace the issuer key.** Put in a new key, leave the old one out of `previous_key_paths`, put the old one's public file in `previous_audit_key_paths`, and run `attenuo admin key reload --allow-drop-current` (or restart). Every token from before stops verifying at once, and agents log in again. The old key still verifies the checkpoints it signed, so `attenuo audit verify` goes on as before. With `[issuer.vault]`, rotate the key in Vault, pin and sign with the new version, and take the old version's `kid` out of `expected_kids`; save its public file first. Do not put it in `previous_key_paths`: that makes the old tokens verify again. With `[issuer.gcp_kms]`, make a new version, sign with it (`key_version`), and leave the old one out of `verify_versions`. With `[issuer.pkcs11]` it is the same, with a new key in the HSM. When the old key must not vouch for the log either, or you no longer have its public file, list its `kid` in [`[issuer] dropped_audit_kids`](../reference/config.md#a-start-with-another-signing-key) instead: `attenuo audit verify` against the server then reports the old checkpoints invalid and exits 2 ([how to read that](../reference/config.md#audit-verify-after-a-key-was-dropped)). A 0.6.0 server has neither setting: there, use option 1 or 2 with Vault, and with a key file leave the old key out, add `--allow-drop-audit-key`, and verify the old part of the log offline with keys you saved before (`attenuo audit verify --file ... --jwks <file>`).

## Postgres

On the experimental Postgres store ([high availability](high-availability.md)) the database holds everything the SQLite file holds, in the schema `[store] schema`, and `attenuo audit backup` does not apply (it copies a SQLite file). What to keep:

- **The database**, with your Postgres tools: the provider's snapshots and point-in-time recovery, `pg_basebackup` with WAL archiving, or `pg_dump --schema=<schema>` of a consistent snapshot. For a full logical backup, use a database backup role that can read every row. The schema owner is subject to forced row-level security on some tables, so an ordinary dump as that role can fail. Do not accept a filtered dump as a complete backup. Restore as the schema's owner (`attenuo_migrate`). The roles of `roles.sql` must exist first: roles belong to the whole cluster and are not in a dump of one database.
- **The issuer key, the config and the other files** of the table above, as for SQLite. Every node needs the same ones.
- **The shipped checkpoints.** With `[store] rollback_reference = "required"` they are also what the servers check a restored database against.

What a restore of an older backup means is the same as above: revocations, counters, labels, approvals and single-use markers go back to the backup. On Postgres the servers also notice it: a database whose audit head is behind the newest checkpoint the sink holds, or behind what a node saw, is a rollback. No node starts or leads on it (`503 audit_rollback_detected`, `cluster_rollback_detected` 1), so a restore of an older backup needs the steps in [When a rollback is detected](postgres-durability.md#when-a-rollback-is-detected) before attenuo serves again. The servers do not revoke the leases of a restored Postgres database, so do what [When the server does not end the old access](#when-the-server-does-not-end-the-old-access) says, with every version, and steps 4 to 6 of [What to do about it](#what-to-do-about-it). Stop every node before you restore, and run `attenuo store migrate` with the version you start if the backup is from an older one. After the restore, check it as above with `attenuo audit verify` against the leader, and read `replication` in `GET /admin/cluster`.

### Users' sign-ins at tools in a restored database

No server stores a user's sign-in at a tool yet (`user_connections`). The rule below is in force before one does. After a dump and restore, or a recovery to a point in time with every node stopped, the first leader deletes every user's sign-in at a tool before it serves, and logs how many and why. It writes one record into the audit log (a second one if the server stops at that very moment): tool `admin.store.restored`, subject `urn:attenuo:restore`, reason `restored_sign_ins_ended` (in the platform chain, with tenancy on). It revokes no lease and ends no console session.

What the leader knows is that the database is in another place than the one the sign-ins were written in. That somebody restored it is not known, whatever the name of the reason: some failovers look the same (below). `why` in the log line names what differs:

| `why` | What the leader found |
| --- | --- |
| `cluster`, `database`, `table` | Another Postgres cluster, database or table: a restore from a dump, a move, a copy or `pg_upgrade`. |
| `timeline` | The same database on another timeline: a recovery to a point in time, or a failover. |
| `no_mark` | Sign-ins with no place on record, or with one that does not read. |
| `unreadable` | The system identifier cannot be read (below). |

To know a restored database, the leader keeps the place that the sign-ins were written in, in the table `audit_meta`: the system identifier of the Postgres cluster, the object ids of the database and of the table, and the timeline. When one of them is another at a takeover, the sign-ins go. `pg_upgrade`, a move by dump and a copy of the database (`CREATE DATABASE ... TEMPLATE`) change them too: plan for users to sign in again. `attenuo store import` notes the place of the sign-ins that it copies, so the first leader keeps them. It needs the same rights for that as the server, for the login that imports (`attenuo_migrate`). Without the system identifier it refuses a source with sign-ins before it copies anything (`place_unreadable`) and names the `GRANT`. Without the timeline it copies them and says so: a server whose login may read the timeline then deletes them at its first takeover. The same holds for a server that ran without the right to read the timeline: once its login has it, the next takeover ends the sign-ins there are, one time (`why` is `timeline`), so give the `GRANT`, and start the servers again, before users sign in.

A failover of the database to a standby changes the timeline alone. The sign-ins stay when `[store] replication` is not `async_accepted` and the node that leads after the failover was connected to the database before it. They end with `async_accepted`, and when a node that started after the failover is the first to lead: it cannot tell a failover from a recovery. The log line and the record are then there although nobody restored anything.

The leader reads the system identifier with `pg_catalog.pg_control_system()`. Where the runtime login may not run it, a server with `[connect]` does not take the lead, and its log names the `GRANT` that it needs. A server without `[connect]` leads, and deletes the sign-ins at each takeover. The database then does not keep that a record is owed: when the record cannot be written, the log says that it is lost, with the number.

Some ways back to an older state look the same as before from inside the database. The leader does not notice these:

1. A volume snapshot, a base backup that is started as it is, a provider's restore that keeps the timeline, or the old primary that is started again as it was after a failover. With a rollback reference the nodes refuse to start when the loss reaches below the newest checkpoint. Delete the sign-ins by hand before the first start. Do not start an old primary for attenuo: make it a standby of the new one. If attenuo has to run on it, stop every node and delete the sign-ins there first.
2. The data of this table alone, loaded by a superuser into the same table. Do not load it. Delete the sign-ins by hand if somebody did.
3. A recovery to a point in time, or the promotion of a standby that was behind, while nodes run, with a mode other than `async_accepted`, when no check saw the loss (the end of one tenant's chain). Stop every node before a restore.
4. This table restored under a leader that runs. That is noticed at the next takeover only. Stop every node before a restore.
5. A recovery to a point in time where the runtime login may not read the timeline (`pg_catalog.pg_current_wal_lsn()` and `pg_catalog.pg_walfile_name(pg_lsn)`). The leader logs a warning about it with `[connect]` on. Delete the sign-ins by hand before the first start.

Do the same after a provider's restore that you have not tried, and when a takeover is refused because the sign-ins could not be deleted in time (the log says so). Delete them with every node stopped, as the owner of the table (`attenuo` before the dot is the schema):

```sh
psql -v ON_ERROR_STOP=1 -h db.internal -U attenuo_migrate -d attenuo -c 'TRUNCATE attenuo.user_connections'
```

It deletes the sign-ins of every tenant, and each user signs in at each tool again. attenuo does not ask the tools to end these logins. Use `TRUNCATE`, and do not go by what a `SELECT` or a `DELETE` of that login says: row-level security is forced on the table, for its owner too, so a `SELECT` shows 0 rows and a `DELETE` answers `DELETE 0`, with no error, however many rows there are.

### Permissions after a logical restore

A schema dump omits database permissions. On a fresh destination, let the
migration login create the schema during restore, then withdraw that database
`CREATE` grant. Reapply [roles.sql](https://github.com/attenuo-dev/attenuo/blob/main/crates/attenuo-audit/src/postgres/roles.sql)
as the database administrator on the destination before starting a node. In
particular, a new database can grant `TEMPORARY` to `PUBLIC`, which the
runtime login must not have.

### Rehearse a logical restore

Run `scripts/postgres-restore-smoke.sh` as a non-root user on Linux with
Cargo, Postgres server and client tools of the same version, OpenSSL, Python 3,
curl and jq. Set `PG_BIN` to the directory containing `initdb` and `pg_dump`
if it differs from `pg_config --bindir`. Set `BIN_DIR` to reuse binaries built
with the `postgres` feature. The script creates a disposable cluster on loopback
and uses its own credentials. It never needs the URL of an existing database.

The script takes a dump as the fixture administrator, restores as
`attenuo_migrate` into a second database and starts the same server version
with the runtime login. It checks the issuer key ID and audit verification.
A lease revoked before the dump stays revoked. A lease revoked afterwards is
active again until the script reapplies the revocation. The sign-ins at tools
that the script put into the first database are in the dump, and the first
server on the second database deletes them. This fixture has no
external rollback reference. It does not exercise recovery from a shipped
checkpoint, a provider snapshot or point-in-time recovery. The SQLite drill
above is separate.

## What was checked, and how

- `scripts/backup-restore-smoke.sh` (last run for this page on 2026-12-25, with debug builds): a server under a loop of calls, `attenuo audit backup` of its file, a second backup to the same path refused, a revocation and a new token after the backup, the server stopped, the backup and the key restored into a new directory, a new server started there. Then: `audit verify` exit 0, the same `kid`, the backup's head at its seq, every token from before the backup refused with `lease_revoked` and the restore recorded, the newer token refused with `lease_unknown`, a new login allowed, the export against the old shipped checkpoints exit 2 (`RE-SIGNED after shipping`), and against the split file exit 0. Then the same backup with the mark set to `--keep-access`: the revoked token is allowed again until revoked again. Last, a file with a newer schema version refused by the backup.
- `crates/attenuo-cli/tests/audit_backup.rs`: the backup taken while another thread appends; one file, mode `0600`, the digest the report gives, no partial file left; refused over an existing file; a server started on the restored copy has the backup's head, passes `audit verify`, and has revoked both leases and deleted the users' sign-ins at tools (rows the test put there), once; `audit restore-mark` on a file with no mark, on one that lost nothing, on one in use, and on a latched file; a newer schema refused; a missing file is an error and creates nothing.
- The stale WAL case (restore step 3) was checked with SQLite from Python, not with attenuo.
- `a_backup_keeps_slack_records_and_checkpoints_between_multiples` (`crates/attenuo-audit/src/sqlite/tests.rs`): with a test external signer that goes down and comes back, a backup of a log that holds records written in the checkpoint slack, a checkpoint of the head at a seq that is not a multiple of `checkpoint_every`, and a timer checkpoint between multiples. The copy has the same entries and checkpoints, and its signed chain verifies.
- The `TRUNCATE` of `user_connections` was run by hand on Postgres 16, as `attenuo_migrate`, on a new schema with four rows of three tenants, not on a restored dump. Before it, `SELECT count(*)` of that login said 0 and its `DELETE` answered `DELETE 0`, and a superuser still counted all four rows. After it there were none.
- Not checked: the Kubernetes commands, volume snapshots, the `sqlite3` shell, restores across attenuo versions, and any backup or restore with `[issuer.vault]` against a real Vault or with `[issuer.pkcs11]`.
