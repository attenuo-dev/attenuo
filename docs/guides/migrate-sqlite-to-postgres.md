# Moving from SQLite to Postgres

This guide moves a server's SQLite store into the experimental Postgres store ([ADR-0037](../decisions/0037-postgres-and-high-availability.md), section 12). It copies everything: the audit log with its checkpoints and prune anchors, the leases and revocations, approvals, budget counters, the replay markers, the outbox and the export cursors. The copy is checked row by row before it is kept, and the SQLite file is never changed, so going back is always possible.

The commands are `attenuo store migrate` and `attenuo store import` ([CLI reference](../reference/cli.md#store-migrate--import--activate-format)). They exist only in a build with the `postgres` cargo feature. The Postgres store is in 0.3.0 and later. The release binaries and the container image are built with the feature. The crates are not yet published to crates.io, so to build the CLI yourself, install it from a checkout of the repository:

```sh
cargo install --locked --path crates/attenuo-cli --features postgres
```

A build without it prints that `attenuo store` is not available and exits 1.

A server runs on the result with [`[store] backend = "postgres"`](../reference/config.md#store), which is experimental ([High availability](high-availability.md)).

## What you need

- The server stopped. The import refuses a file a server holds.
- The attenuo version the server ran, built with `postgres`. The import reads only the SQLite schema version of its own build, and does not migrate the file.
- A Postgres database set up with the role script (`attenuo_audit::postgres::ROLES_SQL`, run once by a superuser), and the password of the migration login, `attenuo_migrate`. The import logs in as the schema's owner. It refuses the runtime login, which may not write some of what it copies.
- The keys of the audit log, with every key that ever signed a checkpoint or a prune anchor, retired keys too: save `/.well-known/attenuo-audit-keys.json` from the running server (from a server before that document, its `/.well-known/jwks.json`), and add the keys a rotation retired that it no longer lists. The import verifies the whole log with these keys before it writes anything.
- A backup of the SQLite file (`attenuo audit backup`).
- For a store tenancy was turned on for: a directory of the public keys of every other audit chain, given with `--jwks-dir`. Put each tenant's JWK Set (with its retired keys) in `<tenant>.json`, the platform chain's in `platform.json`, and for a tenant whose chain was imported from another store, that store's keys in `<tenant>.source.json`. Each chain is verified under its own file only, and a key listed for two chains is refused. Such a store holds records of the second record format, so only a build that reads it can import the store.

A store whose content is sealed under a key you hold ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)) cannot be imported in this version, which refuses it with `encryption`. Encryption cannot be turned on yet either, so no server has written such a store. The import of one becomes available with encryption itself ([what it will do](../reference/cli.md#store-import)).

In the examples, `PG` stands for the connection flags:

```sh
PG="--url postgres://attenuo_migrate@db.internal/attenuo --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem"
```

Without `--ca-file` only a Unix socket or a loopback address is accepted. Never put the password in the URL: it is refused.

## Step by step

### 1. Make the schema

```sh
attenuo store migrate $PG
```

This makes the schema `attenuo` (or the one `--schema` names) at this build's version. The import goes only into a schema that `store migrate` just made and that no server has used. To start over at any point, drop the schema and run this again.

### 2. Rehearse on a copy, and measure

Take a backup while the server runs, into a directory that only your account can write in (the import makes a lock file next to it), and import it with `--dry-run`:

```sh
attenuo audit backup --db /var/lib/attenuo/attenuo.sqlite --out /var/backups/attenuo-rehearsal.sqlite
attenuo store import $PG --from /var/backups/attenuo-rehearsal.sqlite --jwks audit-keys.json --dry-run
```

A dry run does every step and every check, then rolls the copy back: the schema is left empty, with no marker. It takes this backup, which a real import refuses ([why](#importing-a-backup-in-place-of-the-file)), and prints a `warning:` line about that. What else it prints:

- `copied: ... in N ms`: the time the copy and its check took. The server is stopped for about the time of step 4, so this is your downtime estimate.
- `verified:` the entries, checkpoints and anchors of the log, the same on both sides.
- one line per table with its rows and a SHA-256 digest.
- `leases:` how many are active, expired and revoked, and how many of the active ones expire within the copy's time. Those lapse while the server is stopped.
- `not carried over:` what the new store does not take from the file (below).

A refusal here (exit 2) shows what to fix before the real run. See [When the import refuses](#when-the-import-refuses).

### 3. Stop the server, and back up the file

Stop the server, and every other process that writes to the file. Then take the backup you would restore from:

```sh
attenuo audit backup --db /var/lib/attenuo/attenuo.sqlite --out /var/backups/attenuo-before-postgres.sqlite
```

### 4. Import

```sh
attenuo store import $PG --from /var/lib/attenuo/attenuo.sqlite --jwks audit-keys.json
```

What it does, in order:

1. Opens the file read-only under the server's lock, and checks it: its schema version, `PRAGMA integrity_check`, its tables and columns, its `audit_meta` keys, every value's type. A NUL byte in text, a record holding U+0000, or a value over 16 MiB is refused with its table and the row's key.
2. Verifies the audit log with your keys: the hash chain, every checkpoint and every prune anchor.
3. Checks the schema: this build's version, every audit trigger on, empty, and owned by the login.
4. Marks the schema `pending` (the `audit_meta` row `import_from_sqlite`). While the mark is there and not `done`, no server opens the schema, and a node that tries to take the lead refuses. A node already waiting as a standby waits for the copy, and then refuses to lead, as its budget keys are not the imported ones: restart it.
5. Copies everything in one transaction. Rows are copied as stored; nothing is hashed or signed again. The audit rows pass the same trigger that checks every new entry. The certificates of delegated token keys (`delegated_keys`, a table no server writes yet) are copied too, with the withdrawn and expired ones, and so is the history of the signing keys (`key_history`, which no server writes yet either).
6. Reads it all back in the same transaction: each table's digest must equal the file's, and the copy must verify with your JWKS just as the file did. Only then is the mark set to `done` and the transaction committed.

Exit 0 means the copy is committed and checked. The file was not changed.

### 5. What to check

- The output's `verified:` line names the entries and the newest signed seq you expect, and `head:` is the head of the old server's log (`attenuo audit tail` printed it before you stopped it).
- The mark says what was imported. As the migration login:

  ```sql
  SELECT value FROM attenuo.audit_meta WHERE key = 'import_from_sqlite';
  ```

  It holds `state` `done`, the source's head seq and hash, the prune boundary, a digest of the table digests (`tables_sha256`), who ran it and when.
- Keep the output (or its `--json` form) with the backup: the table digests are the record of what moved.

### 6. Start on Postgres

Replace `[audit] sqlite_path` (and `durability`, `wal_checkpoint_seconds`, `allow_network_filesystem`) in the config with a `[store]` section ([High availability](high-availability.md#set-it-up-step-by-step), step 4). The first node to start leads (no node led the schema before). It ships the newest checkpoint to `[audit.sink]` again, since the delivery record starts empty, and a prune waits for that delivery. Check the log on the new store with `attenuo audit verify` against the server.

## If the import stops halfway

If the import fails after step 4 (the connection drops, Postgres stops, the file changed meanwhile (`source_changed`), the copy read back differs (`copy_differs`)), it exits 3 and prints `THE IMPORT DID NOT FINISH`. The copy's transaction was rolled back, so the schema holds only the `pending` mark, and no server starts on it: a server says `an attenuo store import into this Postgres schema did not finish`. Run the same import again; it starts over. Or drop the schema and migrate it again. The file was not changed either way. When the cause is a check that refused during the copy (`source_changed`, `copy_differs`), the message says so: find out why before you run it again, as a new schema would not help.

If the connection drops at the very end, while Postgres commits the copy, or Postgres commits it with the warning that a synchronous standby did not confirm it, the import cannot tell from the answer whether the copy is in. It reads the marker again on a new connection. If the marker says `pending`, it is the case above (exit 3). If it says `done`, the copy is in: the import exits 4 and prints `THE IMPORT'S COMMIT WAS NOT CONFIRMED`. With a standby, check that the standby has the marker as `done` before you start a server; if it does not, drop the schema, migrate it again and run the import again. If the marker cannot be read, it also exits 4: read the marker yourself.

## Going back to SQLite

There is no tool to copy Postgres back into SQLite. Going back means starting the server on the SQLite file again:

1. Stop every server on Postgres.
2. Start the server with its old config, on the file you imported from (or the backup of step 3). The file is exactly as it was when you stopped the server. Before the start, run `attenuo audit restore-mark --db <file> --end-access` (not in any release yet), whichever of the two files it is, so that no access that was ended on Postgres comes back: the server then revokes every lease in the file, and agents log in again. It also deletes every sign-in of a user at a tool in it (`user_connections`), and the users sign in there again. That matters once an import copies sign-ins: the tokens in the file are the ones from before the import, and a tool that gives a new refresh token at each use can end a user's login when it sees the older one. No import copies sign-ins yet, and no server stores any. The backup of step 3 has [that mark](backup-restore.md#the-mark-of-a-backup) already, unless you ran `--keep-access` on it. Setting it again does no harm.
3. Everything written to Postgres after the import is not in the file: audit entries, revocations, approvals, counters. Export the Postgres audit log first (`attenuo audit export`) if you need to keep those entries. Without the mark, revoke again any lease revoked only on Postgres.

The older the switch, the more is lost going back. Decide soon after the import.

## What is not carried over

- **The delivery record** (`checkpoint_deliveries`). The SQLite file has an unsigned note of what the sink took, and the import leaves it out. The first leader ships the newest checkpoint again, and a prune waits until a delivery is recorded.
- **Leadership.** The leader rows start at epoch 0; the first node to start becomes the first leader.
- **Rows below the newest prune anchor** that the prune had not deleted yet. They are not part of the retained log, and their archive holds them.
- **The SQLite file's own lock and schema history.** Postgres keeps its own.
- **Console sessions** (`console_sessions`). Operators who use console sign-in sign in again after the import. The marks of the sign-ins that were used in the last 20 minutes (`console_used_sign_ins`) are copied, so such a sign-in is not taken again on the new store. Their accounts and groups (`console_accounts`, `console_groups`, `console_group_members`, `console_scim_state`) are copied, so a person who was blocked stays blocked. The import refuses a target that already has rows in any of these six tables.
- **Leases that lapse** while the server is stopped. The import prints how many expire within the time the copy took.
- **Encryption keys and what only they open.** An import refuses a file with a row of customer-held keys (`encryption_keys`, `encryption_state`, `encryption_forget`) or of a user's sign-in at a tool (`user_connections`), with the code `encryption`. No server writes any of these rows yet. Once the import takes the keys ([what it will do](../reference/cli.md#store-import)), it copies the sign-ins with them. The file then still holds the same tokens as the Postgres store. Set the mark on the file before a server starts on it again, and that server deletes them ([going back](#going-back-to-sqlite)).

## When the import refuses

A refusal (exit 2) writes nothing. The code says which check refused:

| Code | What it means | What to do |
| --- | --- | --- |
| `in_use` | A server, or another tool, holds the file's lock. | Stop it. |
| `network_filesystem` | The file is on NFS or another network filesystem, where locks cannot show it is unused. | Copy it to a local disk, with the server stopped, and import the copy. |
| `not_attenuo`, `integrity` | The file is not an attenuo database, or SQLite's integrity check found damage. | Import a backup ([below](#importing-a-backup-in-place-of-the-file)). |
| `schema_version` | The file, or the Postgres schema, is not at this build's version. | For the file: start this version's server on it once, stop it, then import. For the schema: run this build's `store migrate`. |
| `unknown_schema` | A table, a column or an `audit_meta` key this build does not know, in the file or the schema, or a file whose `min_reader_version` is above what this build reads (it may hold records only a newer build reads), or that has none. | Use the attenuo version that wrote the file; import into a schema `store migrate` made. |
| `latched` | The file holds a single-writer latch marker, or an acknowledgement not in the log yet ([ADR-0038](../decisions/0038-single-writer-latch.md)). | Look into it with `attenuo audit single-writer`, start the server on the file once so it records the acknowledgement, stop it, then import. |
| `restored` | The file has the [mark of a backup](backup-restore.md#the-mark-of-a-backup). It is a copy made by `attenuo audit backup`, or you marked it with `attenuo audit restore-mark --end-access`, and no server has ended its old access yet. Or a server ended it and could not record that yet. | [Below](#importing-a-backup-in-place-of-the-file). |
| `bad_value` | A value Postgres cannot hold, or one no server writes: a NUL byte in text, a `tenant` that is not a tenant name, a record holding U+0000, a value over 16 MiB, a real number, an export cursor past the head, a value a `CHECK` of the Postgres table refuses (a negative counter, a span count of 0, a blind key not 32 bytes long), an audit record of a format above the file's `min_reader_version` (a record no server of that file's build should have written). For a store with tenancy on, also: two rows of one key in a tenant table, a tenant compared under another collation than its bytes, a row or checkpoint of a chain at or below its newest anchor's boundary (a prune not finished: start the server until it is), an imported anchor out of place, and a name whose state is not `served` or `retired`. The message names the table, the key and the column. | Such a log cannot be imported as it is. |
| `tail_ahead` | An entry after the last checkpoint is timed more than 10 minutes ahead of this host's clock. No checkpoint signs it, so nothing vouches for its time, and a prune would wait for it. | Check the clocks of this host and of the server that wrote the file. If the time is right, start the server on the file until it signs a checkpoint past that entry, stop it, then import. |
| `source_unverified` | The log, or another chain under its own keys, does not verify with the keys given. | Give the keys with every retired one. If it still fails, run `attenuo audit verify` on a backup: the file was changed outside attenuo. |
| `keys_missing` | A store with tenancy on: a chain other than the default has no JWK Set in `--jwks-dir`, or its JWK Set lacks a key that signed it. The message names the file to add. | Put the chain's public keys (with its retired ones) in the directory under that name. |
| `key_shared` | One key is given for two chains: the default chain's `--jwks` and a tenant's, two tenants, or a tenant's own keys and the keys of the store its chain was imported from. | Give each chain its own keys only. No key serves two chains. |
| `jwks_invalid`, `jwks_private` | A file of `--jwks-dir` does not read, is a directory, is over 1 MiB, is not a JWK Set of Ed25519 keys, has a name that is not a chain's (`<tenant>.json`, `platform.json`, `<tenant>.source.json`), or holds a private key. A symbolic link is followed to the file it names. | Give the public JWK Sets only, under the chains' names. |
| `chain_unsigned`, `tenancy_records_unsigned` | A store with tenancy on: a chain other than the default keeps rows and no signed checkpoint, or a record that turned tenancy on is past its chain's newest checkpoint (and, for the default chain's record, past its newest anchor's boundary too). Without a signature, only the hash chain vouches for it, and anyone who can write the file can make one. | Start the server on the file until it signs a checkpoint of each chain, stop it, then import again. |
| `tenant_rows_without_tenancy`, `tenancy_marker_mismatch`, `tenancy_records_mismatch` | The tenant chains, export cursors or names and the `tenancy` marker do not agree as a server's start judges them: a `chain_meta` row, export cursor or name without the marker (a row of a chain `chain_meta` does not list is `bad_value` first), a marker changed by hand or with `min_reader_version` below 2, or the records that turned tenancy on are not where the marker says. A server would refuse to start on such a file too. | The file was changed outside attenuo. Import a backup ([below](#importing-a-backup-in-place-of-the-file)). |
| `tenant_import_unrecorded`, `tenant_import_mismatch` | A tenant's chain was imported but has no import marker, or an import marker names no imported chain, is not a JSON object, or does not name as `source_jwks` the keys of `<tenant>.source.json`. | Give the keys the tenant's chain was imported with as `<tenant>.source.json`. If they are right, the file was changed outside attenuo: import a backup ([below](#importing-a-backup-in-place-of-the-file)). |
| `encryption` | The file holds customer-held encryption keys, a user's sign-in at a tool (`user_connections`), or an export cursor whose blind key is wrapped. This version does not import them, and no released server writes them. A backup that holds one of them gets this code, not `restored`. The message names the table. | For `user_connections`: let a SQLite server end the old access of the file first, as for a backup ([below](#importing-a-backup-in-place-of-the-file)). It deletes the sign-ins too, and the users sign in again. A file that is not a backup needs the mark before that: `attenuo audit restore-mark --db <file> --end-access`. For the others: import a backup from before the keys were written, or wait for the version that can turn encryption on. |
| `not_owner` | The login is not a member of the role that owns the schema. | Log in as `attenuo_migrate`. |
| `not_empty` | The schema holds rows, a node led it, or an import finished in it. | Drop it and migrate it again, or use another schema. |
| `place_unreadable` | The file holds users' sign-ins at tools, and the login may not read the system identifier of the Postgres cluster. The first leader would delete what was copied. This version refuses such a file with `encryption` before it gets here. | Run the `GRANT` of the message as a superuser, for the login that imports and for `attenuo_runtime`, and import again. |

### Importing a backup in place of the file

A backup does not know what was revoked after it was taken, and an import ends no access. So the import refuses a backup (`restored`), and only a dry run takes it, as `attenuo audit backup` made it. Let a SQLite server end the old access first ([The mark of a backup](backup-restore.md#the-mark-of-a-backup)):

1. Restore the backup as in [Restoring](backup-restore.md#restoring), with no traffic to the server.
2. Start the SQLite server on it, and check that its log says `this database is a restored backup` with the number of `leases` it revoked. Then stop it.
3. Import that file. Agents log in again after the import.

If you stopped the server before you took the backup, and it never ran again, the backup lost nothing. Then you can keep the logins: run `attenuo audit restore-mark --db <file> --keep-access`, and import the file. Its leases are copied as they are. If you are not sure, take the steps above.
