# Upgrading

This page says what attenuo versions promise, how an upgrade changes the database, why there is no downgrade, and the steps of an upgrade. The rules for each API surface are in [API compatibility](../reference/api-compatibility.md). Each release's own steps are in its release notes under `docs/release/`.

`scripts/upgrade-smoke.sh` runs an upgrade from the last release to the current checkout and then tries to go back. The results for this page are in [What was checked](#what-was-checked).

## What versions promise

attenuo is pre-alpha. Versions follow SemVer 2.0, and **before 1.0 a minor release (0.2 to 0.3) may break** the config, the token format, the database layout, the CLI and the SDKs. A patch release (0.2.0 to 0.2.1) is meant to fix things without breaking them: 0.2.1 reads the same database and config as 0.2.0. These are intentions checked in review. No test compares one release's wire format with the next.

What that means in practice:

- Read the CHANGELOG before every upgrade. Every breaking change is listed under **Changed** or **Removed** with a `BREAKING` prefix that names the surface, for example `BREAKING (database)` or `BREAKING (token format)`, and says what to do. The commit carries a `BREAKING CHANGE:` footer.
- Something that can keep working next to its replacement is listed under **Deprecated** first, logs a warning when used, and is removed no earlier than the next minor release.
- A security fix that must refuse what was accepted before ships at once, marked `BREAKING`.
- Until a version is released, its changes are under **Unreleased** in the CHANGELOG. They are not in any release yet.

### Released versions and their schema

| Version | Released | Database schema version |
|---|---|---|
| 0.1.0 | 2026-11-19 | 4 |
| 0.2.0 | tagged 2026-11-22, not released (the image build failed) | 5 |
| 0.2.1 | 2026-11-25 | 5 |
| Unreleased (`main` after 0.2.1) | not released | 8 |

The schema versions come from `SCHEMA_VERSION` in `crates/attenuo-audit/src/sqlite/migrations.rs` at each tag.

## How the database is upgraded

The database file carries a schema version (SQLite's `PRAGMA user_version`). Each build knows the newest version it reads. At start, before the server listens:

- A file at the build's version is opened as it is.
- An older file is migrated one step at a time. Each step runs in its own transaction and sets the version with it, so a file is always at one version. A step that fails leaves the file at the version before it, and the server does not start. The server logs `database schema migrated ... from=N to=M`, and every start logs `schema_version=M`.
- A migration never rewrites an audit row. The hash chain, its head and the signed checkpoints are what they were.
- A newer file is refused (below).

Migrations run before `/healthz` answers. On a large file one can take a while. The Helm chart's startup probe waits up to 5 minutes (`startupProbe.failureThreshold`).

What each schema version adds, and what it means for live state (for example version 8 and approvals on the AuthZEN unsigned path), is in [Deploying: the database schema](deploying.md#the-database-schema).

### Downgrade

**There is no downgrade.** An older binary refuses a file that a newer one migrated, before it reads or writes anything:

```text
Error: opening audit log /var/lib/attenuo/attenuo.sqlite

Caused by:
    the database has schema version 8, written by a newer attenuo; this build reads schema versions up to 5. Run the newer binary, or restore the backup taken before upgrading: there is no downgrade
```

The file is left as it was. To go back, restore the backup you took before the upgrade ([Backup and restore](backup-restore.md)). Everything that happened after the upgrade is not in that backup: decisions, revocations, approvals and run-limit charges. Read [what a restore of an older backup means](backup-restore.md#what-a-restore-of-an-older-backup-means) before you do it.

Tests: `a_file_from_a_newer_build_is_refused_and_left_alone` (`crates/attenuo-audit/tests/migrations.rs`) and `a_database_from_a_newer_build_refuses_to_start` (`crates/attenuo-server/src/state.rs`) check the refusal. `scripts/upgrade-smoke.sh` checks it with the released 0.2.1 binary.

## Rolling or stop-start

**Stop-start only.** One server process owns one database file. The server takes a lock on `<sqlite_path>.lock` at start, and a second server on the file exits ([One process per file](deploying.md#one-process-per-file)). A rolling upgrade, where the new process starts before the old one has exited, cannot work, and two servers on copies of the file would each miss the other's revocations.

So every upgrade has a gap in service:

1. The old server drains for up to 10 seconds after `SIGTERM`.
2. The new one runs the migrations.
3. When it starts within about 20 seconds of the old one's last request, `/readyz` answers 503 for up to about 20 seconds more (the DPoP restart fence: proofs the old process saw cannot be replayed to the new one).

In `scripts/upgrade-smoke.sh`, the new server was ready about 21 seconds after it started on a small file (step 3 dominates). attenuo fails closed during the gap: agents get errors, not unchecked calls. In Kubernetes the chart uses `strategy: Recreate` for this reason.

## Compatibility across versions

| What | Across an upgrade |
|---|---|
| **The database** | Migrated forward at the first start. Never backward. |
| **Tokens** | Tokens are short-lived (15 minutes by default) and **may not verify on the next version**. The CHANGELOG says when a change breaks tokens in flight (`BREAKING (token format)`). Plan for agents to log in again after an upgrade. A lease revoked before the upgrade stays revoked. |
| **Audit log, export and shipped checkpoints** | The entry hash, checkpoint, export and shipped-checkpoint formats carry a version string, and a verifier refuses a version it does not know ([Versioned today](../reference/api-compatibility.md#versioned-today)). New record kinds and members may appear. **An older CLI or server cannot verify a log that holds newer records**: it reports them as corrupt. Upgrade the CLI and the SDKs that run `audit verify` with the server or before it. |
| **The config** | Unknown keys are refused at start. A config that uses a key from a newer version does not start an older binary. A removed key is deprecated first. |
| **The CLI** | Use the CLI of the server's version for the commands that open the database file (`audit backup`, `audit compact`): they refuse a file at another schema version. |
| **HTTP API and errors** | Additive within a version; breaking changes are announced ([rules](../reference/api-compatibility.md#the-rules)). |

## Upgrading from 0.2.1 to the next release

The CHANGELOG's Unreleased section lists every change. Three of them change what an operator or a program sees, beyond the schema 8 migration above:

- **Admin reloads change nothing when their audit record cannot be written** (`BREAKING (admin API)`). `POST /admin/policies/reload`, `POST /admin/operators/reload` and `POST /admin/agents/reload` (`attenuo policy reload`, `attenuo admin operator reload`, `attenuo admin agent reload`) now write their audit record first. When it cannot be written they apply nothing and answer the new code `admin_action_not_audited`: `503 temporarily_unavailable` while the log waits at a checkpoint the external signer cannot sign (`[issuer.vault]` with Vault down), `500 server_error` when the audit log itself fails. In 0.2.1 they applied the change and answered `200` with `"audit_id": null`. A script that reloads must now treat these answers as "not applied" and try again later. The exception: an operators or agents reload that only takes away (removes entries, lowers a role, brings an `expires_at` forward) is still applied, and its record may use the checkpoint slack, so a leaked credential can be removed while Vault is down. `POST /admin/tls/reload` already changed nothing on failure; its error now carries the same code. `POST /admin/budgets/refund` still takes effect with `"audit_id": null` when its record cannot be written.
- **Checkpoints at any seq.** An append batch that reaches several multiples of `[audit] checkpoint_every` signs one checkpoint, at the last; after a missed checkpoint the next append signs one of the head, which need not be a multiple. `attenuo audit verify` and the SDK verifiers accepted checkpoints at any seq already. A tool of your own that expects checkpoints only at multiples of `checkpoint_every` must not.
- **The Rust library API** (`BREAKING (Rust API)`), for programs that link the crates: `attenuo_token::DetachedSigner::sign` returns `Result<String, TokenError>`; `TokenError` and `AuditError` have a new variant `Signer` (a `match` without a wildcard arm no longer compiles); `Issuer::private_key_pem` panics for an issuer made with `Issuer::with_external_signer` (use `try_private_key_pem`); `Issuer::with_external_signer` and `Issuer::trust_previous_public_key` return a `Result` and refuse a weak public key; `CheckpointKeys::from_jwks` refuses a weak Ed25519 key or a `kid` that does not match its `x`. Contexts that start with `attenuo-signer-` are reserved. The Python and TypeScript verifiers refuse the same weak keys and mismatched `kid`s.

`[issuer.vault]` itself is new and optional: a config without it behaves as before. Moving an existing server's key to Vault is a key change, with its own steps ([Moving from a key file](deploying.md#moving-from-a-key-file)); do it apart from the upgrade, not in the same restart.

## Before you upgrade

- [ ] Read the CHANGELOG from your version to the target. Note every `BREAKING` line and every **Deprecated** item you use.
- [ ] Read the target's release notes (`docs/release/<version>.md`), in particular "Upgrade from".
- [ ] Check that your config starts the new binary: `attenuo-server --config attenuo.toml` with the new binary on a copy, or in a staging environment. Unknown and removed keys stop it.
- [ ] Back up the database and the issuer key ([Backup and restore](backup-restore.md)). Record the backup's head seq and hash. This backup is the only way back.
- [ ] Note the current head and newest checkpoint: `attenuo audit checkpoints --limit 1`.
- [ ] Upgrade the CLI and SDKs where `audit verify` runs.
- [ ] Plan the gap: agents will see errors for a minute or less, and may need new tokens.
- [ ] Make sure the old server is fully stopped before the new one starts (`Recreate` in Kubernetes; `systemctl stop` and wait elsewhere).

## Upgrade steps

1. Stop the server and wait until it has exited.
2. Back up (stop and copy is enough now that it is stopped).
3. Install the new binary or image, and start it.
4. Check the start-up log: `database schema migrated ... from=N to=M`, then `audit store opened ... schema_version=M`.
5. Wait for `/readyz`.
6. Run `attenuo audit verify` with the new CLI. It must exit 0.
7. Make one allowed and one denied call with a new token.
8. Keep the backup until you are sure you will not go back.

**Kubernetes (Helm).** `helm upgrade` with the new chart from the release checkout. The chart's `Recreate` strategy stops the old pod first. Take the backup before (`kubectl exec ... attenuo audit backup`, see [Backup and restore](backup-restore.md#while-the-server-runs-attenuo-audit-backup)).

**Going back.** Stop the new server, put the backup in place (no `-wal` or `-shm` left next to it), start the old binary, and handle what the restore rolled back ([what to do](backup-restore.md#what-to-do-about-it)).

## What was checked

- `scripts/upgrade-smoke.sh`, run for this page on 2026-11-30 with release builds of the `v0.2.1` tag and of this checkout:
  - The 0.2.1 server wrote 10 entries at schema version 5, with one allowed call and one revoked lease.
  - This checkout's server on the same file logged `database schema migrated ... from=5 to=8` and was ready 20.6 seconds after it started (the restart fence; the migration of a small file is quick).
  - `audit verify` passed, entry 10 had the same hash as before, the lease revoked by 0.2.1 was still revoked, and a token 0.2.1 had issued was still allowed. That last one is true for this pair of versions only; plan for tokens to break.
  - The 0.2.1 server then refused the migrated file with the message above, and the file stayed at version 8.
  - With the stop-and-copy backup put back, the 0.2.1 server started, verified its 10 entries, and refused the token the new server had issued with `lease_unknown`.
  - The script can build the old tag itself in a temporary worktree; for this run the binaries were built beforehand and passed with `OLD_BIN_DIR`.
- Unit and integration tests in `crates/attenuo-audit/tests/migrations.rs` build a file at each schema version from 0 to 7, with rows in every table, migrate it, and check every row value for value, the chain head and the checkpoint signatures. `a_version_5_file_gains_the_approval_certificate` starts from version 5, the schema of 0.2.1. Those fixtures are made by removing the newer parts from a current file, not by a released binary; the smoke script covers that.
- Not checked: upgrades from 0.1.0, upgrades in Kubernetes, upgrades between chart versions, and a migration of a large file (how long it takes).
