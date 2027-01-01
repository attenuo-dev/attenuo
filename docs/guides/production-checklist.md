# Production checklist

attenuo is pre-alpha and has not been used in production ([Status](../status.md)). If you run it for real anyway, go through this list first. Each item links to the page that explains it.

## Before the first start

- [ ] One server, one database file, on a local disk or a `ReadWriteOnce` volume. No NFS. ([Deploying](deploying.md#sqlite-file-placement-and-backup))
- [ ] The issuer key is held outside the host if you can: `[issuer.vault]` (Vault Transit, since 0.3.0) is the recommended option, with `expected_kids` pinned from a session you trust and the token from a Vault Agent file of mode `0600`. Honest note: it has been tested only against a fake Vault in `cargo test`, not against a real Vault yet; run `scripts/live-vault-smoke.sh` against your Vault before you rely on it. On Google Cloud there is `[issuer.gcp_kms]` (in no release yet): a key in Google's software keystore, not an HSM, tested with a fake only ([guide](deploying.md#holding-the-signing-key-in-google-cloud-kms)). ([Holding the signing key outside the host](deploying.md#holding-the-signing-key-outside-the-host)) An HSM through PKCS#11, `[issuer.pkcs11]`, is not in a release yet. It needs a build of your own and has been run with SoftHSM only, never with a hardware HSM; run `scripts/live-pkcs11-smoke.sh` against yours before you rely on it. ([Holding the signing key in an HSM](deploying.md#holding-the-signing-key-in-an-hsm))
- [ ] Otherwise, the issuer key file is managed by you, stored apart from the database, and backed up. With Vault, the Transit key and its versions are backed up by whoever runs Vault, and the public file of every retired version is kept. With an HSM, its keys are backed up with the vendor's tools, and the public file of every key is kept. ([Deploying](deploying.md), [Backup and restore](backup-restore.md#what-to-back-up))
- [ ] `[dev] allow_root_mint` is off. Root tokens come from a real login. ([Identity providers](identity-providers.md))
- [ ] The admin API is not reachable by agents. Prefer named `[[admin.operators]]` to the static token. ([Deploying](deploying.md))
- [ ] `[audit.sink]` ships signed checkpoints off the host, with credentials that can add but not overwrite. ([Deploying](deploying.md#sqlite-file-placement-and-backup))
- [ ] In Kubernetes: the namespace enforces the `restricted` Pod Security Standard, the image is pinned by digest, the NetworkPolicy is on, the issuer key comes from Vault (token file mounted from memory, mode `0600`, same user as the server) or from a Secret. ([Kubernetes hardening](kubernetes-hardening.md))

### On the experimental Postgres store

Only if you chose `[store] backend = "postgres"` ([High availability](high-availability.md)); it is experimental.

- [ ] The runtime logins come from `roles.sql`, with passwords in files or Secrets; the server starts without a privilege warning. ([Refusals at start](high-availability.md#refusals-at-start))
- [ ] `[store] replication` says what your database really gives, and an `[audit.sink]` that can be read back is the rollback reference. ([Postgres durability](postgres-durability.md))
- [ ] TLS to the database with `verify-full`, no pooler in transaction mode, statement logging with parameters off for attenuo's roles, and the network to the database limited to the servers.
- [ ] Every node has the same issuer key, policies, operators and agents (`drift` empty in `GET /admin/cluster`), and its clock in step.
- [ ] The load balancer routes on `GET /leaderz` (or the Helm chart's leader label), and health stays on `/readyz`.
- [ ] Alerts on the `cluster_*` metrics of the [runbook](high-availability.md#runbook), and a failover practised.

## Capacity

- [ ] You measured your own load on your own hardware. The numbers in [Capacity](capacity.md) are from one machine and are not a guarantee.
- [ ] The data volume is sized for the audit log you keep, or retention is on. ([Capacity](capacity.md#database-growth), [Bounding the audit log](deploying.md#bounding-the-audit-log))
- [ ] Alerts on `/readyz`, free disk space, `audit_db_size_bytes`, `audit_sink_dropped_total` and any `audit_error` or `lease_error` decision. ([Observability](observability.md))
- [ ] If audit records go to a SIEM: an `[[audit.export]]` sink is configured, its lag is watched (`GET /admin/audit/export/sinks`, the `audit_export_lag_seconds` and `audit_export_dropped_records_total` metrics, `checks.audit_export` in `/readyz`), and the receiver drops duplicates after comparing hashes. Not run against a real Splunk, Elastic or Sentinel. ([Audit export to a SIEM](audit-to-siem.md))

## Backup and restore

- [ ] Backups run on a schedule (`attenuo audit backup`, or stop and copy on 0.2.1), and are kept encrypted, owner only. ([Backup and restore](backup-restore.md))
- [ ] With `[[audit.export]]`, you know the backup holds the export cursors and each sink's blind key (`attenuo audit backup` lists the `audit_export_cursors` row count, and `--json` lists the table), and that a restore makes the sinks send again from the backup's cursors. ([Audit export after a restore](backup-restore.md#audit-export-after-a-restore))
- [ ] A restore has been practised: `scripts/backup-restore-smoke.sh`, then once on your own setup.
- [ ] Your runbook says what to do after restoring an older backup: check that the server revoked the old leases (on SQLite, not in any release yet), or, where it does not do that, wait out the old tokens, re-apply revocations or replace the issuer key. ([What to do about it](backup-restore.md#what-to-do-about-it), [when the server does not do it](backup-restore.md#when-the-server-does-not-end-the-old-access))

## Upgrades

- [ ] You read the CHANGELOG `BREAKING` lines and the release notes before each upgrade. ([Upgrading](upgrading.md))
- [ ] A backup is taken right before each upgrade. It is the only way back: there is no downgrade. ([Upgrading](upgrading.md#downgrade))
- [ ] Your users accept a short gap at every restart and upgrade (one replica, stop-start), or, on the Postgres store, a failover. ([Upgrading](upgrading.md#rolling-or-stop-start))
- [ ] The CLI and SDKs that verify the audit log are upgraded with the server.

## Regularly

- [ ] `attenuo audit verify` on a schedule, and an offline verify of an export against the shipped checkpoints.
- [ ] The checkpoint `seq` only grows.
- [ ] Old issuer keys stay in `[issuer] previous_key_paths`, or in `previous_audit_key_paths` once their tokens have expired, while you keep checkpoints they signed. Each export and archive has a copy of `/.well-known/attenuo-audit-keys.json` (in no release yet) saved with it. On SQLite a start with a new signing key is [refused](../reference/config.md#a-start-with-another-signing-key) without the old one.
- [ ] With Vault or Google Cloud KMS: alert on `signer_requests_total` results other than `ok` (with Google see [which](deploying.md#when-google-is-down)), on `signer_rate_limited_total{class="audit"}` when `max_signatures_per_second` is set (one limit for the server, and with tenancy on for its tenants too), and on `admin_actions_unaudited_total`. ([When Vault is down](deploying.md#when-vault-is-down)) With an HSM the same metrics count, and the log lines that say the HSM refused the PIN or that a call did not come back need an alert of their own: a server that is restarted again and again with a wrong PIN can lock the token. ([The PIN](deploying.md#the-pin))
