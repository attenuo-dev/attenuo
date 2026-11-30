# Production checklist

attenuo is pre-alpha and has not been used in production ([Status](../status.md)). If you run it for real anyway, go through this list first. Each item links to the page that explains it.

## Before the first start

- [ ] One server, one database file, on a local disk or a `ReadWriteOnce` volume. No NFS. ([Deploying](deploying.md#sqlite-file-placement-and-backup))
- [ ] The issuer key is managed by you, stored apart from the database, and backed up. ([Deploying](deploying.md), [Backup and restore](backup-restore.md#what-to-back-up))
- [ ] `[dev] allow_root_mint` is off. Root tokens come from a real login. ([Identity providers](identity-providers.md))
- [ ] The admin API is not reachable by agents. Prefer named `[[admin.operators]]` to the static token. ([Deploying](deploying.md))
- [ ] `[audit.sink]` ships signed checkpoints off the host, with credentials that can add but not overwrite. ([Deploying](deploying.md#sqlite-file-placement-and-backup))
- [ ] In Kubernetes: the namespace enforces the `restricted` Pod Security Standard, the image is pinned by digest, the NetworkPolicy is on, the issuer key comes from a Secret. ([Kubernetes hardening](kubernetes-hardening.md))

## Capacity

- [ ] You measured your own load on your own hardware. The numbers in [Capacity](capacity.md) are from one machine and are not a guarantee.
- [ ] The data volume is sized for the audit log you keep, or retention is on. ([Capacity](capacity.md#database-growth), [Bounding the audit log](deploying.md#bounding-the-audit-log))
- [ ] Alerts on `/readyz`, free disk space, `audit_db_size_bytes`, `audit_sink_dropped_total` and any `audit_error` or `lease_error` decision. ([Observability](observability.md))

## Backup and restore

- [ ] Backups run on a schedule (`attenuo audit backup`, or stop and copy on 0.2.1), and are kept encrypted, owner only. ([Backup and restore](backup-restore.md))
- [ ] A restore has been practised: `scripts/backup-restore-smoke.sh`, then once on your own setup.
- [ ] Your runbook says what to do after restoring an older backup: wait out the old tokens, re-apply revocations, or replace the issuer key. ([What to do about it](backup-restore.md#what-to-do-about-it))

## Upgrades

- [ ] You read the CHANGELOG `BREAKING` lines and the release notes before each upgrade. ([Upgrading](upgrading.md))
- [ ] A backup is taken right before each upgrade. It is the only way back: there is no downgrade. ([Upgrading](upgrading.md#downgrade))
- [ ] Your users accept a short gap at every restart and upgrade (one replica, stop-start). ([Upgrading](upgrading.md#rolling-or-stop-start))
- [ ] The CLI and SDKs that verify the audit log are upgraded with the server.

## Regularly

- [ ] `attenuo audit verify` on a schedule, and an offline verify of an export against the shipped checkpoints.
- [ ] The checkpoint `seq` only grows.
- [ ] Old issuer keys stay in `[issuer] previous_key_paths` while you keep checkpoints they signed.
