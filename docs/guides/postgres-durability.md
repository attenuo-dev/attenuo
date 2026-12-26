# Postgres durability and rollback detection

This guide is for operators of the experimental Postgres store ([ADR-0037](../decisions/0037-postgres-and-high-availability.md), section 7), selected with [`[store] backend = "postgres"`](../reference/config.md#store); the settings below are `[store] replication` and `[store] rollback_reference`. [High availability](high-availability.md) has the setup. On SQLite nothing here applies.

## Why this matters

Attenuo keeps its audit log and its revocations in Postgres. When the Postgres primary fails and a standby takes over, the standby may be behind. Then commits that Attenuo was told about are gone: an audit entry, or a revocation that a client was told had happened. Nothing inside the database shows this. Attenuo has two defences:

1. It asks you to say how a commit survives the loss of the primary (the replication mode), and it checks what it can.
2. It compares the database with what already left it (the rollback checks). A database that lost commits is found, and the node stops.

## The replication mode

The mode is required with Postgres; the server does not start without one.

| Mode | What you attest | What Attenuo checks |
| --- | --- | --- |
| `synchronous` | A synchronous standby confirms each commit before it is acknowledged. | At every tick of the leader lease: `synchronous_commit` is `on` or `remote_apply`, and `synchronous_standby_names` is not empty. If not, the node does not lead, and a leader steps down at that tick. |
| `storage` | The storage below Postgres loses no acknowledged commit (a managed service or a replicated disk that guarantees it). | Nothing: Postgres cannot see it. Logged as a warning at every start. |
| `async_accepted` | A failover may lose acknowledged commits, revocations included. You accept this. | Logged as a warning at every start. A readable rollback reference is required. |

`synchronous_commit = off` is refused in every mode: a commit would be acknowledged before it is on disk anywhere.

Each write transaction of the server sets `synchronous_commit = on` for itself. So a role or database default of `local` or `off` (set by an operator, or by the runtime login on itself) does not make a write return before the synchronous standby has it.

### Postgres settings for `synchronous`

On the primary:

```
synchronous_commit = on                       # or remote_apply
synchronous_standby_names = 'FIRST 1 (s1, s2)' # the application_name of your standbys
```

To see the standbys' states, the runtime login needs `pg_read_all_stats` (or `pg_monitor`). Without it, the states are hidden and only the settings are checked. The Postgres timeline is read from the name of the WAL file the primary writes now (`pg_walfile_name(pg_current_wal_lsn())`), which changes at the moment a standby is promoted; where that is not allowed, from `pg_control_checkpoint()`, which names the new timeline only after the first checkpoint past the promotion. Without either the timeline check does not run; the other checks still do, and a connection opened again always runs the full check.

Attenuo connects only to the primary. A standby is refused at connect. With several hosts in the URL over TLS, set `target_session_attrs=read-write`; without it the URL is refused. Use an HA manager that fences the old primary before it promotes a standby.

## What each warning means

| You see | It means | What to do |
| --- | --- | --- |
| Log error "the Postgres replication settings do not give what [store] replication attests", `cluster_replication_refused` 1, `/readyz` `checks.replication` `"refused"`, `GET /admin/cluster` `replication.refused` | The settings changed (or were never right). No node leads while this holds. | Fix the settings on the primary (`synchronous_standby_names`, `synchronous_commit`), or change the mode if you meant to. The node leads again at its next tick. |
| Log warning "Postgres replication: warning: ... no standby ...", `cluster_replication_warning` 1 | With `synchronous`: the settings are right, but no standby is in state `sync` or `quorum` now. Every commit waits for one, requests included (until their time limit), so the leader cannot renew its lease and fences itself. | Bring a standby back, or check its `application_name`. |
| `cluster_replication_warning` 1 with `async_accepted` | The mode itself: a failover can lose commits. | Nothing, if you accept it. |
| A request answered `500` with code `audit_outcome_unknown` | Most often: the commit came back with Postgres's warning "committed locally, but might not have been replicated" (its wait for the standby was cancelled), or the connection broke during the commit. This holds for an audit append and for every other write of the store (a lease, a revocation, a budget charge, an approval). The change is in the primary, but a failover could lose it. | Treat the request as failed. Check the standby. |
| `503 audit_rollback_detected`, `cluster_rollback_detected` 1, `/readyz` 503 with `checks.rollback` `"detected"` | The database lost audit entries this node had seen or shipped. See below. | Follow [When a rollback is detected](#when-a-rollback-is-detected). Do not just restart. |
| Log "the full rollback check could not be made", `cluster_rollback_checks_total{result="unavailable"}` | The sink could not be read back, or what it holds does not fit what the database records. The node refuses to start, take over, or renew until the check can be made. | Check the sink (credentials, network, the `reference_url` receiver). If the text says that a checkpoint does not verify under the platform's keys, give the node the leader's platform key. If it says so of a key this node does not hold, or that the `[issuer]` keys of this node's config are the ones it holds, give the node the leader's `[issuer]` settings and key files. If the text says that the checkpoint is signed by a key the keys file dropped, either the database lost entries, or someone who holds that key made the checkpoint. Compare the database with a backup and with the sink's checkpoints (`attenuo audit verify`). If entries are missing, follow [When a rollback is detected](#when-a-rollback-is-detected). Only when none are missing, move that checkpoint out of the sink, keep it as evidence, and try again. |

## The rollback reference

The rollback reference is the newest checkpoint the `[audit.sink]` acknowledged, read back from the sink:

- **S3**: the server lists the sink's prefix (`ListObjectsV2`) and fetches the newest checkpoint object. Give the sink's credentials list rights on the prefix and get rights on its objects, beside `PutObject`.
- **Webhook**: set `reference_url` ([config](../reference/config.md#auditsink)). Your receiver answers `GET` with the newest checkpoint it took (the body the sink posted), or 404 or 204 when it holds none.
- **File**: refused with Postgres. The file is on one node's disk, so after a failover no node can read the others' checkpoints back.

What is read back must verify under one of the node's audit keys. When the default chain's newest checkpoint or its newest recorded delivery does not, the node reads its `[issuer]` keys again and checks once more: a standby reloads nothing until it takes over, so after a [key rotation](deploying.md#key-rotation) on the leader it still has the keys of its start. Put the new key files and the new `[issuer]` settings on every node. A key in Vault, Google Cloud KMS or an HSM is read again at a takeover only. For a key in an HSM the node opens up to two sessions more for that moment; while it has others, no PIN is sent. When a standby with such a key opens its database connection again after a rotation, its log says that the check could not be made: restart that standby. A checkpoint that still does not verify is not a reference: it is treated as unreadable. When no reference is required and no delivery is on record, the default chain is then checked by what the database holds alone, and the log says so.

A reference is required unless `rollback_reference = "none_attested"`. With `async_accepted` it is always required. With `none_attested`, the server checks only what the database holds (export cursors and recorded deliveries above the head), and every promotion record says so.

Each delivery of the sink is also kept in the database (`checkpoint_deliveries`), signed with the node's audit key. Every node reads these rows: the prune guard ("the sink caught up"), the anchors already shipped, the leader (at its takeover, and every 60 seconds after it, it ships the newest checkpoint of each chain that no node delivered; the chain of a tenant that is off, or held with no keys, waits until that ends), and the rollback check. If the sink holds no checkpoint, or an older one than the database says was delivered, the check fails closed: someone may have pointed the sink elsewhere, or the sink lost objects.

**After an issuer key was dropped** by a keys reload (`--allow-drop-audit-key`), older deliveries it signed still count. On the default chain these are the ones up to the last entry that the key vouches for, whenever they were recorded. On the chain of a tenant and on the platform chain they are the ones the database recorded before it recorded the drop. A key that is listed again counts for everything it signed. When it is dropped again, the time of its first drop applies again, also when the first drop was undone by listing the key again, as long as the node still knows the key that signed the record of that drop. Only a reload records a drop: a node that restarts with a keys file without the key records nothing, and then none of the key's deliveries counts. The key in force at a drop signs its record. So take that key out by a reload too when its time comes, never by a restart: a node that does not know it cannot check the record, and then no delivery of the key dropped first counts on the chain of a tenant or on the platform chain.

### A key that is dropped a second time

Such a key can lose what it signed on the default chain after its first drop. Each drop stores a ceiling, the last entry that the key vouches for, once for each pair of dropped key and signing key, and once more when the first is 0. While the key stays dropped, a later keys reload stores its ceiling again under the key in force then, as long as the node still needs the dropped key. `GET /admin/cluster` lists the ceilings in `key_ceilings` (`kid` is the dropped key, `signer_kid` the key that signed the ceiling).

- A first ceiling above 0 holds while a key that signed it, at the drop or at a later reload, is listed at the second drop. What the dropped key signed above it does not verify any more. The log warns: `the keys file leaves out an audit key that was dropped before`.
- A first ceiling is 0 when the chain held no row the key had signed. It gives way to the ceiling of the second drop: on the leader at once, and on another node when it starts or takes the lead. A ceiling of a third drop then finds one above 0 and is not kept, as above.

While the newest prune anchor is among what does not verify, every prune is refused. If nobody else can have the key, list it for as long as what it signed must verify. Or make the second drop under a signing key that has stored no ceiling for it, and in the same reload leave out every key that has. If one of those is the signing key in force, first [rotate](deploying.md#key-rotation) to the new one, with the old one and the dropped key still listed, and wait until the old tokens have ended. Do not list those again while what the dropped key signed must verify. Then put the same key files and `[issuer]` settings on the standbys and restart them: a node does not raise a ceiling above 0 that it holds in memory. **Never list a key again that someone else may have.**

### When no delivery of a chain counts

The log says `the chain has delivery rows and none counts, so no delivery to the sink is known until the next one`, with the chain and the keys that the rows name, and `cluster_deliveries_unknown_total` rises. The causes:

- The keys file does not list the key that signed the rows, and no drop of it was recorded.
- The rows were recorded after their key was dropped, or inserted outside attenuo.
- The earliest record of the key's drop names a signer the node does not know. The log says that too, with both keys: `a stored ceiling of a dropped audit key names a signer this node does not know`. Either that signer was taken out by a restart, or by a reload that found nothing that needed it, or the row was inserted outside attenuo. If the signer was never a key of this deployment, treat the database credential as leaked. If it was, and nobody else can have it, list the signer again in `previous_key_paths`: that tells the time of the drop again. It also brings back the ceiling that signer stored for the default chain ([a key that is dropped a second time](#a-key-that-is-dropped-a-second-time)). To list the dropped key again helps only for as long as it is listed.
- The table `audit_key_ceilings` holds 4,096 rows or more for the default chain, so the drops cannot be read. The log says that too.

The next delivery of that chain ends it. Until then a prune that waits for the sink waits, and the rollback check compares the chain with what the sink answers and not with a recorded delivery. When the sink gives no answer and no reference is required, nothing is compared.

Did you drop the key in a planned rotation? Then you can list its public half in `previous_key_paths` again on every node, reload the keys on the leader ([key rotation](deploying.md#key-rotation)) and restart the standbys, which cannot reload. Its deliveries count again. When you take the key out later, do it with a reload on the leader, so that the drop is recorded. **Never list a key again that was dropped because someone else may have it.** A listed key is trusted for tokens and for every row. Wait for the next delivery instead. If you do not know the key, treat the database credential as leaked.

### When the newest deliveries do not verify

The error is `the newest 256 checkpoint delivery rows of the sink that name a trusted key do not verify under it`. The rows name a key the node trusts, and that key did not sign them, so they were inserted outside attenuo: treat the database credential as leaked. The prune and the rollback check fail while those rows are the newest. A leader that goes on ends it with its next delivery of that chain. A node that starts or takes over cannot: the owner of the schema has to remove the rows, with every server stopped. A trigger refuses the `DELETE` for the owner too, so in one transaction run `ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER`, delete only the rows that name this chain and do not verify, and run `ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER`. To tell the rows apart: a key signs the same delivery with the same signature each time, so of several rows with the same key, seq and digest at most one is honest. When you cannot tell, delete all rows of that chain, sink and kind from the first doubtful one on. An honest row lost that way costs only the record of that delivery, until the next one. Keep a copy of the rows as evidence.

## The rollback checks

**The cheap check** runs on every node at every tick of the leader lease. The node keeps the last audit head it saw. If the head moved back, or the row at that seq now has another hash (and was not pruned), the database lost commits.

**The full check** runs at start, at each takeover, and before the lease uses a connection it opened again (a broken connection, or a changed timeline after a promotion). It compares the database with the reference: the head must be at or above the reference's seq, the row there must have the reference's hash (or a trusted prune anchor must cover it), and the checkpoint row there must be the one the sink holds. A checkpoint at seq 0 is of a chain that had no record yet: there is no row for it, and it must sign the hash that the chain starts from. No export cursor and no recorded delivery may be above the head.

**With tenancy on** the full check judges every chain by these rules: the default chain first, then the chains of the tenants and of the platform, in the order of their names. The first that fails ends the check. A tenant whose newest checkpoint in the sink does not verify under its keys does not end it: that tenant is held with no keys, until a check in which the sink answered passes its chain. No check runs by itself to end a hold: make the sink answer for that chain, then reload the tenants. A takeover judges the chain again too. A tenant that a keys reload with `allow_hold_unjudged` holds is held in the same way. The node keeps this in memory. After a restart, or on another node, a sink that gives no answer is judged as for any other chain, so do not restart a node to end a hold. A checkpoint that the node saw while it had no key of the chain does not count. When the lease's connection is opened again, the check that finds such a tenant fails once and holds it, and the next one passes. With a silent sink this needs `none_attested` and no delivery of that chain on record: otherwise the check fails until the sink answers. When the tenant's keys changed since the sink answered, two checks fail first without a hold, since the sink may only be slow; the third one holds the tenant. An answer in between starts that count again. The hold and its reason are in the server's log, the metric `attenuo_cluster_rollback_unjudged_total` counts it, and `GET /admin/tenants` shows the tenant's `keys` as `held`. The default chain and the platform chain are never held. While the sink is silent the check keeps failing for the platform chain once the sink showed a checkpoint of it that did not verify, and for both chains where a reference is required or a delivery is on record. A tenants reload gives a tenant no keys when the lease's connection was opened again after it judged the tenant's chain: its answer names the tenant in `held`, and the next reload gives it the keys. A takeover fails for the same reason and tries again by itself. When the database records a delivery of a registered tenant's chain and does not hold the chain, that is a rollback. The database is read for up to 256 chains at a time, and the sink once for each chain, 16 chains at a time. The sink has 30 seconds for all of these chains together at a takeover or a reconnect, and 300 seconds at a start. One chain may take a third of what is left of that time. A chain it has not answered for by then counts as one the sink could not be read for. So the check fails where a rollback reference is required, or where the database records a delivery of that chain. With `none_attested` and no delivery on record the chain is checked by what the database holds, as when the sink answers with an error. The log and `cluster_rollback_late_total` say how many chains were not compared with the sink ([what to do](#when-the-sink-is-late-for-some-chains)). A tenants reload that gives tenants their first keys has the same 30 seconds for their chains: a tenant whose chain fails the check has no keys until the next reload. Chains that this node holds no key of have a sixth of that time for themselves; what the sink holds of them is only logged. Other nodes go on while the check runs. The sink's answer must be at or above the newest delivery that the database had recorded before the sink was asked, not one recorded since. And another node can start a tenant's chain and ship its first checkpoint while the check runs, so a chain that only the sink has is looked up in the database once more before the check calls it a rollback.

A failure at start refuses the start. A failure at takeover refuses the takeover. A rollback found by either check is kept until the process ends: the node never leads again, `503 audit_rollback_detected` answers every leader-only route, and `/readyz` is 503. A check that could not be made (the sink is down) refuses only that start, takeover or renewal; it is tried again.

**A rollback the cheap check found is kept in memory only.** A node that restarts forgets it. At start the full check runs, and it finds the rollback again only when it reaches below what the sink holds. A rollback inside the unsigned tail, which only the cheap check saw, is then not found. Do not restart a node that reports a rollback: follow [When a rollback is detected](#when-a-rollback-is-detected).

**The window after a database failover.** When the database fails over to a standby that is behind (with `storage` or `async_accepted`, or a `synchronous` setup that was not), a node that leads finds it at its next tick of the leader lease, at most `leader_ttl_seconds` less `leader_margin_ms` later (a new connection, or a changed timeline, runs the full check before the lease uses it). Requests served in that window run on the database that lost commits.

**What is not caught.** A rollback inside the tail that never reached the sink, on a node that had not seen it yet. Only synchronous replication prevents that.

### When the sink is late for some chains

The log says `the sink did not answer in time for some chains of the full rollback check`, with their number in `chains`. At a takeover, a reconnect and a tenants reload `cluster_rollback_late_total` rises by it; a start only logs it. The sink is too slow for the number of chains, or it did not answer for a while. A chain never has more than its third of the time that is left, also when `timeout_seconds` in `[audit.sink]` is longer: at a takeover that is 10 seconds for the first chains and less for later ones.

- **With a rollback reference required**, or with a delivery of a late chain on record, the check fails. A node that was taking the lead does not lead, and tries again later. A node that was starting stops: start it again. The next check reads every chain again and has the whole time.
- **With `none_attested` and no delivery on record**, the node goes on. The late chains were then checked by the database alone. A tenant that is held because its newest checkpoint in the sink did not verify stays held: on this node it gets its keys only after a check in which the sink answered for its chain. Make the sink answer, then reload the tenants.

If it happens again, measure how long one read of the sink takes, and look for a limit on the number of requests. The check makes one read for each tenant, 16 at a time. So the number of tenants divided by 16, times the seconds of one read, must stay well below 30.

## When a rollback is detected

1. Stop every node. Keep the database as it is, and do not restore anything yet.
2. Find where the histories split: run `attenuo audit verify` against the sink's checkpoints. It names the last good seq.
3. Decide: continue from the database's chain, or restore a backup taken before the split.
4. Re-apply the revocations acknowledged in the lost window (operators' logs, `lease.revoked` notices, OTel spans), or revoke every lease issued before the split by selector.
5. Start one node. It runs the full check at start and refuses to start while the database is behind the sink.

When the text says that an audit row is gone and no trusted prune anchor covers it, first check that the key which signed the newest prune anchor of that chain is among the chain's keys. A prune removes rows and leaves an anchor for them, and the anchor counts only under a key the node trusts for that chain.

Continuing from a database that is behind the sink needs a declared break in the chain (the fork acknowledgement of ADR-0037, `audit.fork_ack`). It is not built yet: until it is, the full check keeps refusing such a database. Restore a backup that is at or past the sink's newest checkpoint, or move the sink's newer checkpoints aside on purpose (and keep them) before you start.

## Limits

- Tested against a real streaming standby: a standby refused at connect, the `synchronous` settings judged from what the primary reports (a standby in `sync`, then dropped from `synchronous_standby_names`), and Postgres's own not-replicated warning after a cancelled wait. Not tested against a real failover with a promoted standby, against a real S3 service (only a fake), or with several hosts over TLS.
- Who holds the runtime database login can still insert a delivery row in the leader's name, at the leader's epoch, for a checkpoint or anchor the database holds. Such a row does not verify without the node's audit key, so no reader counts it. Rows that name a key no node trusts are passed over, as long as one read of them ends within `statement_timeout_ms`: millions of them on one chain can make that read fail. Past 256 rows that name a trusted key and do not verify, for one chain, sink and kind, readers stop looking and fail closed (no prune, and the rollback check cannot be made). That login cannot change or delete a row.
- When a delivery and the drop of a key were recorded is the database's word: its triggers set both times, and no signature covers them. Who owns the schema can change them. When the database's clock goes back, for example after a failover to a server whose clock is behind, a delivery made just before a drop can look later than the drop and then does not count, and one that a dropped key signs just after it can look earlier. Keep the clocks of the database servers in step.
- Who holds the runtime login can bring about that the deliveries of a key stop counting on the chains of tenants and on the platform chain when the key is dropped, until the next delivery of each chain. It cannot make a delivery count.
- Who holds the sink's credentials can delete or hide its newest checkpoints. The check then finds the sink behind what the database says was delivered, and fails closed.
- `checkpoint_deliveries` is never pruned; it grows by one row for each delivery. A read that has to look past rows of keys no node trusts took 38 to 70 ms on Postgres 16 with 100,000 such rows on the chain, and 0.4 ms with 300. The full rollback check makes two such reads for each chain of which no delivery counts, and a takeover has 60 seconds for all it does. With many tenants, take an old key out by a reload, so that its deliveries go on counting.
- The signed rows (deliveries, the digests in force, key ceilings) are signed over their own fields, not bound to a deployment. Two deployments that share an issuer key can have such rows copied between their databases, where they verify. Do not share an issuer key between deployments ([ADR-0037](../decisions/0037-postgres-and-high-availability.md), review fixes, second set).
- `session_replication_role` is checked when a connection is opened. A change to it later in a running session is not seen; the runtime login cannot make one (the start-up check refuses a login that may set it), so only a superuser could.
