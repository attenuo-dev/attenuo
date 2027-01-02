---
status: proposed
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0043. Removing a tenant's data: a staged removal with a waiting period, a signed closing of the tenant's chain, a removal statement signed by the platform key, row deletion in batches, and a name that is never used again

## Context and Problem Statement

A tenant can be disabled today, and its name can be retired. Neither deletes anything. [ADR-0039](0039-multi-tenancy-and-console-sso.md) section 11 left deletion to a later ADR and gave its outline: close the chain, ship a final checkpoint, archive, then remove rows under a platform anchor. [ADR-0040](0040-customer-held-encryption-keys.md) section 7 decided a different thing, the shred: destroy access to the keys, so that sealed content cannot be read. A shred leaves the rows, and their clear parts, in place.

How does an operator remove one tenant's data for good, so that:

- the other tenants' chains and the platform chain still verify;
- signed proof stays of the removal and of the last state of the tenant's chain;
- it is safe on SQLite, and on Postgres with a standby;
- nobody starts it by accident, and no tenant-level operator can start it at all;
- the operator is told plainly what it cannot reach?

Nothing in this ADR is built. It waited for tenancy to be on, which main has now as experimental, and it stays `proposed` until it is built. The owner's answers are at the end. Names marked *(proposed)* do not exist today. The PR split is in the [tenant removal plan](../design/tenant-removal-plan.md).

### What the code does today

- **Tenancy is experimental, and encryption is off.** A server starts with `[tenancy] enabled = true` on a store that `attenuo store enable-tenancy` marked; that is on main and not in a release yet ([Turning tenancy on](../guides/turning-tenancy-on.md)). Any `[encryption]` section is refused at start (`EncryptionSection::refuse_at_start`, `crates/attenuo-encryption/src/section.rs`). The shred command is not built ([customer-held keys plan](../design/byok-plan.md), PR 12). Its Postgres function `encryption_shred` is there (`crates/attenuo-audit/src/postgres/migrations.rs`, version 21).
- **A disabled tenant** has no routes: `TenantRegistry::routable` answers nothing for it (`crates/attenuo-server/src/tenant.rs`). It has no keys in force and no signer ([tenancy design](../design/tenancy-enable-and-import.md), section 4.4). So what is appended to its chain after that stays unsigned.
- **A name can be retired.** `POST /admin/tenants/{tenant}/retire` writes `tenant.retired` to the tenant's chain and to the platform chain, and sets the row in `tenant_names` to `retired` (`crates/attenuo-server/src/tenancy/names.rs`). The name comes back only through `[tenancy] reuse_names`; on Postgres that also needs a step by the schema's owner. This is most of the guard that ADR-0039 section 12 calls owed.
- **The database refuses to delete a whole chain.** A `tenant_audit` row goes only when an anchor of its tenant covers it, and an anchor always lies below the prune record that made it. So a prune always leaves at least one row. Rows of `chain_meta`, `tenant_audit_heads`, `tenant_audit_anchors` and `tenant_names` are never deleted (`crates/attenuo-audit/src/postgres/tenant_chains.sql` and `tenant_prune.sql`; `sqlite/tenant_chain.rs`).
- **The platform chain is never pruned** (`refuse_platform_prune`, `crates/attenuo-audit/src/chains.rs`). A record written there stays.
- **An admin record keeps only the digest of its arguments** ([tenancy design](../design/tenancy-enable-and-import.md), section 4.4, "As built"). So a platform record alone cannot show the tenant's last head in clear. One exception: the record of a platform access keeps the reason its admin typed, in clear, in both chains (`AccessInfo`, `crates/attenuo-core/src/decision.rs`).
- **Offline commands do not sign.** `store enable-tenancy` writes a marker, and the next server that leads signs, because the keys may be in Vault and because appends on Postgres are fenced to the leader (the same design, D3).

## Decision Drivers

- Another tenant's rows, chain and service are not touched.
- Removal is final, so each step before the final one can be stopped, and the final one is hard to reach by mistake.
- Someone who was not there can check later what was removed, when, and where the chain ended.
- A crash or a takeover at any point leaves a state the server can go on from.
- The guards that keep audit rows from being deleted are opened as little as possible.
- We do not promise more than we can do. Copies outside the database are the operator's work.

## Considered Options

- **A. Delete rows only.** Disable the tenant and delete its rows.
- **B. Shred only.** Destroy the keys and keep the sealed rows forever.
- **C. Staged removal.** Disable, wait, close and sign, archive, shred if encryption is on, write a signed statement, delete the rows, then clean up files.
- **D. One database per tenant.** Removal is dropping a database.

## Decision Outcome

Chosen option: **C, staged removal**, because it is the only one that removes the rows, keeps proof, works with and without encryption, and fits the one shared database that ADR-0039 chose.

### 1. One command, two cases

The operator uses one command, `attenuo tenant remove` *(proposed)*, in both cases.

| | Encryption off | Encryption on for this tenant |
|---|---|---|
| What makes the data unreadable | Deleting the rows | The shred of ADR-0040 section 7. Deleting the rows comes after it |
| Old database backups | **Still hold everything in clear.** Only deleting the backups removes it | Hold sealed content that cannot be opened once the customer's key is destroyed in the KMS, and all of its backups. What was clear stays clear |
| What row deletion adds | Everything | It removes what a shred leaves: times, kinds, decisions, ids, counters, and rows from before encryption was on |

This ADR does not change what a shred is or does, only how many admins must agree to it (section 10). It calls the shred of plan PR 12 as one step.

A shred on attenuo's side deletes the wrapped keys in this database only. An older backup still has them. So old backups become unreadable only when the customer also destroys the key in the KMS (ADR-0040 section 7).

### 2. The stages

A table `tenant_removals` *(proposed)* holds one row per removal and the stage it is in. It needs a migration, number to be assigned.

| Stage | What happens | Can it be stopped? |
|---|---|---|
| 0. Disable | The operator sets `enabled = false` and reloads the tenants, as today | Yes: enable it again |
| 1. `waiting` *(proposed)* | A platform admin asks for the removal. The record `tenant.removal.asked` *(proposed)* goes to the platform chain. The waiting period starts | Yes: `attenuo tenant remove --cancel` *(proposed)*, also recorded |
| 2. `closing` *(proposed)* | After the wait, **another** platform admin confirms (section 10). The server closes the chain (section 3), makes the archive if one was asked for (section 4), then runs the shred if encryption is on | Yes, until the shred. With encryption off, until stage 3 |
| 3. `deleting` *(proposed)* | The removal statement is stored (section 5). Then the rows go, in batches (section 6) | **No** |
| 4. `done` *(proposed)* | The counts of deleted rows are recorded. The operator cleans up files, keys and copies (section 8) | No |
| `cancelled` *(proposed)* | The removal ended before the rows went. A new one starts from the beginning | |

Rules for every stage:

- A tenant that is enabled, or whose files did not load at the last reload, is refused. The retire route has the same rule today (`tenant_not_disabled`).
- `default` and `platform` can never be removed.
- Enabling the tenant again in `waiting` or `closing` cancels the removal, unless its keys were shredded. The wait never goes on from where it stopped. After a shred, a reload that finds the tenant enabled does not serve it and does not cancel the removal: it stays disabled, with an error in the tenant list.
- With the switch of section 10 set to `"off"`, a removal in `closing` stops where it is and goes on when the switch is back on.
- The first day on which rows can go is fixed at the request. A later change of the setting can only move it back.
- `--archive` or `--no-archive` is given at the request, so the confirming admin sees it.
- After a shred there is no way back, also when the shred ran on its own (owner decision 7). The removal's row notes it, and a cancel is then refused.
- A removal in `waiting` can be **asked for again** on the same row, also after a shred. That starts a new full wait, with a new asker and the confirmation rule in force now, and is recorded like the first request. It is the way out when the first request can no longer be confirmed (section 10).
- From the closing record on, only the removal may append to this chain. That covers waiting records, a retire and any background job. The move to `deleting` checks, in its own transaction, that the chain's head is the one in the statement.
- Any number of tenants can be in `waiting` at once, each with its own wait. Rows are deleted for one tenant at a time in a store. The deletes share one database with every tenant that is still served, so running them side by side would only add load. A removal that waits in `closing` for a sink or a key service that is down does not hold up the others.
- Each record id is made before the first write and kept in the removal's row. After a crash the server looks for the record by its id and goes on from there. `enable-tenancy` works this way already.

### 3. Closing the chain

**Normal case: the tenant's keys can be read.**

1. The server reads the tenant's signing key for this one job. It serves no route with it. The key must verify the newest checkpoint of the chain, or its newest anchor when there is no checkpoint. The name reuse check has this rule today.
2. On Postgres, records still waiting in `audit_pending` for this tenant are first moved into its chain.
3. The server appends a last record, `tenant.removal.closed` *(proposed)*, to the tenant's chain.
4. It signs a checkpoint at that record. Nothing in the chain is unsigned now.
5. When `[audit.sink]` is set, the server waits until the sink has the checkpoint. If the sink is down, the removal stays in `closing`.

With encryption on, the shred comes **after** this. The order matters: the signer opens each sealed record before it signs (ADR-0040 section 2), and cannot do so once the keys are gone. The shred then adds its own clear record, `encryption.forget`, and the server signs one more checkpoint over it.

**Early case: the keys are already gone.** The customer destroyed the key first, or the platform shredded the tenant in a hurry. Then the chain cannot be closed the normal way:

- the records after the last checkpoint stay unsigned, as ADR-0040 section 7 says;
- `tenant.removal.closed` cannot be written. ADR-0040 section 2 has a short fixed list of clear records allowed in a sealed chain, and this is not one of them. We do not widen that list.

The statement then says so. It gives the last signed position, the last stored position, and how many records between them are unsigned. The same form is used when the tenant's signing key is lost.

### 4. The archive

An **archive** is the tenant's retained chain as an export file (format `attenuo-audit-export-v3`, which exists; version 4 once the chain holds sealed records, ADR-0040), with the tenant's public keys next to it. It is not a database backup. It holds no leases, approvals or counters.

- **The best time to export is before the tenant is disabled.** The tenant's own operators can run `attenuo audit export --tenant <name>` then. After that its routes answer 404. With encryption on, it is also the last easy time to export in readable form.
- Let the tenant's SIEM exports catch up before disabling too. What was not sent by then is never sent.
- The removal can write the archive too, into a directory the platform configures. The operator must say `--archive` or `--no-archive` *(both proposed)*. There is no default.
- The archive is made before the shred. So with encryption on it ends at the closing record, and the chain has exactly one more record, `encryption.forget`. The statement holds both positions.
- The server reads the file back and verifies it before it goes on, as the automatic prune does (`crates/attenuo-server/src/auto_prune.rs`). The SHA-256 of the file goes into the statement.
- **The customer holds the archive.** The platform operator hands it over and deletes its own copy. An archive that stays on the platform's disk means the data is not removed.
- With encryption on, the archive holds sealed records. After the shred nobody can open them. They still prove order and number.
- Archives of earlier prunes are separate files. The removal does not find or delete them.

### 5. The proof: a removal statement

The statement is the "platform anchor" of ADR-0039. It is a small signed document, stored in the `tenant_removals` row. It works like the anchor of a prune: the platform record holds a digest, and the statement holds the values.

It holds: the removal's id; the tenant's name; the last position and hash of the chain; the position and hash where the archive ends; the last signed checkpoint, with the public key that verifies it; the number of unsigned records, if any; how the chain was closed (normal or early); the SHA-256 of the archive, or that none was made; whether a shred was done; who asked and who confirmed, each as the subject the audit log uses, with the time and the id of the platform record; which confirmation rule applied (section 10); and the key id of the platform key.

- It is signed with the **platform chain's key**. The tenant's key will be destroyed, so it cannot be what the proof rests on.
- In the normal case the **tenant's key signs it too**, while it is loaded for closing. The customer already has the public half of that key, so it can check the statement with nothing new from the platform. In the early case there is no such second signature, and the statement says so.
- The record `tenant.removal.started` *(proposed)* in the platform chain binds the digest of the statement. The next platform checkpoint covers that record and is shipped as usual. No new kind of item is sent to the sink.
- The statement is stored **before** the first row is deleted, and the delete step checks its signature before every batch. A prune works this way too.
- The public half of every platform key that signed a statement is kept for good, also after the platform key was changed. Without it nobody can check the statement, and the readers of section 6 would call the chain broken.
- When the last row is gone, `tenant.removal.done` *(proposed)* binds the number of rows deleted from each table.
- The command writes the statement and the platform's public key to a file. The operator gives it to the customer and keeps a copy away from the server. A file cannot vouch for its own key, and a tenant's credential cannot read the platform's keys (`GET /admin/platform/audit/keys` is a platform route). So the operator gives the customer the platform's public key when the removal is asked for, well before the statement. The record that binds the statement can be checked only by someone the platform lets read its chain.

**What the statement proves.** The platform said, at that time, that it removed this tenant, and that the chain ended there. It also lets anyone check an archive: the archive must end at the position and hash the statement gives for it. **What it does not prove.** It cannot show that no other copy exists.

### 6. Deleting the rows

**Deleted**, for this tenant only:

| Where | Tables |
|---|---|
| Leases and runs | `leases`, `lease_bindings`, `lease_subjects`, `lease_resources`, `lease_cnf`, `lease_sessions`, `hop_limits`, `run_labels`, `run_spans`, `run_span_counts` |
| Approvals and limits | `approvals`, `budget_counters`, `budget_charges`, `user_windows`, `user_window_charges` |
| Notices and exports | `notice_outbox`; `tenant_export_cursors`, whose rows hold each sink's blind key |
| Audit | `tenant_audit`; `tenant_checkpoints`, all but the last one; on Postgres `audit_pending`, which holds whole records: it is emptied into the chain before the closing record, and takes no new row for this tenant after it |
| Postgres only | `lease_prune_state`, `lease_prune_runs` |
| Encryption | `encryption_keys` and, on Postgres, `encryption_replaced` (the wrapped keys that a rewrap replaced), by the shred |
| Users' sign-ins at tools | `user_connections` ([ADR-0046](0046-per-user-upstream-credentials.md) section 8; nothing writes it yet). Once the shred has run, none of its values opens, unless a key bundle was given out before (`attenuo encryption export-keys`) and the KEK can still be used. The tokens stay good at the tools until they are ended there |

Open notices are deleted, never sent.

**Kept on purpose:**

| Kept | Why |
|---|---|
| The last checkpoint, and the tenant's rows in `chain_meta`, `tenant_audit_heads` (Postgres only) and `tenant_audit_anchors` | Positions, hashes, times and signatures. No content. Their "never delete" guards stay as they are |
| `tenant_names`, `tenant_removals` | The name block and the proof |
| `key_history` | Public keys, key ids, where each key was held, and times. They say which key signed the checkpoints that stay, and rows of this table are only ever added |
| `used_credentials` | One key space for all tenants, so a credential is used once anywhere. The rows are digests and go when they expire |
| `encryption_forget`, `encryption_state` | Markers with a name and a number or a time. Their guards refuse a delete |
| `checkpoint_deliveries`, `audit_key_ceilings`, `cluster_in_force` (Postgres) | Hashes, public keys and digests in append-only tables. They can name the tenant |
| The import marker in `audit_meta`, for an imported tenant | Never deleted. It holds the source's head and public keys, and the name of the operator who ran the import |
| `cluster_nodes` (Postgres) | A node's last report can name a tenant with an error. The next report replaces it |
| Records in the default chain and the platform chain that name the tenant | They belong to other chains. Deleting them would break those chains. They include the reason typed for each platform access, and a digest for each console sign-in. The removal's own row keeps the issuer, `sub` and shown name of the admins who asked and confirmed. Owner decision 5 has a note about the reasons. So never write a customer's data in a reason |

So the tenant's **name**, the **length** of its chain and the **times** of its checkpoints stay. Names of platform operators stay too. The guide must say so.

**How.** The maintenance timer of the leading server deletes one small batch per transaction, as for a prune. Every batch names the tenant. Audit rows go last, so that the evidence outlives the rest. A batch can run twice without harm. After a crash, a restart or a takeover, the stored stage says where to go on. No list of finished tables is needed: the server looks for rows that are left.

**The database guards.** `tenant_audit` and `tenant_checkpoints` get one more reason to allow a delete: the tenant has a removal row in stage `deleting`. On Postgres the prune role stays the only role that may delete there, and it also gets the delete on `tenant_export_cursors`. From `deleting` on, a new row for this tenant in the chain tables and in `audit_pending` is refused, and its name cannot go back to `served`. On SQLite this new guard is the only thing that stops a second chain: there the next position is worked out from the rows that are left, so an empty chain would start at 1 again. This needs a migration, number to be assigned.

**Readers must know the new form.** On Postgres a chain with a head and no rows looks broken today. On SQLite there is no stored head, so the head is read from the statement. The start checks, the takeover check, `audit verify`, `store import` and any other command that walks a tenant's chain must accept it when, and only when, a valid statement explains it.

### 7. SQLite, Postgres and standbys

- **SQLite.** Deleting a row leaves its bytes in free pages until they are used again. A backup made with `attenuo audit backup` copies every page, free ones too. So after `done`, stop the server and run `attenuo audit compact`, then take a new backup. Backups made before the compact can hold deleted rows.
- **Postgres.** Only the leader deletes, and each batch checks the leader epoch. Physical standbys replay the deletes. The removal is not finished on a standby until it has replayed them. Deleted rows also stay in dead row versions in the files of their tables, until `VACUUM (FULL, ANALYZE)` of each table with every server stopped. Their values can stay in the statistics for longer, as in a table with no rows left ([what to do](../guides/encrypting-stored-data.md#copies-from-before-the-step)). Archived WAL and base backups hold both until those are deleted.
- **A failover to a standby that was behind** can bring rows back and lose the statement. The platform chain is then behind its newest checkpoint in the sink. When the store checks against the sink, that is a rollback, and no node leads on it ([backup and restore](../guides/backup-restore.md#postgres)).
- **A restore of an old backup brings the tenant back.** This is true on both stores, and SQLite has no automatic check for it. The database cannot remember a removal it has not seen. So the operator keeps the statement files off the host and runs each removal again after a restore. `attenuo tenant remove --again <statement file>` *(proposed)* does it without a new waiting period.

**What `--again` accepts.** It skips the wait and nothing else. It still needs the switch in the config, a platform admin with step-up, a disabled tenant, the typed name and a new code. The old statement proves that the wait has passed, and it says under which rule the removal was confirmed. Only that rule counts, never the number of names in it:

- The old statement was made under `"another_admin"`: one admin runs `--again`. Two have agreed already.
- The old statement was made under `"any_admin"`, and the rule in force is `"another_admin"`: one admin runs `--again` and another confirms, by the table of section 10, with no new wait.
- The rule in force is `"any_admin"`: one admin is enough.

`[admin] token` can run it only while the rule in force is `"any_admin"`. `--again` is refused when:

- the platform key of this store did not sign it, or it names another tenant;
- the tenant's chain has a record after the statement's last position, **or any record with a time later than the statement's**, other than the records of this removal. The tenant was used again after the restore, so it gets a full wait. The time matters because a restored chain usually ends before the statement's last position. Records that wait in `audit_pending` for this tenant are moved into the chain before this check, and the check is made again just before the closing record;
- the chain and the statement have a different hash at the same position.

The restored chain usually ends earlier than the old statement says. So `--again` closes the chain again where it now ends, and signs a **new** statement for that head. The new one holds the digest of the old one. It also keeps the old statement's two admins and its rule, and names the admin who ran `--again` in a field of its own. When `--again` needed a second admin, it names the new pair and the rule `"another_admin"` in their place.

A copy of a store has the same platform key and the same tenants. A removal tried on a test copy would make a statement the real store accepts, without its wait and without its second admin. So a test copy gets a platform key of its own.

### 8. What attenuo does not reach

The command prints this list at the end, with the paths and sink names it knows:

| Copy | Who removes it |
|---|---|
| Database backups, snapshots and WAL archives | The operator |
| Records already sent to a SIEM | The owner of the SIEM |
| Checkpoints and anchors at `[audit.sink]`, under the tenant's own prefix or directory | The operator, if wanted. They hold hashes and no content. We advise keeping them: they support the proof |
| Notices already sent to webhooks | The receiver |
| Server logs, traces, and metrics with a `tenant` label | The operator of those systems |
| Archives and exports, also from earlier prunes | Whoever holds them |
| The store that `tenant import` or `store import` read from, and database files moved aside at a restore | The operator. With encryption off they hold everything in clear |
| The tenant's directory under `[tenancy] directory`, on every node and in Git | The operator |
| The tenant's signing key: files on every node, or the key in Vault | The operator, after `done`. Keep the public key |
| The customer's encryption key | The customer |
| Console sessions of people who signed in | Nobody has to. They belong to the platform and end by their own limits (8 hours at most by default) |

attenuo does **not** delete the files itself. The directory may be read-only or come from Git, and each node has its own copy. `attenuo tenant remove --status` *(proposed)* says whether the node that answers can still see a directory or key for the name.

### 9. The name

A removed name is **blocked for good**. The move to `deleting` sets the name to `retired`, and the removal row blocks it on top. The record of this is `tenant.removal.started` in the platform chain. No `tenant.retired` goes to the tenant's chain, which is closed by then. `[tenancy] reuse_names` does not open it, and on Postgres the guard refuses the owner's step as well.

The reason: the issuer URL, the genesis of the chain, the place in the sink and the names in old records all come from the tenant name. A second tenant with that name would look like the first one to anyone who holds old data. A customer who comes back gets a new name, and may have the same display name.

A name that is only retired keeps today's rule. It can come back for the same party.

### 10. Who can do it

- **Platform admins only.** The routes are platform routes (`ScopeKind::Platform`), under `/admin/tenants/{tenant}/removal` *(proposed)*. A tenant's own credentials get `401` there and an operator of the default tenant gets `404 tenant_unknown`, as on every platform route today. A time-boxed access to the tenant is neither needed nor enough.
- **Off by default.** `[tenancy] removal = "off" | "manual"` *(proposed)*, with `"off"` as the default. Changing it needs a config edit and a restart. So a stolen admin token alone cannot remove a tenant. `[audit.retention] prune` protects the prune in the same way. Setting it back to `"off"` refuses new requests and confirmations. A removal that is already in `deleting` goes on, on whichever node leads.
- **Step-up** for console sessions, as for the retire route. Step-up does not apply to static tokens, which is why the switch above is needed as well.
- **Typed confirmation, twice.** To ask, type the tenant's name. To confirm after the wait, type the name again and a code that the server shows. The code is a digest of the id of the `tenant.removal.asked` record, the removal's id, the archive choice, the chain's head and the number of entries. So an old code does not work, also after the removal was asked for again.
- **A waiting period** between the two (owner decision 1).
- **Two people.** The admin who confirms must be another one than the admin who asked. The rules are below.

**What counts as another admin.** `[tenancy] destroy_confirm = "another_admin" | "any_admin"` *(proposed)*, with `"another_admin"` as the default. Both people must be platform admins at the moment they act. The server compares what each one signed in with, and it refuses every pair it cannot tell apart:

| Who asked | Who may confirm |
|---|---|
| A console sign-in | A console sign-in of the **same issuer and `client_id`** with **another `sub`**. A new session, a new browser or a changed display name is still the same person |
| A named operator (`[[admin.operators]]`) | A named operator with **another name and another token**. A new token under the old name is the same person, and so is the old token under a new name |
| One of each kind | Refused. One person often has both a console account and an operator token, and nothing links the two |
| `[admin] token` | Refused on either side. It is a shared credential and names nobody |

- The `client_id` is the one the session was made with. The session row holds it in a column of its own, written at each sign-in (added with the store part of [ADR-0045](0045-saml-and-scim-for-console-operators.md)). A session from before that column has none. A session with no `client_id`, or with another issuer or `client_id` than the config in force, can neither ask nor confirm: the person signs in again.
- For this check the removal's row keeps, for a console sign-in, the issuer, `client_id`, `sub` and shown name; for a named operator, the name and the SHA-256 of the token, which the config file holds as well. The audit subject alone is not enough: for a console sign-in it is a digest, which tells the confirming admin nothing.
- If the console's issuer or `client_id` changes during the wait, the same person may have another `sub`. So the confirmation is refused, and the removal is asked for again (section 2).
- The one who asked does not have to be an admin any more when the other one confirms. People leave within 30 days. The confirming admin is shown who asked (the shown name and `sub`, or the operator's name), when, and with which kind of credential.
- **Cancelling needs one person.** Until a shred (section 2), any platform admin can do it, with `[admin] token` too, and also while `removal` is `"off"`. It deletes nothing. A stolen admin credential could delay a removal by cancelling it, or by asking again, which starts the wait again. So the guide says to watch for `tenant.removal.cancelled` and for a second `tenant.removal.asked`.
- When nobody can ever confirm, the request is refused at once and not after 30 days: a request with `[admin] token`, or one by a named operator when no other named operator is a platform admin whose entry has not expired. For a console sign-in the server cannot know who else has an account, so the answer says that another person must confirm.

**A team with one admin** sets `"any_admin"`. Then the same person may confirm, with any platform admin credential. It is a config edit and a restart, as for the switch. The rule in force when the removal was asked for is kept in its row, and **the stricter of that one and the one in force at the confirmation applies**. So nobody can ask first and relax the rule later. A team that needs `"any_admin"` changes the setting and asks again, with a full wait.

**Both ways of signing in can do it.** The session cookie of a console sign-in works on the console listener only. Of the platform's tenant routes, only the list, the reads of the platform chain and the platform access are mounted there today (with tenancy on); the retire route is not. So asking, confirming, cancelling and the list are on the console listener too, with a page of their own. As every change from the console, asking, confirming and cancelling need `[admin_ui] allow_write`; the list does not.

**What the records say.** `tenant.removal.asked`, `tenant.removal.confirmed` and `tenant.removal.cancelled` *(all proposed)* go to the platform chain, each with the admin who acted as its actor. A confirmation that is refused because it is the same admin, or a pair the server cannot tell apart, is recorded as a deny. The statement names both admins, by their audit subject, and the rule. So a removal by one person can be told from a removal by two, also years later.

**What this does not prove.** It proves two credentials, not two human beings. One person with two accounts at the provider, or with two entries in the config file, passes. Whoever can edit the config file or the database can get round it, as they can get round every rule here. Give each person one account.

**The shred follows the same rule.** With encryption on, a shred alone makes a tenant's content unreadable for good, and it can run before the wait ends (owner decision 7). So one admin asks for it and another confirms, under the same `destroy_confirm`, with the same table, the same refusals and no wait ([ADR-0040](0040-customer-held-encryption-keys.md) section 7). The shred that runs inside a removal needs no request of its own: the two admins of the removal have agreed to it, and the confirmation says that it will run. A customer in a hurry does not depend on either: it can destroy its own key at any time.

**The removal is a command that talks to the running leader, not an offline tool.** An offline command looks simpler, but the code speaks against it in three ways. An offline command cannot sign, since the key may be in Vault. It cannot append on Postgres, where appends are fenced to the leader. And it would stop every other tenant while one tenant is removed. `attenuo audit prune` is already built the online way, and the [retention design](../design/audit-retention.md) (section 5) says why: an offline tool would have to take the server's lock and copy its writer.

### 11. Telling the customer

The operator tells the customer, because attenuo does not know whom to write to. attenuo makes sure that the operator's own systems can know, and that there is something to send:

- **The record.** `tenant.removal.asked` is in the platform chain at once. `GET /admin/platform/audit/export` gives it out today.
- **A push to a SIEM: not today.** `[[audit.export]]` streams the default chain and each tenant's own chain. The platform chain has no sink yet ([configuration](../reference/config.md)). The [tenancy design](../design/tenancy-enable-and-import.md) describes one (`chain = "platform"`). Once it is built, a rule on the tool name can raise an alert on the day of the request. The record holds only a digest of its arguments, so it says that a removal was asked for and by whom, but not for which tenant. This is a limit of the design. It is worth changing when an operator needs the alert itself to name the tenant. The name would then go into the record in clear, as the reason of a platform access does, and stay there for ever. Until then the alert sends a person or a script to the list below.
- **The list.** `GET /admin/tenants/removals` *(proposed)* lists the open removals: the tenant, the stage, who asked, and the first day on which rows can go. A script can read it each day.
- **The letter.** When a removal is asked for, the command writes a small file to hand over *(proposed)*: the tenant's name, the removal's id, the first day on which rows can go, and the platform's public key. The customer needs that key later to check the statement (section 5).

### Consequences

- Good, because one tenant can leave a shared deployment, and no other tenant's chain or service changes.
- Good, because the proof does not depend on the removed tenant's key.
- Good, because under the default rule one admin, or one stolen admin credential, cannot delete a tenant's rows alone.
- Good, because it can be stopped until the last moment, and it goes on by itself after a crash.
- Good, because a removed name can never inherit old rows, which closes the name reuse risk of ADR-0039 for removed tenants.
- Bad, because with encryption off, every old backup keeps the data in clear until it is deleted. attenuo can only say so.
- Bad, because a few rows stay for ever: the name, hashes, times and counts.
- Bad, because the guards on audit rows get a second reason to allow a delete. A mistake there could delete evidence, so this part gets the most tests.
- Bad, because a team whose admins use different kinds of credential must first give both the same kind.
- Bad, because every reader of a tenant chain must learn a new form.
- Bad, because a restore of an old backup undoes the removal until the operator runs it again.
- Neutral, because the platform operator still controls the host and the database. The statement shows what the platform said, not what a dishonest operator kept.

### Confirmation

- After a removal, the other tenants' chains and the platform chain verify, and a digest of the other tenants' rows is the same as before, on SQLite and Postgres.
- A test reads the schema and lists each table with a `tenant` or `chain` column. Each must be in the "deleted" or the "kept" list of section 6. A new table fails the test until someone decides.
- After `done`, a search of every table for known values of the tenant (subjects, tools, arguments) finds nothing outside the reason text of platform accesses.
- `--again` is refused in each case section 7 lists, also for a backup that ends before the statement and was used after the restore. After a good one, the store starts, takes over and verifies.
- Nothing but the removal can append after the closing record: a pending record, a retire and a background job are each tried.
- The server is stopped after each step in turn. The next start, or a takeover on Postgres, finishes the removal with one statement and no duplicate record.
- An archive verifies against the statement. An archive that lacks its last record does not.
- A changed statement stops the deletes.
- Each refusal has a test: a tenant credential, an enabled tenant, `default`, before the wait has ended, an old code, `removal = "off"`.
- Each row of the table of section 10 has a test: the same `sub` in a new session, another issuer, a new token under the old name, the old token under a new name, one of each kind, and `[admin] token` on each side. A rule relaxed during the wait does not help the one who asked. A removal that can no longer be confirmed can be asked for again, also after a shred.
- A removed name is refused at a start, at a reload and with a correct `reuse_names` entry.
- With encryption on: in the normal case no record is unsigned at the end; in the early case the statement gives the right number.

## Pros and Cons of the Options

### A. Delete rows only

- Good, because it is the least work, and nothing about the tenant stays.
- Bad, because nothing shows that the tenant existed, how its chain ended, or who removed it. A removal looks the same as someone deleting evidence.
- Bad, because the name is free and a new chain can start from the same genesis.

### B. Shred only, keep the sealed rows

- Good, because it reaches database backups, once the customer's key is destroyed.
- Good, because the chain still verifies.
- Bad, because it does nothing for a tenant without encryption.
- Bad, because times, decisions, ids, counters and older clear rows stay, and the store never gets smaller.

### C. Staged removal

- Good, because it works in both cases, keeps proof and can be stopped until late.
- Bad, because it is the most work: a table, guard changes and a new chain form for each reader.

### D. One database per tenant

- Good, because removal is a drop, and backups are per tenant too.
- Bad, because ADR-0039 chose one shared database (its option M1). This would undo that choice for every tenant.
- Neutral, because it is still the answer for a customer who must have it: run a separate deployment for that customer (option M3 of ADR-0039).

## Out of scope

- Removing one person's data inside a tenant.
- Removing the default tenant. Its data goes with the deployment.
- Deleting backups, or records in other systems.
- Any legal claim. This ADR says what is deleted. Whether that meets a law or a contract is for the operator to judge.

## Owner decisions

On 2026-12-22 the owner accepted the recommended answers as a whole, from a shorter list than this one. **Decided** gives the answer in that list. The owner then asked for long-term choices and no short first versions, so number 6 was changed to fit that. The owner has not confirmed the new number 6 separately yet. A note marked *Not in the question* is a detail of this design that the answer did not cover. It is settled before the pull request that builds it.

1. **How long does a tenant wait between "please remove" and the first deleted row?** Decided: **30 days by default**. The operator can set 1 day or more. *Example:* Acme is disabled and its removal is asked for on 1 March. Rows go on 31 March at the earliest, and Acme can change its mind until then. With no wait, a wrong name typed that morning could not be undone. *Not in the question:* the wait is never shorter than the longest token lifetime.
2. **Can a removed name be used again?** Decided: **no, never**. *Example:* Acme is removed in March, and another company called Acme signs up in June. It gets the name `acme-2`. If it got `acme`, old SIEM records and tokens of the first Acme would carry the same issuer URL as the new one.
3. **Is an archive made, and who keeps it?** Decided: **the operator chooses each time, and the customer keeps the file**. *Example:* Acme leaves and wants its history. The operator types `--archive`, sends the file to Acme and deletes the local copy. If an archive were always made, the file would also exist for a customer who asked for everything to be gone, and someone would have to remember to delete it.
4. **Does it run online or offline?** Decided: **online, through the leading server, and switched off by default in the config**. *Example:* ten tenants share a server and Acme leaves. The other nine notice nothing. Offline, all ten would be down while the command runs, and a server would have to start afterwards to sign the proof.
5. **May a few rows stay for ever?** Decided: **yes**: the name, the last checkpoint, chain positions and hashes, and the statement. *Example:* two years later Acme asks what happened to its log. The operator shows a statement saying it ended at record 41,230 and was removed on 31 March. With nothing kept there is no answer, and nothing stops the name from being used again. *Not in the question:* the platform chain's own records stay too, with the reason an admin typed for each platform access. The platform chain is never pruned.
6. **Must a second platform admin confirm?** The answer given was "not in the first version". **Changed after that: yes, from the start.** The confirmation comes from another platform admin than the one who asked, and a team with one admin can turn that off in the config (section 10). *Example:* Dana asks for Acme's removal on 1 March. On 31 March Dana cannot confirm it. Sam can.
7. **With encryption on, may the shred run before the wait has ended?** Decided: **yes, as its own command (plan PR 12), and the rows still wait**. *Example:* Acme demands on 1 March that its data be unreadable today. The shred runs on 1 March and the rows go on 31 March. The last few records of the chain may stay unsigned. *Not in the question:* the shred needs two admins as well (section 10).
8. **Is the customer told when a removal is asked for?** Decided: **yes, by the operator**, and the guide says so. *Example:* Dana asks for Acme's removal on 1 March by mistake. Acme is told that day and objects within the 30 days. If nobody is told, Acme finds out when the rows are gone. This is a lasting choice and not a shortcut: attenuo holds no address of the customer, and a disabled tenant has no working notices. What attenuo gives the operator is in section 11.

## More Information

- Related: [ADR-0015](0015-audit-retention.md) (prune and anchors), [ADR-0037](0037-postgres-and-high-availability.md) (leader fence, rollback check), [ADR-0039](0039-multi-tenancy-and-console-sso.md), [ADR-0040](0040-customer-held-encryption-keys.md).
- ADR-0039 section 11 speaks of a final checkpoint and an archive before rows are removed. This ADR follows that order and adds the wait, the shred, the statement and the name block.
- The tenancy design (section 4.4) says that a retired tenant's chain "can still be read and pruned by the platform". The store can do it, but no route reaches it: a platform access needs a tenant that is served (`crates/attenuo-server/src/tenancy/access.rs`). That is why the archive is made inside the removal.
- Revisit when tenancy is turned on, and when plan PR 12 is built.
- **Amendment of 2026-12-24: `delegated_keys`.** This table came after the lists of [section 6](#6-deleting-the-rows) were written ([ADR-0041](0041-cloud-kms-and-hsm-signers.md#amendment-the-delegated-key-in-the-server)). It is on the list of what is **kept on purpose**, with the audit log's own remains. A row holds the certificate of a public key: the issuer URL, the tenant's name, the name of a node, key ids and times, and no content of the tenant. The audit record of a key names only a digest of the certificate, so whoever reads an archive needs the rows to say what was certified: a removal that makes an archive has to put the certificates in it. The guard of the table refuses every delete. ADR-0041 decides in item 20 which rows may go with a prune once a migration allows it. The same rule then holds for a removal, whose audit rows are gone at its end: the rows whose time is past and that were not withdrawn go with them, and the withdrawn ones stay. Retiring a tenant's name withdraws its keys already, in the same transaction.
- **2027-01-01: old rows on Postgres.** The sentence on dead row versions in [section 7](#7-sqlite-postgres-and-standbys) named a plain `VACUUM`. It now names `VACUUM (FULL, ANALYZE)` of each table, with every server stopped as it locks the table. It also names the statistics. A plain `VACUUM` can leave the bytes of an old row in the file, and a `VACUUM` of the whole database by a login that is not a superuser can fail when another session drops a table. [The guide](../guides/encrypting-stored-data.md#copies-from-before-the-step) has the statements.

## Facts not verified

1. How long the deletes take on a large tenant. Nothing was measured.
2. That `VACUUM` on SQLite and on Postgres behaves as section 7 says. This comes from general knowledge and from ADR-0040, which lists its own SQLite facts as not verified.
3. That physical standbys replay the deletes with no extra step. This is how streaming replication works in general; it was not tried here.
4. Whether a disabled tenant's chain can be so full of unsigned records that the closing record is refused. Loading the key first should let the signer catch up. The first PR that closes a chain must test it.
5. Whether server logs and traces hold a tenant's subjects or tool names. Notifier, export and sink lines carry the tenant's name (`tenant_span`, `crates/attenuo-server/src/sink.rs`). The rest was not listed line by line.
6. How a Vault Transit key is deleted, and which rights that needs.
