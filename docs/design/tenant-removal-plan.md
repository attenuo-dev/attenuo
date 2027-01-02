# Removing a tenant's data: plan

- Status: proposed, with [ADR-0043](../decisions/0043-removing-a-tenants-data.md). The owner's answers are recorded there (2026-12-22). Nothing is built. It waited for tenancy to be on (13c-8), which is built now, as experimental.
- Date: 2026-12-22. Base: `main` at 92891b0 (schema 21).
- Shape: a platform admin asks for a removal; the tenant waits, disabled; another platform admin confirms; the leading server closes and signs the tenant's chain, makes an archive if asked, runs the shred if encryption is on, stores a statement signed by the platform key, and deletes the rows in batches; the name is blocked for good.
- Builds on: the [tenancy design](tenancy-enable-and-import.md) (names, platform chain, 13c-8), the [customer-held keys plan](byok-plan.md) (PR 12, the shred), [audit retention](audit-retention.md) (the prune this copies its shape from).

The plan follows the owner's answers. All names marked *(proposed)* are new.

## 1. What it depends on

| Part | Needs 13c-8 (tenancy accepted) | Needs byok-plan PR 12 (shred) |
|---|---|---|
| PR 1 to PR 5 | No. Built and tested through the test seams that tenancy was built behind (`AppState::on_enabled_store_for_tests`), and not reachable by a config | No |
| PR 6, the routes and the command | It can merge before, but it answers `not_available` until 13c-8 | No |
| PR 7, removal with encryption on | Yes | Yes, and PR 11 (one key per tenant) |
| PR 8, the guide | Yes | Only for its encryption part |

The removal without encryption can ship before the shred exists. A tenant that has sealed records or key rows is refused until PR 7.

```
PR 1 --> PR 2 --> PR 3 --> PR 4 --> PR 5 --> PR 6 --> PR 8
                                              +--> PR 7 (also needs byok-plan PR 11 and PR 12)
```

## 2. Rules for every PR

- With `[tenancy]` absent, every record, route, metric and golden log is as before.
- All schema changes are in PR 1, as one migration, number to be assigned. No other schema PR may be in flight at the same time.
- Each new store method has a conformance case on every backend and a case with a second tenant whose rows must not change.
- Crash tests stop the server at a named point through a test hook. No sleeps. The waiting period uses the injected clock.
- Nothing half built can be reached: `[tenancy] removal` *(proposed)* is refused as an unknown key until PR 6.
- A PR marked "Security-critical" touches keys, guards on audit rows or access rules, so it is checked with extra care before it merges.
- `Refs: ADR-0043` in each commit.
- Each PR lists hand-made mutations and the test each one fails. They are applied and undone locally, never committed.

## 3. The PRs

### PR 1. The schema (one migration, number to be assigned). Security-critical.

- **Scope.** The table `tenant_removals` *(proposed)*: tenant, removal id, stage, times, record ids, who asked and who confirmed (the audit subject; for a console sign-in the issuer, `client_id`, `sub` and shown name; for a named operator the name and the token's SHA-256), the confirmation rule in force at the request, statement, signature, counts. At most one open row per tenant; a row is never deleted; a stage only moves forward, or from `waiting` or `closing` to `cancelled`, and never to `cancelled` once the row says the tenant was shredded. On both stores: the delete guards of `tenant_audit` and `tenant_checkpoints` also allow a delete while the tenant's row is in `deleting`, but never of its last checkpoint; the insert guards of the tenant's chain tables and of `audit_pending` refuse from `deleting` on; `tenant_names` refuses `served` for a removed name, from the schema's owner too. On Postgres: row-level security (platform scope), the grants of the runtime and prune roles, and the prune role's delete on `tenant_export_cursors`. The store step of the [SCIM plan](saml-scim-plan.md) (its PR 2) has already added the column `console_sessions.client_id`, written at each sign-in since then, so this PR does not add it.
- **Tests.** The migration rewrites no large table. Each guard on each store, as the runtime role, the prune role and the owner. A delete for tenant B is refused while tenant A is in `deleting`.
- **Mutations.** Leave the tenant out of the guard's lookup: the tenant B test fails. Let the runtime role delete: the role test fails. Leave the insert guard out on SQLite: a chain that starts again at 1 is accepted, and its test fails. Allow the last checkpoint to go: its test fails.
- **Must not break.** The prune of every chain; the start-up privilege check, which refuses a login with more grants than listed; `SchemaTooNew`; `store import` of a store at the version before.

### PR 2. The statement and its checks

- **Scope.** The statement's fields and canonical bytes, signed under a context string of its own, `attenuo-tenant-removal-v1` *(proposed)*. Making it, parsing it strictly, checking it with the platform's keys. The check of an archive against it. Fixed test vectors made from seeds at run time.
- **Tests.** A change to any field fails the check. An anchor or a checkpoint signature never passes as a statement, and the reverse. An archive is checked against the position the statement gives for it, not the chain's last one: with encryption on, `encryption.forget` comes after it. An archive that ends one record early is refused. In the normal case both signatures are needed, the platform's and the tenant's. The early form without an unsigned count is refused. So is a statement that names one admin twice under the rule `another_admin`. A statement of `--again` with one runner and the old pair is accepted, and so is a second `--again` from it.
- **Mutations.** Leave the tenant's name out of the signed bytes: the relabel test fails. Accept the tenant's own key: the wrong-key test fails.
- **Must not break.** Checkpoint and anchor formats.

### PR 3. Readers accept a removed chain

- **Scope.** The start checks, the takeover's full check, `audit verify`, the rules on import markers and `store import` read `tenant_removals`. A chain with a head and no rows is "removed" when its statement verifies and names that head. Otherwise it is broken, as today. A removed tenant is never registered, whatever is in the directory or in `reuse_names`.
- **Tests.** A store with a removed tenant starts, takes over, verifies and moves from SQLite to Postgres. The same store without the statement, or with a statement for another head, is refused or reported as today. A removed imported tenant does not fail the import marker rule.
- **Mutations.** Skip the signature check: the forged statement test fails. Skip the head comparison: the wrong-head test fails. Drop a platform key that signed a statement: the start names the key and the removal, and does not call the chain broken without a reason.
- **Must not break.** Broken chains are still found. Golden logs.

### PR 4. Ask, wait, cancel, close. Security-critical.

- **Scope.** The stages `waiting`, `closing` and `cancelled` in the leading server. The comparison of the two admins (ADR section 10), as one function that takes two identities and the rule. Asking again on a row in `waiting`, also after a shred. Many tenants can wait, and one that waits for a sink holds up no other. The one-time load of the tenant's key, which must verify the chain's newest checkpoint or anchor and takes the same key-sharing checks as a normal load. Moving pending records. The closing record, the final checkpoint, a sink lane for this one job and the wait for delivery. The archive, written and read back as the automatic prune does. The early form when the key is gone. From the closing record on, no other writer may append to the chain, and the head is checked again at the move to `deleting`. Enabling the tenant cancels.
- **Tests.** A stop after each step, then a start: one closing record, one final checkpoint. A takeover on Postgres in the middle. A sink that is down holds the removal in `closing`. A cancelled removal leaves a tenant that can be enabled and used, with its closing record as an ordinary record. A chain that is full of unsigned records can still be closed. No route of the tenant answers while its key is loaded.
- **Mutations.** Load the key into the served set: the route test fails. Let a pending record in after the closing record: the head test fails. Skip the wait for the sink: the sink test fails. Use the wall clock without the floor: the waiting test fails. In the comparison: compare session ids in place of `sub`; compare names only; compare tokens only; take the `client_id` from the config in place of the session's; accept one of each kind; use only the rule in force now. Each fails its own case.
- **Must not break.** Disable and retire as they are today; the rule that no key serves two chains; the takeover's comparison of digests.

### PR 5. Delete the rows. Security-critical.

- **Scope.** The move to `deleting` with the statement and the platform record, in one change unit on Postgres and record first on SQLite. A new step of the maintenance timer, for removals only, with a fixed order of tables, a small batch per transaction and the signature check before each batch. The counts and the `done` record. Note: the timer runs the audit prune's deletes for the default chain only today (`prune_audit_log`, `crates/attenuo-server/src/lib.rs`), so this step cannot lean on it.
- **Tests.** The list test of the ADR (every table with a `tenant` or `chain` column is in one of the two lists). Another tenant's rows have the same digest before and after. A stop in every table, then a start. A search for known values finds nothing. A store with a tenant of many rows keeps serving others while the deletes run.
- **Mutations.** Drop the tenant from one delete: the digest test fails, also as a superuser on Postgres, where row-level security would hide it. Delete before the statement is stored: the order test fails. Leave out one table: the list test fails.
- **Must not break.** Append times of other tenants; the single-writer lock; replay markers, which stay.

### PR 6. The routes and the command. Security-critical.

- **Scope.** `[tenancy] removal` with `"off"` as the default, and `destroy_confirm` with `"another_admin"` as the default. `destroy_confirm` may be there already from byok-plan PR 12. Both join the settings whose digests the nodes of a cluster compare. The platform routes under `/admin/tenants/{tenant}/removal`: ask, confirm, cancel, read; and `GET /admin/tenants/removals`, the list of open ones. The same routes on the console listener, with a page, under `allow_write` and step-up. The file to hand over at the request (ADR section 11). Entries in `ROUTE_ROLES` and `STEP_UP_ROUTES`. `attenuo tenant remove` with `--dry-run`, `--cancel`, `--status`, `--archive` or `--no-archive`, and `--again` for use after a restore. The list of what is not reached, printed at the end. Error codes in `ERROR_CODES` and in the reference pages. Metrics without a label for the tenant.
- **Tests.** Every refusal in the ADR's confirmation list, each row of its table of admins included, over HTTP with real sessions and tokens. A request that nobody could confirm is refused at once. A refused confirmation leaves a deny record and the stage unchanged. One admin can cancel what another asked for, also with the switch off. Two console sign-ins complete a removal with no static token. `--again` for each pair of old and present rule, and with `[admin] token`. The list of tenant routes does not grow. The statement file checks with the command alone, without a server. `--again` skips the wait and nothing else: each refusal of ADR section 7 has a test (another key, another tenant, a later record, a record with a lower position but a later time, another hash, an enabled tenant, a wrong code, the switch off). After a good one the store has a new statement for its own head, and it starts, takes over and verifies.
- **Mutations.** Give the route the tenant scope: the scope test fails. Accept an old code: its test fails. Read the switch at reload instead of at start: its test fails. Let `--again` skip the check for later records: the used-again test fails.
- **Must not break.** The retire route; the admin routes that are on the console listener today.

### PR 7. Removal with encryption on. Security-critical.

- **The two admins.** A shred on its own follows the same rule and setting (ADR-0040 section 7, byok-plan PR 12). The shred inside a removal asks nobody again, and the page and the command say before the confirmation that it will run. A shred that ran before is found by its row and not repeated.
- **Scope.** Calls the shred of [byok-plan](byok-plan.md) PR 12 as a step of `closing`, after the final checkpoint and the archive. A second checkpoint over the clear `encryption.forget` record. The early form for a tenant shredded before. The refusal of tenants with key rows goes away. What the shred does is not changed; who must agree to it is (above).
- **Tests.** Normal order: no unsigned record at the end. The archive ends one record before the chain, and still checks. Shred first: the right number of unsigned records in the statement, and no closing record in the chain. After `done`, no key row and no row of the tenant is left, and the tenant's `encryption_forget` marker is still there. A key service that is down holds the removal in `closing`.
- **Mutations.** Shred before the final checkpoint: the unsigned test fails. Write the closing record in clear into a sealed chain: the verifier's test of clear records fails.
- **Must not break.** The fixed list of clear records in ADR-0040 section 2; the shred used alone.

### PR 8. The guide

- **Scope.** A runbook: before disabling (exports, SIEM), telling the customer, the wait, the confirmation by another admin and the setting for a team with one, the handover to the customer, `audit compact` on SQLite or `VACUUM (FULL, ANALYZE)` of each table on Postgres with every server stopped, backups, keys, files, and what to do after a restore. The list of what stays. Threat model lines, config and HTTP reference, CHANGELOG, and a script that runs a removal and a restore on SQLite.
- **Tests.** The script runs in CI. The link check passes.
- **Must not break.** The guide must not say that old backups are clean when encryption was off.

## 4. Points that need the most care

1. **The delete guard.** It is the only place where audit rows may go without a prune anchor. It must name the tenant and the stage, and the server must check the statement's signature, because the database cannot.
2. **The order.** Final checkpoint, archive, shred, statement, rows. Swapping any two loses proof or data.
3. **The key loaded for closing.** The tenant is disabled, and must stay so for every route.
4. **Restores.** The database cannot know about a removal that is newer than itself. Only the operator's copy of the statement can.
