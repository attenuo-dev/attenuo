# Security review, pass 27

- Date: 2026-12-10
- Branch: `feat/tenancy-key-ceilings` (base: `a374e66a` on main, for the review and the fixes)
- Related: [tenancy design](../design/tenancy-enable-and-import.md) section 4.8, [threat model](../spec/threat-model.md)

## Scope and method

Key ceilings per chain (Postgres schema 20). They are built, but tenancy cannot be turned on yet, and no keys reload of a tenant or of the platform records a ceiling yet. The change:

- the `chain` column of `audit_key_ceilings`, its unique index and the guard made again (`V20`, `postgres/migrations.rs`);
- the version 2 signed bytes of a chain's row (`KeyCeiling::signing_payload_in`) and the check of a row for the chain the reader expects (`KeyCeiling::verify_in`, `postgres/nodes.rs`);
- the reads of the default chain's and a chain's rows (`verified_ceilings`, `verified_chain_ceilings`);
- the stored ceilings a chain's trust takes when it is put in force (`with_stored_ceilings`, `postgres/tenant_chain.rs`), and the merge in `Trust::apply` (`postgres/trust.rs`);
- the rows a key under a ceiling vouches for on a chain (`CheckpointTrust::ceilings_of`, `own_uncapped_keys`, `vouches_in_tenant_chain`, and the Postgres `Trust` reads of a tenant's checkpoints, anchors and deliveries).

The questions: can a row of one chain count for another, can a stored row make a key count for more than the chain's own key signed for, can one chain's row take a key away from another chain, and do a running node and a restarted one trust the same keys? The attackers are a holder of the runtime role's credential on Postgres, who can write rows of `audit_key_ceilings` and of the tenant tables within what the guards allow, and a holder of one chain's current key.

The reviewer read the source of the change and ran nothing: no build, no test, no query. Each fix below was then checked here by applying a mutation and seeing a named test fail, on a real Postgres 16 server; the list is at the end.

## Summary

| Severity | Found | Fixed (here) | Fixed in part (the rest stated) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 (SR-Y01) | 0 | 0 | 0 |
| Low | 3 | 2 (SR-Y02, SR-Y03) | 1 (SR-Y04) | 0 | 0 |
| Info | 5 | 4 (SR-Y05, SR-Y06, SR-Y08, SR-Y09) | 1 (SR-Y07) | 0 | 0 |
| **Total** | **9** | **7** | **2** | **0** | **0** |

SR-Y04 is fixed for what the store reads; what the later keys reload of a tenant must do before it drops a key that signed ceilings is stated. SR-Y07 is fixed in the documents; `attenuo store migrate` still does not check for running nodes of an older build.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-Y01 | Medium | `with_stored_ceilings` | A chain's stored row could name another chain's key, the platform's or the store's, and a start in name order made it the first chain's, so the owner of that key was refused its own keys | Fixed: a ceiling is given only to a key that signed a retained version 2 row of the chain at or below it |
| SR-Y02 | Low | Postgres `Trust::delivery` | The arm that let a key under a ceiling vouch for a tenant's delivery row was never reached, and the design said it was | Fixed: on a tenant's chain a key under a ceiling counts for no delivery row; the arm says so and a test pins it |
| SR-Y03 | Low | ceiling reads | The chain filters of the two reads were called a second layer, but past 4,096 rows they are what keeps one chain's rows from filling another's read | Fixed: both filters pinned by a test past the limit; the limit and what happens past it are stated, and a full read is logged |
| SR-Y04 | Low | `Trust::apply`, chain trust | After the signer of the lowest row was dropped, a running node kept the lower ceiling and a restarted one took the next row's | Fixed in part: both read the rows, and agree; a key whose rows all stop counting is logged; the later reload's duty is stated |
| SR-Y05 | Info | guard, `chain` column | The guard and the column could be read as a boundary between tenants | Fixed: the design and the migration's notes say they catch mistakes only |
| SR-Y06 | Info | `signing_payload_in` | The payload ended in `unwrap_or_default()`, so a failure would have signed and checked an empty payload | Fixed: built from a JSON value, which cannot fail; exact bytes pinned |
| SR-Y07 | Info | migration 20, documents | A node of schema 19 that keeps running is not stopped by the step | Fixed in part: the changelog and the upgrading guide say to stop old nodes first; `store migrate` does not check |
| SR-Y08 | Info | tests | Five guards of the change failed no test when removed | Fixed: each is pinned (below) |
| SR-Y09 | Info | documents | Six places in the design, the module notes, the plan and the changelog said what the code does not do | Fixed |

## Findings

### SR-Y01: another chain's key taken through a stored row (Medium, fixed)

- **What it was.** `with_stored_ceilings` gave a chain a ceiling for any key its stored rows named, if a key the chain trusts for every row signed the row and the key was not already another chain's (`chain_check_kids`, which counts the keys of every chain trust in force, capped ones included). At a start the server gives the chains their keys in name order (`install_chain_keys_on`). So a holder of chain A's current key (or of the runtime credential with that key's signature) could store a row of A naming the key of chain Z, which sorts after A: A took Z's key under a ceiling, and Z's own keys were then refused as another chain's. The same held for the platform chain, whose keys reload checks every tenant's trust (`lock_for_platform_keys`, `crates/attenuo-server/src/tenancy/key_reload.rs:127`), and for the store's own key.
- **Effect.** One tenant could keep another, or the platform, from loading its keys at a start or a takeover, and the order of the chains decided which. Medium: tenancy cannot be turned on yet, and a key of A is needed to sign the row.
- **Fix.** A ceiling is given to a key only if that key signed a retained version 2 checkpoint (`seq` at or below the ceiling) or anchor (`prune_seq` at or below it) of the same chain, verified under that key alone (`trust::tenant_signed_at_or_below`). Another chain's key, the platform's and the store's never signed a row that names this chain, so a row naming one counts for nothing in any order. This is the default chain's rule for its own ceilings (`retained`), made per chain. The other checks are kept: no ceiling for a source store's key, for a key that signed the imported section, or for a key that is another chain's or the store's (`chain_check_kids`). Each row left out is logged with the reason, and the trust is not refused.
- **What remains.** A chain pruned past every row a key signed leaves that key's ceiling nothing to vouch for, so the key is left out; it then has no row to verify either.
- **Tests.** `a_ceiling_naming_another_chains_key_never_takes_that_key` (Postgres: chain A stores rows naming the keys of chains that sort before and after it, the platform's and the store's, and a checkpoint row and an anchor row of A in Z's name with a signature Z never made, added past the guards; A takes none of them in either order, the others each take their own, and A's own retired key still gets its ceiling).

### SR-Y02: the delivery arm was never reached (Low, fixed)

- **What it was.** `Trust::delivery` let a key under a ceiling vouch for a tenant's delivery row at or below its ceiling. Every caller passes the store's own trust (`deliveries.rs`, `tenant_retention.rs`), whose ceilings are the default chain's, so the arm never ran for a chain's ceilings, and the design's "a delivery's seq" described nothing the code did.
- **Fix.** Delivery rows are signed by the node that recorded them, with the store's key, and are judged under the store's trust. On a tenant's chain a key under a ceiling now counts for no delivery row (`!self.capped(..)`), and the source rule is kept. The doc comment, the design and the changelog say so.
- **Tests.** `a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_for_no_tenant_delivery` (unit): a tenant delivery by a capped key fails, by the chain's own key passes; a default delivery at the ceiling passes and above it fails.

### SR-Y03: the chain filters past the read limit (Low, fixed)

- **What it was.** The reads take at most 4,096 rows (`CEILING_ROWS_MAX`). `verify_in` keeps another chain's row from counting, but without the `chain` filter such rows still take room in the read. The pull request called the filters redundant, and no test pinned them.
- **Fix.** The limit and what happens past it are stated in the code and the design: rows past it are not read, the keys they would cap are not trusted (fail closed), and a read that comes back full is logged. A holder of the runtime credential can fill a chain's own room and make its retired keys count for less, never for more.
- **Tests.** `another_chains_rows_never_fill_a_chains_read_of_its_ceilings` (Postgres: 4,100 rows of another chain that sort first; the default chain and the chain both still read their own row).

### SR-Y04: a running node and a restarted one disagreed (Low, fixed in part)

- **What it was.** `Trust::apply` kept a running node's ceiling when it was lower than the stored rows' (the default chain's merge). After the signer of a chain's lowest row was dropped, that row stopped verifying: a restarted node took the next row's ceiling, the running one kept the lower value.
- **Which value is right.** The rows that verify under the chain's keys now. A restart can show nothing else, and a lower value held in one node's memory only is lost at the next start or takeover anyway.
- **Fix.** A chain's plan drops every key under a ceiling first and takes them again from the rows, so a running node, a put-back and a start give the same trust. A key that was under a ceiling and is no longer is logged.
- **What remains.** The later keys reload of a tenant or of the platform, before it drops a key that signed ceilings, must have every key that one keeps under a ceiling signed again by a key that stays, at the lowest ceiling now in force, in the same change. The design (4.8, "Merging") says so. The default chain keeps its running node's lower value, as before.
- **Tests.** `a_running_node_and_a_started_one_agree_on_a_chains_ceilings` (Postgres: two rows at 3 and 6; with the signer of the lower dropped, a running node, a put-back and a second handle all give 6; with the rows removed by the owner, a put-back trusts the key for nothing).

### SR-Y05: the guard is not a boundary (Info, fixed)

`audit_key_ceilings` has no row-level security, and the runtime role sets its own tenant scope, so it can store a row for any chain whose head it chooses to see. The guard and the `chain` column catch mistakes only. The signatures, `verify_in` and the rule of SR-Y01 are the defence. The design and the migration's notes now say so plainly. Row-level security was not added: it would stop nothing a holder of the runtime credential cannot get round by setting the scope.

### SR-Y06: the payload could fall back to empty bytes (Info, fixed)

`signing_payload_in` serialized an array and ended in `.unwrap_or_default()`. Serializing a JSON value of strings and a number cannot fail, so the fallback never ran, but a later change of the types could have made it sign and check an empty payload. The payload is now built from a `serde_json::Value` and written with `to_string`, which has no error to pass on and no panic for such a value. `a_chain_ceiling_row_verifies_for_its_own_chain_only` pins the exact bytes of one row.

### SR-Y07: a node of schema 19 keeps running after the step (Info, fixed in part)

`attenuo store migrate` runs the steps and checks nothing about running nodes (`crates/attenuo-cli/src/store_cmd.rs:114`). A node of an older build checks `compatible_from` at its start only, so one that keeps running after step 20 goes on serving. Read from the code, not run: its write of a default ceiling names the primary key that step 20 drops (`ON CONFLICT (kid, signer_kid)`), so its keys reload with a drop flag fails. The changelog and the upgrading guide now say to stop every node of an older build before `store migrate`, and that the command does not check.

### SR-Y08: guards no test pinned (Info, fixed)

Each now fails a named test when removed or weakened (the mutations below):

- `a.prune_seq` in the Postgres check of a tenant's anchor, and `tenant_signed_at_or_below`'s use of it;
- `!self.ceilings.contains_key` in `own_uncapped_keys`;
- the leaving out of a source store's key in `own_uncapped_keys`. Pinned on a real path: a key listed and given as a source store's key signs no ceiling that counts;
- the `""` half of `Some("" | "default")` in `verify_in`, with a correctly signed version 2 row;
- `length(NEW.chain) > 64` in the guard.

### SR-Y09: what the documents said (Info, fixed)

- The design (4.8 as built) said a capped key vouches for "a delivery's seq" (SR-Y02), that "a stored row cannot stop a chain's keys from loading" and that a row naming "a key of another chain" is left out by `chain_check_kids` alone (SR-Y01).
- The module notes of `chain_keys.rs` said "No ceilings".
- The comment of `tenant_checkpoint_as_reference` called a ceiling a seq of the default chain.
- The multi-tenancy plan still listed ceilings per chain as refused.
- The changelog and the migration's description cited a section of the decision record that does not cover ceilings; they now cite the design, section 4.8.

## Tried and held

- **Rows of one chain for another.** A row of chain A read for chain B, a version 1 row read for a chain and a version 2 row read for the default chain are each refused, run as the superuser past row-level security (`a_chain_ceiling_counts_for_its_own_chain_only`).
- **The runtime role.** It cannot update, move, delete or truncate a row, and cannot insert one for a head it cannot see, for the default chain under a name, or for a chain named longer than a tenant may be (`the_runtime_role_cannot_raise_remove_or_move_a_chain_ceiling`).
- **Source keys.** A ceiling never widens a source store's key (`a_chain_ceiling_never_widens_a_source_key`).
- **The migration.** Step 20 from 19 and from 18 rewrites no table (`pg_relation_filenode`).

## Mutations

Each was applied, the named test run on a real Postgres 16 server, and the change reverted.

| Mutation | Test that failed |
|---|---|
| The retained rule answers yes for every key | `a_ceiling_naming_another_chains_key_never_takes_that_key`, `a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_below_its_rows_for_nothing` |
| The retained rule's checkpoint read at any seq, not at or below the ceiling | `a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_below_its_rows_for_nothing` |
| The retained rule's checkpoint arm without the signature check | `a_ceiling_naming_another_chains_key_never_takes_that_key` |
| The retained rule's anchor arm without the signature check | `a_ceiling_naming_another_chains_key_never_takes_that_key` (the anchor row in Z's name) |
| The retained rule's anchor arm by `through_seq` | `a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_below_its_rows_for_nothing` |
| The Postgres anchor check of a capped key by seq 0 for `prune_seq` | `a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_below_its_rows_for_nothing` |
| The keys under a ceiling not dropped before the rows are read again | `a_running_node_and_a_started_one_agree_on_a_chains_ceilings` |
| A chain's plan keeps a running node's lower ceiling | `a_running_node_and_a_started_one_agree_on_a_chains_ceilings` |
| A capped key signs ceilings (`own_uncapped_keys` without `!self.ceilings.contains_key`) | `a_retired_or_source_key_signs_no_ceiling_that_counts`, `a_running_node_and_a_started_one_agree_on_a_chains_ceilings` |
| A source store's key signs ceilings (`own_uncapped_keys` without the source check) | `a_retired_or_source_key_signs_no_ceiling_that_counts` |
| A capped key vouches for a tenant's delivery row | `a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_for_no_tenant_delivery` |
| A source store's key vouches for a tenant's delivery row | `a_source_key_vouches_for_nothing_of_a_tenants_own_section` |
| `verify_in` takes a chain named `""` | `a_chain_ceiling_row_verifies_for_its_own_chain_only` |
| The guard without the chain length | `the_runtime_role_cannot_raise_remove_or_move_a_chain_ceiling` |
| The default chain's read without `chain IS NULL` | `another_chains_rows_never_fill_a_chains_read_of_its_ceilings` |
| A chain's read without `chain = $1` | `another_chains_rows_never_fill_a_chains_read_of_its_ceilings` |
| The skip of a key that signed the imported section | `a_chain_ceiling_never_widens_a_source_key` |
| The order of the version 2 payload | `a_chain_ceiling_row_verifies_for_its_own_chain_only` |
| The skip of another chain's key or the store's (`chain_check_kids`) | None: a second layer. Such a key signed no row of the chain, so the retained rule already leaves it out; kept, since a key shared by two chains in error would otherwise be taken |
| The skip of a source store's key | None: a second layer. The retained rule verifies version 2 rows only, which a source store's key never vouches for |
| The retained rule takes a version 1 row (no tenant named) | None: a second layer. A version 1 row is a row of the imported section, whose signers are skipped before, and a version 1 checkpoint of a native chain is refused by the tables |

## Not covered

- **The reviewer ran nothing**: no build, no test, no query on Postgres. The fixes were checked here on a real Postgres 16 server.
- **The keys reload that records a ceiling.** No keys reload of a tenant or of the platform records a ceiling yet; it needs a change unit per chain. Its duty when it drops a key that signed ceilings is stated under SR-Y04.
- **The server's start with real chains.** The name order of a start was taken from `install_chain_keys_on` and reproduced in the tests by giving the chains their keys in both orders; no server was started with several chains' stored rows.
- **Old nodes during the step.** The failure of a schema 19 node's ceiling write after step 20 was read from the code, not run.
- **SQLite and memory** keep no ceilings and were not reviewed for them.
- **A chain pruned past its retired key's rows.** Such a key is left out, logged. No test prunes a chain past every row of a capped key and then restarts.
- **Several nodes.** Each node reads the rows when it puts a trust in force; two nodes that put a trust in force on either side of a new row can differ until the next reload, as for the default chain.
