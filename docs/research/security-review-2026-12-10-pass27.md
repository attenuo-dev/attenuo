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

A second reading read the fixes of the first (SR-266 to SR-274) and found six more (SR-275 to SR-280), none of them a blocker: a key that moved from one chain to another still went to whichever chain was given its keys first, a key that fell out of a chain's trust went unlogged on the server's path, the search for a key's retained row could be filled, a store fault kept a trust the new keys had dropped, the cost of the search was not stated, and two rules had no test. It too ran nothing, and could not confirm the mutation runs of the first round; its findings were checked here the same way.

A third reading read the fixes of the second and found three more (SR-281 to SR-283), none of them a blocker: the fix of SR-275 let a public key merely listed by one chain take a key another chain held under a ceiling, a store fault while a chain's signer was set kept its old trust, and the store's own chain was not covered by the rule's comment. It too ran nothing; its findings were checked here the same way.

A fourth reading read the fixes of the third and found seven more (SR-284 to SR-290), one of them a blocker: a chain's stored ceiling took a key from another chain that listed it and had signed that chain's own rows with it (SR-284, Medium), so a running node and a started one differed and one tenant's real rows read as unsigned. The others: two chains that each held a key under a ceiling were settled by the order they were given their keys, a signer took a key before its trust was checked, a store fault at the signer step kept the old signer, a guard was missing, and three comments and six guards were wrong or unpinned. It too ran nothing; its findings were checked here the same way.

A fifth reading read the fixes of the fourth and found six more (SR-291 to SR-296), one of them a blocker: a chain that merely listed a key another chain held under a ceiling, for instance one pruned past its own rows by that key, was refused whole, so a start in one name order left the tenant with no key (SR-291, Medium). The others: the search behind "used" can be filled, two chains could trust a signer's key at once after a store fault, a refused trust left its signer in force during the server's pass, the store's reliance on the keyring was not stated, and four guards were unpinned. It too ran nothing; its findings were checked here the same way.

A sixth reading read the fixes of the fifth, ran nothing, and found nothing that blocks. Two remarks, not numbered as findings. First, a trust step refused because the plan promotes a key of the imported section (`ChainNotServed`) left the chain signing with a key its own trust lacked while the holder still kept it under its ceiling; the server now sets the signer to none on that refusal too, as it does for a key of another chain. No test pins this case. Second, a row the new signer signs between its signer step and a trust step that is then refused stays in the chain and later counts as the chain having used the key; this needs the operator to have given that chain the private key, so it gives the chain nothing it could not take as a signer, and it is accepted.

## Summary

| Severity | Found | Fixed (here) | Fixed in part (the rest stated) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 4 | 3 (SR-266, SR-284, SR-291) | 1 (SR-292) | 0 | 0 |
| Low | 13 | 10 (SR-267, SR-268, SR-276, SR-281, SR-282, SR-285, SR-286, SR-287, SR-293, SR-294) | 3 (SR-269, SR-275, SR-277) | 0 | 0 |
| Info | 14 | 12 (SR-270, SR-271, SR-273, SR-274, SR-278, SR-280, SR-283, SR-288, SR-289, SR-290, SR-295, SR-296) | 2 (SR-272, SR-279) | 0 | 0 |
| **Total** | **31** | **25** | **6** | **0** | **0** |

SR-269 is fixed for what the store reads; what the later keys reload of a tenant must do before it drops a key that signed ceilings is stated. SR-272 is fixed in the documents; `attenuo store migrate` still does not check for running nodes of an older build. SR-275 is fixed between tenants' chains, with the rule of SR-281 and SR-284; a key the platform takes is still handled by the server's own rule, which refuses or fails the tenant closed (stated). SR-277 is fixed up to a stated bound, past which a retired key counts for nothing (fail closed). SR-279 is stated; the index it would take needs a schema step. SR-292 is stated with its bound and turned fail closed by SR-291's fix.

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-266 | Medium | `with_stored_ceilings` | A chain's stored row could name another chain's key, the platform's or the store's, and a start in name order made it the first chain's, so the owner of that key was refused its own keys | Fixed: a ceiling is given only to a key that signed a retained version 2 row of the chain at or below it |
| SR-267 | Low | Postgres `Trust::delivery` | The arm that let a key under a ceiling vouch for a tenant's delivery row was never reached, and the design said it was | Fixed: on a tenant's chain a key under a ceiling counts for no delivery row; the arm says so and a test pins it |
| SR-268 | Low | ceiling reads | The chain filters of the two reads were called a second layer, but past 4,096 rows they are what keeps one chain's rows from filling another's read | Fixed: both filters pinned by a test past the limit; the limit and what happens past it are stated, and a full read is logged |
| SR-269 | Low | `Trust::apply`, chain trust | After the signer of the lowest row was dropped, a running node kept the lower ceiling and a restarted one took the next row's | Fixed in part: both read the rows, and agree; a key whose rows all stop counting is logged; the later reload's duty is stated |
| SR-270 | Info | guard, `chain` column | The guard and the column could be read as a boundary between tenants | Fixed: the design and the migration's notes say they catch mistakes only |
| SR-271 | Info | `signing_payload_in` | The payload ended in `unwrap_or_default()`, so a failure would have signed and checked an empty payload | Fixed: built from a JSON value, which cannot fail; exact bytes pinned |
| SR-272 | Info | migration 20, documents | A node of schema 19 that keeps running is not stopped by the step | Fixed in part: the changelog and the upgrading guide say to stop old nodes first; `store migrate` does not check |
| SR-273 | Info | tests | Five guards of the change failed no test when removed | Fixed: each is pinned (below) |
| SR-274 | Info | documents | Six places in the design, the module notes, the plan and the changelog said what the code does not do | Fixed |
| SR-275 | Low | `with_stored_ceilings`, `chain_check_kids` | A key chain A used and dropped, later given to chain Z, went to whichever of the two was given its keys first once A stored a ceiling for it; with A first, Z was refused | Fixed in part: a chain given the key as its signer takes it, a chain that only lists it is refused, in either order, logged (SR-281); the platform's keys keep the server's rule |
| SR-276 | Low | `with_stored_ceilings` | A key under a ceiling that fell out of the trust was logged only when the plan held ceilings, which no server path's plan does | Fixed: compared with the trust in force; the log line is asserted |
| SR-277 | Low | `tenant_signed_at_or_below` | The search read one page of 256 rows naming the key; rows the runtime role may insert with any signature could fill it and hide the key's real row at every start | Fixed in part: pages past rows that do not verify, up to 4,096 rows of each table, logged when it stops |
| SR-278 | Info | `chain_apply_trust` | A store fault while a chain's ceilings were read left its old trust in force, after the new signer was set, so a key the new keys dropped stayed trusted | Fixed for the trust step: the chain trusts its signer's key alone until its keys are given again; the signer step since SR-282 |
| SR-279 | Info | ceilings, cost | The work each put-in-force of a chain's trust does under the chains' lock was not stated | Fixed in part: stated in the design; an index on `(tenant, kid)` is left for a schema step |
| SR-281 | Low | `chain_check_kids`, `release_capped_elsewhere` | The fix of SR-275 let a chain that merely listed a key (in its trust, or as a source store's key) take it from a chain that held it under a ceiling, so a public key planted in one chain's keys made another chain's rows read as unsigned | Fixed: only a chain given the key as its signer takes it; one that only lists it is refused, and given in the other order the holder takes it from the list |
| SR-282 | Low | `chain_set_signer` | A store fault while a chain's signer was set returned before the trust step, so the chain kept its old signer and its whole old trust, a key the reload meant to drop included | Fixed: the chain is left trusting its signer's key alone, as in the trust step |
| SR-283 | Info | `chain_check_kids` | Nothing said that the store's own chain may list a key a tenant's chain holds under a ceiling, and which checks hold for it | Fixed: a comment names the server's checks of the platform's keys as the contract |
| SR-280 | Info | tests, design | No test pruned past every row of a capped key then started a node, none admitted a platform key by the retained rule, and the paging of the search was unpinned | Fixed: each has a test; the design says what then happens to the key and to exports it signed |
| SR-284 | Medium | `held_elsewhere`, `take_from_listers`, `chain_apply_trust` | A chain's stored ceiling took a key from another chain that listed it as a retired key and had signed that chain's own rows with it, so those rows read as unsigned; in the other order that chain was refused and left with no key, so a running node and a started one differed | Fixed: a chain that lists a key and signed a retained row of its own with it keeps it in either order, above a chain that holds it under a ceiling |
| SR-285 | Low | `held_elsewhere` | Two chains that each used a key and hold it under a stored ceiling: the first given its keys kept it, so a running node and a started one could differ | Fixed: the chain whose name sorts first keeps it, in either order |
| SR-286 | Low | `chain_set_signer` | A chain given a key as its signer took it from another chain's ceiling before its trust was checked; a trust refused then left the key with neither | Fixed: the key is taken when the signer's trust is put in force |
| SR-287 | Low | `chain_set_signer`, `install_chain_key_on` | A store fault at the signer step left the old signer signing and trusted, the server did not retry, and the design said no key the new keys left out stays trusted | Fixed: the chain is left with no signer and no key; that no fault is retried is stated |
| SR-288 | Info | `take_from_listers` | It lacked the guard on own keys being required that its siblings have, and a reader could see two chains trust a key for a moment | Fixed: guarded, and the other chains give the key up before the taker's trust is put in force |
| SR-289 | Info | comments | The comment of `chain_check_kids` said the store's own chain is not checked (SR-283 repeated it), the server's `install_chain_keys_on` said a tenant's chain trusts no key under a ceiling, and "a public key merely listed proves nothing" did not cover a chain that used the key | Fixed |
| SR-290 | Info | tests | Five guards failed no test or could not be reached, and no server test gave chains with stored ceilings their keys | Fixed: three pinned, one removed, one stated as a second layer; no server test added (stated) |
| SR-291 | Medium | `settle_contested` | A chain that listed a key another chain held under a ceiling, and had no retained row of its own by it (never, or no longer after a prune), was refused whole, so a start with the holder first left the tenant with no key, while the other order only dropped the key | Fixed: that key is left out of the chain's trust, logged, and the rest stands, in either order |
| SR-292 | Medium | `chain_used` | The read behind "used" is the retained search, which gives up after 4,096 rows naming the key; the runtime role may insert that many checkpoints with signatures the key did not make, so a chain that used a key can be made to look as if it did not | Fixed in part: the result is fail closed (the key is left out of that chain, logged); the bound and its cost are stated |
| SR-293 | Low | `set_signer_pg`, `fail_closed` | The signer step trusted the new signer's key at once while another chain held it under a ceiling, and a store fault in the trust step never reached the take, so two chains trusted the key until the holder's next put-in-force | Fixed: the key is trusted only when the trust step takes it, and a fault takes it before the signer-alone trust |
| SR-294 | Low | `install_chain_key_on` | A chain whose trust was refused kept its new signer during the server's pass, so a holder given its keys meanwhile left the key out as another chain's signer, and the refused chain then ended with no key | Fixed: the server sets the signer to none when the trust is refused |
| SR-295 | Info | design, note | "The same whichever chain is given its keys first" did not say the store relies on the keyring between chains with no ceiling; "never two" and "cannot make a chain look as if it used a key" were too strong | Fixed |
| SR-296 | Info | tests | A fault in the "used" read, the guard on own keys being required in `capped_elsewhere`, three chains under ceilings, and the order of `refuse_source_key_promoted` before the take were unpinned | Fixed: three pinned, one stated |

## Findings

### SR-266: another chain's key taken through a stored row (Medium, fixed)

- **What it was.** `with_stored_ceilings` gave a chain a ceiling for any key its stored rows named, if a key the chain trusts for every row signed the row and the key was not already another chain's (`chain_check_kids`, which counts the keys of every chain trust in force, capped ones included). At a start the server gives the chains their keys in name order (`install_chain_keys_on`). So a holder of chain A's current key (or of the runtime credential with that key's signature) could store a row of A naming the key of chain Z, which sorts after A: A took Z's key under a ceiling, and Z's own keys were then refused as another chain's. The same held for the platform chain, whose keys reload checks every tenant's trust (`lock_for_platform_keys`, `crates/attenuo-server/src/tenancy/key_reload.rs:127`). The first version of this note said it held for the store's own key too, which was too much: the store's keys are in force before any tenant's chain is given its keys, and `chain_check_kids` already left them out.
- **Effect.** One tenant could keep another, or the platform, from loading its keys at a start or a takeover, and the order of the chains decided which. Medium: tenancy cannot be turned on yet, and a key of A is needed to sign the row.
- **Fix.** A ceiling is given to a key only if that key signed a retained version 2 checkpoint (`seq` at or below the ceiling) or anchor (`prune_seq` at or below it) of the same chain, verified under that key alone (`trust::tenant_signed_at_or_below`). A key that never signed a row of this chain (another chain's own, the platform's, the store's) so gets nothing from a row naming it, in any order. A key this chain did use and that has since moved to another chain passes this rule; it is SR-275, and since that fix it too ends with the chain that lists it in any order. This is the default chain's rule for its own ceilings (`retained`), made per chain. The other checks are kept: no ceiling for a source store's key, for a key that signed the imported section, or for a key that is another chain's or the store's (`chain_check_kids`). Each row left out is logged with the reason, and the trust is not refused.
- **What remains.** A chain pruned past every row a key signed leaves that key's ceiling nothing to vouch for, so the key is left out; it then has no row to verify either.
- **Tests.** `a_ceiling_naming_another_chains_key_never_takes_that_key` (Postgres: chain A stores rows naming the keys of chains that sort before and after it, the platform's and the store's, and a checkpoint row and an anchor row of A in Z's name with a signature Z never made, added past the guards; A takes none of them in either order, the others each take their own, and A's own retired key still gets its ceiling).

### SR-267: the delivery arm was never reached (Low, fixed)

- **What it was.** `Trust::delivery` let a key under a ceiling vouch for a tenant's delivery row at or below its ceiling. Every caller passes the store's own trust (`deliveries.rs`, `tenant_retention.rs`), whose ceilings are the default chain's, so the arm never ran for a chain's ceilings, and the design's "a delivery's seq" described nothing the code did.
- **Fix.** Delivery rows are signed by the node that recorded them, with the store's key, and are judged under the store's trust. On a tenant's chain a key under a ceiling now counts for no delivery row (`!self.capped(..)`), and the source rule is kept. The doc comment, the design and the changelog say so.
- **Tests.** `a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_for_no_tenant_delivery` (unit): a tenant delivery by a capped key fails, by the chain's own key passes; a default delivery at the ceiling passes and above it fails.

### SR-268: the chain filters past the read limit (Low, fixed)

- **What it was.** The reads take at most 4,096 rows (`CEILING_ROWS_MAX`). `verify_in` keeps another chain's row from counting, but without the `chain` filter such rows still take room in the read. The pull request called the filters redundant, and no test pinned them.
- **Fix.** The limit and what happens past it are stated in the code and the design: rows past it are not read, the keys they would cap are not trusted (fail closed), and a read that comes back full is logged. A holder of the runtime credential can fill a chain's own room and make its retired keys count for less, never for more.
- **Tests.** `another_chains_rows_never_fill_a_chains_read_of_its_ceilings` (Postgres: 4,100 rows of another chain that sort first; the default chain and the chain both still read their own row).

### SR-269: a running node and a restarted one disagreed (Low, fixed in part)

- **What it was.** `Trust::apply` kept a running node's ceiling when it was lower than the stored rows' (the default chain's merge). After the signer of a chain's lowest row was dropped, that row stopped verifying: a restarted node took the next row's ceiling, the running one kept the lower value.
- **Which value is right.** The rows that verify under the chain's keys now. A restart can show nothing else, and a lower value held in one node's memory only is lost at the next start or takeover anyway.
- **Fix.** A chain's plan drops every key under a ceiling first and takes them again from the rows, so a running node, a put-back and a start give the same trust. A key that was under a ceiling and is no longer is logged; the first fix compared with the plan's ceilings only, which a plan from a keys file has none of, so it logged nothing on the server's path (SR-276).
- **What remains.** The later keys reload of a tenant or of the platform, before it drops a key that signed ceilings, must have every key that one keeps under a ceiling signed again by a key that stays, at the lowest ceiling now in force, in the same change. The design (4.8, "Merging") says so. The default chain keeps its running node's lower value, as before.
- **Tests.** `a_running_node_and_a_started_one_agree_on_a_chains_ceilings` (Postgres: two rows at 3 and 6; with the signer of the lower dropped, a running node, a put-back and a second handle all give 6; with the rows removed by the owner, a put-back trusts the key for nothing).

### SR-270: the guard is not a boundary (Info, fixed)

`audit_key_ceilings` has no row-level security, and the runtime role sets its own tenant scope, so it can store a row for any chain whose head it chooses to see. The guard and the `chain` column catch mistakes only. The signatures, `verify_in` and the rule of SR-266 are the defence. The design and the migration's notes now say so plainly. Row-level security was not added: it would stop nothing a holder of the runtime credential cannot get round by setting the scope.

### SR-271: the payload could fall back to empty bytes (Info, fixed)

`signing_payload_in` serialized an array and ended in `.unwrap_or_default()`. Serializing a JSON value of strings and a number cannot fail, so the fallback never ran, but a later change of the types could have made it sign and check an empty payload. The payload is now built from a `serde_json::Value` and written with `to_string`, which has no error to pass on and no panic for such a value. `a_chain_ceiling_row_verifies_for_its_own_chain_only` pins the exact bytes of one row.

### SR-272: a node of schema 19 keeps running after the step (Info, fixed in part)

`attenuo store migrate` runs the steps and checks nothing about running nodes (`crates/attenuo-cli/src/store_cmd.rs:114`). A node of an older build checks `compatible_from` at its start only, so one that keeps running after step 20 goes on serving. Read from the code, not run: its write of a default ceiling names the primary key that step 20 drops (`ON CONFLICT (kid, signer_kid)`), so its keys reload with a drop flag fails. The changelog and the upgrading guide now say to stop every node of an older build before `store migrate`, and that the command does not check.

### SR-273: guards no test pinned (Info, fixed)

Each now fails a named test when removed or weakened (the mutations below):

- `a.prune_seq` in the Postgres check of a tenant's anchor, and `tenant_signed_at_or_below`'s use of it;
- `!self.ceilings.contains_key` in `own_uncapped_keys`;
- the leaving out of a source store's key in `own_uncapped_keys`. Pinned on a real path: a key listed and given as a source store's key signs no ceiling that counts;
- the `""` half of `Some("" | "default")` in `verify_in`, with a correctly signed version 2 row;
- `length(NEW.chain) > 64` in the guard.

### SR-274: what the documents said (Info, fixed)

- The design (4.8 as built) said a capped key vouches for "a delivery's seq" (SR-267), that "a stored row cannot stop a chain's keys from loading" and that a row naming "a key of another chain" is left out by `chain_check_kids` alone (SR-266).
- The module notes of `chain_keys.rs` said "No ceilings".
- The comment of `tenant_checkpoint_as_reference` called a ceiling a seq of the default chain.
- The multi-tenancy plan still listed ceilings per chain as refused.
- The changelog and the migration's description cited a section of the decision record that does not cover ceilings; they now cite the design, section 4.8.

### SR-275: a key that moved between chains went to the first chain given its keys (Low, fixed in part)

- **What it was.** Chain A used key K and dropped it with no ceiling; chain Z was later given K; then A's current key stored a ceiling for K. A's rows signed by K are genuine, so the retained rule of SR-266 takes K. With Z given its keys first, `chain_check_kids` left K out of A; with A first, as a start gives them in name order, A took K under its ceiling and Z was then refused as holding another chain's key. The first round called that skip a second layer, and nothing pinned it.
- **Effect.** The order of a start decided whether Z could load its keys, and on the A-first path the holder of K on Z's side could sign A's rows at or below the ceiling.
- **Fix, as it stands after SR-284 and SR-291.** One order of claims settles K, whichever chain is given its keys first: a chain that signs with K; then a chain that lists K for every row and signed a retained version 2 row of its own with it; then a chain that holds K under a stored ceiling (of two, the one whose name sorts first, SR-285); then a chain that merely lists it, in its trust or as a source store's key. A chain given K as its signer takes it when its trust is put in force (SR-286); a chain whose trust lists K and that used it takes it too; one that merely lists it has that key left out of its trust and keeps its other keys (`settle_contested`, SR-291). In the other order, A's stored ceiling leaves out a key with a stronger claim elsewhere (`held_elsewhere`) and takes one with a weaker claim. The chain that loses K stops trusting it, logged (`take_from_others`), and trusts it again at its next put-in-force once no chain with a stronger claim holds it, as a node that starts would. A mere lister loses the key and keeps its other keys, in either order. The second round's first fix let a lister take K; SR-281 is that.
- **What remains.** The platform's keys keep the server's own rule (`lock_for_platform_keys`, `platform_keys_win`): the default tenant's keys reload is refused while a tenant's chain trusts one of the new keys, under a ceiling or not, and at a takeover such a tenant fails closed and its keys are read again after the platform's, when its ceiling leaves the key out. The store's keys are given before any tenant's at a start. Either way no key is trusted by the platform and a tenant at once; which one keeps it differs between a running node and a start. A key that moved to Z as its signer and that Z later retired but still lists went back to A at A's next put-in-force until SR-284; it now stays with Z.
- **Tests.** `a_key_a_chain_used_goes_to_another_only_as_its_signer` (below, under SR-281).

### SR-276: a key that fell out of the trust went unlogged on the server's path (Low, fixed)

- **What it was.** `with_stored_ceilings` logged a key under a ceiling that no stored row kept any more by comparing with the plan's ceilings. Every server path builds the plan from a keys file (`CheckpointTrust::of_keys`, `crates/attenuo-server/src/state.rs:1827`), which holds no ceiling, so on a running server the key vanished with no log.
- **Fix.** The keys under a ceiling before are the plan's and those of the chain's trust in force (when its ceilings are that chain's); a key among them that the new trust neither caps nor lists is logged.
- **Tests.** `a_key_that_falls_out_of_a_chains_trust_is_logged` (Postgres, with plans built from keys files as the server builds them: the signer of the row that kept the key is dropped, and the log line naming the key is asserted).

### SR-277: the search for a key's retained row could be filled (Low, fixed in part)

- **What it was.** `tenant_signed_at_or_below` read the 256 newest rows naming the key, at or below the ceiling, and gave up. The tenant checkpoint guard lets the runtime role insert a checkpoint at any retained seq that has none, with the true hash and any key and signature. 256 such rows naming K above K's newest real row hid it at every start and reload, logged with a reason that blamed the key.
- **Fix.** The search pages past rows that do not verify, a page of 256 at a time, up to 4,096 rows of each table (`RETAINED_SCAN_MAX`). When it stops there it is logged, saying rows with signatures the key did not make may fill it, and the key is left out (fail closed). The design states the bound, and that the later reload should record a ceiling at the seq of the key's newest row that verifies, so no seq lies between them.
- **What remains.** A holder of the runtime credential who fills more than 4,096 seqs between the two still makes the key count for nothing, never for more. No test reaches that bound (it takes a chain of more than 4,096 entries).
- **Tests.** `rows_naming_a_key_it_did_not_sign_never_hide_the_row_it_did` (Postgres: about 300 rows naming K with a signature it never made, above its real checkpoint; K keeps its ceiling, and its checkpoint counts).

### SR-278: a store fault kept the trust the new keys dropped (Info, fixed for the trust step; the signer step in SR-282)

- **What it was.** The server sets a chain's signer, then gives its trust. A store fault while the trust read the chain's ceilings returned before anything was put in force, so the chain kept its old trust beside its new signer: a key the reload meant to drop stayed trusted until the next reload.
- **Which behaviour is right.** Fail closed. Keeping the old trust trusts keys the operator just took away. Undoing the signer change would leave the chain signing with a key the new keys no longer name. The chain is given a trust of its signer's key alone, the fault is answered and logged, and the rows other keys signed read as unsigned until the keys are given again.
- **Tests.** `a_store_fault_while_a_chains_keys_are_given_leaves_it_its_signer_alone` (Postgres: the ceilings table renamed away by the owner; the put-in-force fails, the chain trusts its new signer alone, the retired key is gone; with the table back, the keys given again are in force).
- **Who can cause it.** Whoever can make the store fail at that moment can so drop every key of a chain but its signer until its next reload: fail closed, logged, a denial of the same kind as a store outage, which is accepted. The runtime role cannot do it by locking the tables these reads take (SR-282).

### SR-279: the cost of the search was not stated (Info, fixed in part)

Each time a chain's trust is put in force, under the lock that holds the chains' keys still, the store reads up to 4,096 ceiling rows of the chain and checks each signature, and for each key admitted so far searches the chain's checkpoints and anchors at or below its ceiling that name it. No index covers `kid`, so a key with no row walks every retained row of the chain at or below the ceiling. The design (4.8, "Cost") says so. An index on `(tenant, kid)` of `tenant_checkpoints` would make the search a probe; it needs a schema step and is not added here.

### SR-280: two rules with no test, and the pruned chain (Info, fixed)

- **A chain pruned past a key's rows.** After a prune past every checkpoint and anchor a key signed, the boundary checkpoint included, its ceiling has nothing to vouch for, and the key is left out, logged, on the running node at its next put-back and on a node that starts. An export made before the prune carries the checkpoints the key signed (an export reads the checkpoints that verify under the chain's trust then, `chain_checkpoints_between`), and `attenuo audit verify --file` checks a file under the JWKS it is given, not the store's ceilings, so the file still verifies with a JWKS that holds the key. The design says so. Test: `a_chain_pruned_past_a_retired_keys_rows_no_longer_trusts_it` (a prune whose boundary checkpoint the key signed keeps it; the next prune past it drops it on a node that starts, logged, and on a put-back).
- **The platform chain.** `the_platform_chain_keeps_a_retired_key_it_used_under_its_ceiling`: a key the platform chain used keeps its ceiling, a key it never used is left out.
- **The paging of the search.** Pinned by SR-277's test.

### SR-281: a listed public key took a key another chain held under a ceiling (Low, fixed)

- **What it was.** The second round's fix of SR-275 released a key from every chain that held it under a ceiling as soon as another chain was given it in any way, listed in its trust or as a source store's key included (`plan.kids()` holds the source keys). K is A's retired key under a ceiling, and its public key is public. Placed among Z's retired keys, it passed the keyring's contest (A's file no longer lists K), Z's trust was put in force, and A stopped trusting K at once: A's checkpoints and anchors K signed at or below the ceiling read as unsigned until A's next put-in-force or a start. The server's keyring rule is the opposite (`crates/attenuo-server/src/tenancy/keys.rs`, module notes): a public key planted among a tenant's retired keys refuses that tenant, never the one that signs with it.
- **Fix.** The release runs only when a chain is given K as its signer (`chain_set_signer`), which proves it holds the private key; there, a key another chain holds only under a ceiling is no clash. `chain_apply_trust` counts every key of every other chain, keys under a ceiling included, so a chain that lists K while another holds it under a ceiling is refused with `KeyOfAnotherChain`, and the holder keeps it. In the other order the holder takes K from the list (SR-275). Since SR-286 the release runs when the signer's trust is put in force, and since SR-284 a chain that lists K and signed a retained row of its own with it takes K too. The server's install loop still settles: it sets each tenant's signer, then its trust, retries a tenant refused with `KeyOfAnotherChain` after the others, and gives a tenant still refused no keys (`install_chain_keys_on`); a key that moves from one tenant to another as its signer in one change of the keyring is refused while the old owner still lists it, and taken on the retry once the old owner's new keys are in force, under a ceiling of its or not.
- **Tests.** `a_key_a_chain_used_goes_to_another_only_as_its_signer` (Postgres: with A first, Z listing K in its trust or as a source store's key is refused and A keeps K; with Z first, A takes K from Z's list, logged; as Z's signer, A first, A stops trusting K at the signer change, logged; Z first, A leaves K out, logged; the end states of A are equal across orders; once Z drops K, A's next put-in-force and a node that starts agree).

### SR-282: a store fault while the signer was set (Low, fixed)

- **What it was.** The server calls `chain_set_signer`, then `chain_apply_trust`. The first reads the keys of the chain's imported section; a store fault there returned before the second ran, so the chain kept its old signer and its whole old trust, a key the reload meant to drop included. The fail-closed rule of SR-278 covered the second step only.
- **Fix.** A fault in the signer step left the chain trusting its signer's key alone, as one in the trust step does, with the signer it had. That signer may be a key the new keys dropped; since SR-287 the chain is left with no signer and no key instead.
- **Who can cause it.** On `chain_meta`, `tenant_checkpoints` and `tenant_audit_anchors` the runtime role holds `SELECT` and `INSERT` only. Postgres takes a lock that stops a read (`ACCESS EXCLUSIVE`) only for a role with `UPDATE`, `DELETE` or `TRUNCATE` on the table (or `MAINTAIN` from version 17), so the runtime role cannot hold these reads up; the test checks that `LOCK TABLE ... IN ACCESS EXCLUSIVE MODE` is refused to it on each of the three. The prune role holds `DELETE` on `tenant_checkpoints`, so a holder of the prune credential can (read from the grants, not run). Any store outage can too. The outcome is SR-278's: fail closed, logged.
- **Tests.** `a_store_fault_while_a_chains_signer_is_set_leaves_it_no_key` (named for SR-287's rule; Postgres: `chain_meta` renamed away by the owner; the signer change fails, the retired key is gone; with the table back, the signer and keys given again are in force).

### SR-283: the store's own chain and keys under a ceiling (Info, fixed)

The fix added a comment at `chain_check_kids` saying it is not run for the store's own chain. That was wrong (SR-289): the store's steps for its own signer and trust run it for the default tenant, and it refuses a key a tenant's chain holds under a ceiling, as the server's checks of the platform's keys (`lock_for_platform_keys`, `platform_keys_win`) do. The comment now says so.

### SR-284: a key a chain listed and used was taken by another chain's ceiling (Medium, fixed)

- **What it was.** Chain A used key K, dropped it, and holds a stored ceiling for it. K is given to chain Z as its signer, so A stops trusting it. Z signs rows with K, moves on to K3, and keeps K listed as a retired key. At A's next put-in-force, `held_elsewhere` found nothing (Z's signer is K3, and Z holds K with no ceiling), so A took K and `take_from_listers` dropped it from Z: Z's real rows read as unsigned. After a restart in name order A took K first, Z's trust was refused (`KeyOfAnotherChain`), and the install loop left Z with no key at all. A running node and a started one differed. The same held with the names swapped. The rule of SR-281 treated every chain that lists K with no ceiling as one that merely lists it, though Z had shown the private key by signing its own rows.
- **Effect.** One tenant's retired key that another tenant had used before it could make that tenant's rows read as unsigned on a running node, or leave it with no keys after a restart. Medium: tenancy cannot be turned on yet, and it needs a key that moved from one tenant to another after the first had used it.
- **Fix.** The claims are ordered, the same in either order: a chain that signs with K; then a chain that lists K for every row and signed a retained version 2 row of its own chain with it; then a chain that holds K under a stored ceiling; then a chain that merely lists it. `held_elsewhere` answers "held" when another chain lists K and used it, so such a key is never taken from it. When a chain's trust lists K and another chain holds K under a ceiling, `chain_apply_trust` takes K if this chain used it, and the holder stops trusting it, logged; if it did not, the trust was refused as before (`settle_contested`; since SR-291 the key is left out instead). The read of a chain's rows for this (`chain_used`, the retained rule up to the chain's head) runs only when a chain lists a key another chain holds under a ceiling, and a store fault in it fails closed like the other reads. A key listed both for every row and as a source store's key vouches for no row of the chain's own section, so it counts as merely listed.
- **The runtime role cannot fake "used".** A row counts only when it verifies under K alone, over bytes that name the chain; the runtime role can insert a row that names K with any signature, never one K made. A holder of K itself can, and is a signer in all but name. The reverse is possible up to a bound (SR-292).
- **Tests.** `a_key_a_chain_lists_and_used_stays_with_it_in_either_order` (Postgres: the scenario above, run with the capping chain's name first and then with the lister's; on the running node, on a node given the capping chain first and on one given the lister first, both chains' trusts and the rows that count are equal; the lister keeps K and its row signed by K counts; a key listed as a source store's key too is refused). The mere lister is still refused or stripped: `a_key_a_chain_used_goes_to_another_only_as_its_signer`.

### SR-285: two chains that each held a key under a ceiling (Low, fixed)

- **What it was.** Two chains that each used K and hold a stored ceiling for it, and neither lists it: the first given its keys kept K, so a running node (in the order the reloads came) and a started one (in name order) could differ.
- **Fix.** The chain whose name sorts first keeps K, in either order: `held_elsewhere` leaves K out when another chain holds it under a ceiling and that chain's name sorts first, and takes it, logged, from one whose name sorts after. The tie-break needs only the names, which every node has. The design says not to reuse a key across tenants: the rule only decides which chain loses the rows the key signed.
- **Tests.** `a_key_another_chain_holds_capped_or_the_stores_is_left_out` (Postgres: with A first, B leaves K out; with B first, A takes it from B, logged, and both end states are equal; the rows of B that K signed, read before the take, no longer count after it).

### SR-286: a signer took a key before its trust was checked (Low, fixed)

- **What it was.** `install_chain_key_on` sets a chain's signer, then its trust. `chain_set_signer(Z, K)` took K from chain A's ceiling at once; when Z's trust was then refused for another key, the server left Z with no key, and A stayed without K until its next put-in-force.
- **Fix.** The signer step only lets K through (a key another chain holds only under a ceiling is no clash for a signer). The key is taken when Z's trust is put in force (`settle_contested`, with `take_from_others`), after every check of that trust passed. Until then, and when that trust is refused, A keeps K.
- **Tests.** `a_chain_whose_trust_is_refused_takes_no_key_as_its_signer` (Postgres: A keeps K while only Z's signer is set and when Z's trust is refused for the store's key, its rows still count, and it keeps K after the server leaves Z with no key). `a_key_a_chain_used_goes_to_another_only_as_its_signer` checks that A loses K once Z's trust is put in force, logged.

### SR-287: a store fault at the signer step kept the old signer (Low, fixed)

- **What it was.** After SR-282, a store fault in `chain_set_signer` left the chain signed by its old signer and trusting that key alone. The server's `install_chain_key_on` then skipped the trust step and answered `true`, so nothing retried, and the old signer, which the new keys may have dropped, stayed in force. The design said no key the new keys left out stays trusted, which was false for that one.
- **Fix.** A fault in the signer step leaves the chain with no signer and no key (fail closed): not the new signer, which was not checked, and not the old one. The server does not retry a store fault (the loop retries only a refusal for another chain's key); the chain stays so until its next keys reload, a takeover or a start. `install_chain_key_on` and the design say so, and the design's sentence is corrected.
- **Tests.** `a_store_fault_while_a_chains_signer_is_set_leaves_it_no_key` (Postgres: no key trusted, no signer, no checkpoint counts; with the table back, the signer and keys given again are in force).

### SR-288: the guard and the moment between two chains (Info, fixed)

`take_from_listers` lacked the check that own keys are required, which its siblings have; before own keys are required a key is not one chain's alone. It now has it (`take_from_others`). It also ran after the taker's trust was put in force, and readers do not hold the chains' lock (`changing`), so for a moment a reader could see two chains trust K. The other chains now give the key up first: in the moment between, a reader may see no chain trust it (fail closed). "Never two" was not yet true of a signer's key (SR-293). Test: `before_own_keys_are_required_a_ceiling_takes_no_key_from_another_chain`. The order itself is not pinned: it shows only to a reader racing the put-in-force.

### SR-289: three comments (Info, fixed)

- The comment of `chain_check_kids` (and SR-283) said the store's own chain is not checked; for the default tenant the store's own signer and trust steps run it and refuse a key a tenant's chain holds under a ceiling. The comment now says that, and that it is the strict check of the steps that only plan, while the steps that put keys in force apply SR-284's order.
- The server's `install_chain_keys_on` said a tenant's chain trusts exactly its own keys with no ceiling; on Postgres it also trusts a key it dropped up to a ceiling stored for its chain.
- "A public key merely listed proves nothing" did not cover a chain that lists a key and signed its own rows with it (SR-284); the design and the code comments now name that case.

### SR-290: unpinned guards (Info, fixed)

- The skip of another chain's signer in `take_from_listers` could not be reached (a key that is another chain's signer refuses the trust or is left out before it is taken); it is removed.
- `drop_key` forgetting the signatures it checked, and its bump of the trust's generation: not pinned, and a second layer for the reads tests reach. SR-285's test reads the losing chain's rows before and after the drop, and they stop counting with or without either, since every read of a tenant's checkpoint or anchor first asks whether the trust still holds the key (`vouches_in_tenant_chain`), and it no longer does. The one read that skips that question, the rollback check's reference row (`tenant_checkpoint_as_reference`), is not reached by a test after a drop, and the bump matters only to a check in flight while the key is dropped.
- `drop_key` removing a source store's key: pinned by `a_key_a_chain_used_goes_to_another_only_as_its_signer` (Z lists K as a source store's key and is given its keys first).
- A refused signer's trust leaves another chain's key under a ceiling alone: SR-286's test.
- `fail_closed` for a chain never given keys: `a_store_fault_for_a_chain_never_given_keys_leaves_it_trusting_nothing` (its rows, signed by the store's key, no longer count).
- `drop_capped` is removed: `drop_key` does its work.
- No server test of `install_chain_keys_on` with stored ceilings was added: the server's cluster tests do not store chain ceilings, and the store's tests give the chains their keys in both orders as the loop does.

### SR-291: a mere lister was refused whole (Medium, fixed)

- **What it was.** `settle_contested` refused a chain's whole trust (`KeyOfAnotherChain`) when it listed a key another chain held under a ceiling and had no retained row of its own signed by it. A chain that had used the key, and was then pruned past every row it signed, is such a chain. At a start in name order with the holder first, the install loop left that tenant with no key at all; with the other order it only lost the key from its list. A running node and a started one could so differ by a whole tenant.
- **Fix.** Such a key is left out of the chain's trust, logged, and the rest of the plan stands. Both orders end the same: the lister without the key, with its other keys, and the holder with the key. The refusal stays where it was before schema 20: a key that is the store's, another chain's signer, or listed by another chain with no ceiling.
- **Tests.** `a_lister_pruned_past_a_keys_rows_loses_only_that_key_in_either_order` (Postgres: a chain that signed with the key, kept it listed and was pruned past its rows; with each name sorting first, the running node, a node given the holder first and one given the lister first end with equal trusts and rows, and the lister keeps its signer). `a_key_a_chain_used_goes_to_another_only_as_its_signer` now expects the key left out, logged, in the trust and as a source store's key, with the same end state as the other order.

### SR-292: the search behind "used" can be filled (Medium, fixed in part)

- **What it was.** `chain_used` is the retained search up to the chain's head, which gives up after 4,096 rows naming the key in each table. The tenant checkpoint guard lets the runtime role insert a checkpoint at any retained seq that has none, with the true hash and any key and signature (SR-277). 4,096 such rows naming K above K's newest real row of a chain make that chain look as if it never used K.
- **Effect, with SR-291's fix.** The chain then merely lists K: K is left out of its trust, logged (and the search logs that it was full), the chain holding K under a ceiling keeps it, and the chain's rows K signed read as unsigned. Fail closed: no chain trusts a key it did not use. It costs the runtime credential, 4,096 free retained seqs above the key's row (a chain with that many entries since the key's last checkpoint), and rows the runtime role cannot delete again, each a checkpoint that fails its signature.
- **What remains.** The bound itself; the design and this note state it. The reverse, a chain made to look as if it used a key, is not possible: a row counts only when it verifies under the key.

### SR-293: two chains trusted a signer's key at once (Low, fixed)

- **What it was.** `set_signer_pg` added the new signer's key to the chain's trust at once, while another chain still held it under a ceiling; the take came only at the trust step. When that step ended in a store fault (`fail_closed`, which also covers a chain the store does not serve), `take_from_others` was never reached, and both chains trusted the key until the holder's next put-in-force.
- **Fix.** While another chain holds the key under a ceiling (and own keys are required), the signer step does not trust it; the trust step takes it from the holder and then trusts it. A store fault on the way takes the signer's key from the holder before the signer-alone trust is put in force. A refusal leaves the holder the key and the chain does not trust it. Until its trust is put in force, a checkpoint the new signer signs for its chain reads as unsigned (fail closed).
- **Tests.** `a_store_fault_after_a_signer_takes_a_capped_key_leaves_it_one_holder`; `a_chain_whose_trust_is_refused_takes_no_key_as_its_signer` now checks that the refused chain does not trust the key after the signer step and after the refusal.

### SR-294: a refused trust left its signer in force (Low, fixed)

- **What it was.** A start with the refused signer's tenant sorting before the holder's: `chain_set_signer(Y, K)` succeeded, Y's trust was refused for another key, and Y kept K as its signer while the loop went on. The holder was given its keys next, `held_elsewhere` found K to be another chain's signer, and the holder left K out. Y ended with no key, and the holder without K.
- **Fix.** `install_chain_key_on` sets the chain's signer to none as soon as its trust is refused (the loop retries it anyway). The design's sentence "a trust refused then leaves the holder the key" now holds for the server's path.
- **Tests.** `a_tenant_whose_chain_trust_is_refused_signs_with_nothing_meanwhile` (server: the trust step refused for a key another tenant signs with; the call answers `false` and the chain has no signer). The store side is `a_chain_whose_trust_is_refused_takes_no_key_as_its_signer`.

### SR-295: what the order of claims relies on (Info, fixed)

The design said the order of claims is the same whichever chain is given its keys first. That holds against a chain that holds the key under a ceiling. Between chains with no ceiling the store keeps the rule of before schema 20: a key one chain lists for every row or signs with refuses another chain that lists it or is given it as its signer, whichever comes second, and the keyring settles such a key. The design now says so, and corrects "never two" (SR-293) and "cannot make a chain look as if it used a key" (SR-292).

### SR-296: unpinned guards (Info, fixed)

- A store fault in the "used" read fails the chain closed, not as a key merely listed: `a_store_fault_while_a_chains_use_of_a_key_is_read_fails_it_closed`.
- The guard on own keys being required in `capped_elsewhere`: `before_own_keys_are_required_a_ceiling_takes_no_key_from_another_chain` now gives the lister its keys again after the holder.
- Three chains under ceilings: `of_three_chains_holding_a_key_under_a_ceiling_the_first_by_name_keeps_it` (four orders, equal end states).
- `refuse_source_key_promoted` runs before `take_from_others`, so a refused promotion takes nothing: not pinned. It needs an imported chain whose source key is also contested; the order is plain in `chain_apply_trust`.

## Tried and held

- **Rows of one chain for another.** A row of chain A read for chain B, a version 1 row read for a chain and a version 2 row read for the default chain are each refused, run as the superuser past row-level security (`a_chain_ceiling_counts_for_its_own_chain_only`).
- **The runtime role.** It cannot update, move, delete or truncate a row, and cannot insert one for a head it cannot see, for the default chain under a name, or for a chain named longer than a tenant may be (`the_runtime_role_cannot_raise_remove_or_move_a_chain_ceiling`).
- **Source keys.** A ceiling never widens a source store's key (`a_chain_ceiling_never_widens_a_source_key`).
- **The migration.** Step 20 from 19 and from 18 rewrites no table (`pg_relation_filenode`).
- **A row that cannot be read (fourth reading, read from the code).** No row the runtime role may insert makes `ceiling_of`, `tenant_checkpoint_of` or `tenant_anchor_of` fail before its signature is checked, so none can make every reload of a chain fail closed. `ceiling_of` reads typed columns and saturates the ceiling; the tables' types and checks and the insert guards of `tenant_checkpoints` (a seq at or below the head, the true hash of an existing row) and `tenant_audit_anchors` (seqs in range, the boundary row's checkpoint) keep every column in range, and a `chain_meta` row the runtime role may add is of the native form only.
- **A pruned ceiling brought back (fourth reading, read from the code).** The runtime role cannot put back a checkpoint K signed after a prune deleted it: the prune deletes the chain row the checkpoint is over, so a checkpoint inserted again fails the guard's check of the true hash; the role has no `DELETE` to clear a seq first, and `(tenant, seq)` is unique. An anchor inserted again needs a prune record at the current head written in the same transaction, which a saved anchor does not have.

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
| The skip of a key another chain lists or the store's (`chain_check_kids`) | First round: none, and the note called it a second layer. It is not: a key the chain used and that moved to another chain passes the retained rule (SR-275). Now `a_key_a_chain_used_goes_to_another_only_as_its_signer` (below) |
| The skip of a source store's key | None. The retained rule builds its keys without the source mark, so a version 2 row a source store's key signed would pass it; the skip is harmless to lose all the same, since the trust keeps the mark and the mark wins (`vouches_in_tenant_chain`): such a key under a ceiling vouches for no version 2 row |
| The retained rule takes a version 1 row (no tenant named) | None: a second layer. A version 1 row is a row of the imported section, whose signers are skipped before, and a version 1 checkpoint of a native chain is refused by the tables |

The second reading's fixes (run against the moved-key test as it then stood, `a_key_that_moved_to_another_chain_is_trusted_by_that_chain_alone`; SR-281 replaced it with `a_key_a_chain_used_goes_to_another_only_as_its_signer` and removed the release on the trust path):

| Mutation | Test that failed |
|---|---|
| `chain_check_kids` counts another chain's key under a ceiling as a clash again | `a_key_that_moved_to_another_chain_is_trusted_by_that_chain_alone` |
| No release when a chain is given the key as its signer | `a_key_that_moved_to_another_chain_is_trusted_by_that_chain_alone` |
| No release when a chain is given the key in its trust | `a_key_that_moved_to_another_chain_is_trusted_by_that_chain_alone` (the release itself was removed by SR-281) |
| The release drops nothing (`drop_capped` never called) | `a_key_that_moved_to_another_chain_is_trusted_by_that_chain_alone` |
| The skip of a key another chain lists removed from `with_stored_ceilings` | `a_key_that_moved_to_another_chain_is_trusted_by_that_chain_alone` |
| The log compares with the plan's ceilings only, not the trust in force | `a_key_that_falls_out_of_a_chains_trust_is_logged` |
| The retained search reads one page of checkpoints | `rows_naming_a_key_it_did_not_sign_never_hide_the_row_it_did` |
| A store fault keeps the trust in force | `a_store_fault_while_a_chains_keys_are_given_leaves_it_its_signer_alone` |
| The retained rule answers yes for every key (again, with the new tests) | `the_platform_chain_keeps_a_retired_key_it_used_under_its_ceiling`, `a_chain_pruned_past_a_retired_keys_rows_no_longer_trusts_it`, and the two of the first round |

The third reading's fixes:

| Mutation | Test that failed |
|---|---|
| A chain that lists a key another holds under a ceiling not refused (`chain_check_kids` without those keys) | `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| The second round's rule put back: that refusal removed and the release run on the trust path | `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| The release run on the trust path with the refusal kept | None: equivalent. The refusal comes first, so no key another chain holds under a ceiling reaches the release |
| No release when a chain is given the key as its signer | `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| A chain that lists the key keeps it when the holder is given its keys (`take_from_listers` drops nothing) | `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| A stored ceiling takes a key that is another chain's signer | `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| A stored ceiling takes a key under another chain's ceiling | `a_key_another_chain_holds_capped_or_the_stores_is_left_out` |
| A stored ceiling takes the store's key | `a_key_another_chain_holds_capped_or_the_stores_is_left_out` |
| A store fault at the signer step keeps the trust in force | `a_store_fault_while_a_chains_signer_is_set_leaves_it_its_signer_alone` |

In the first run of this table, two rows also failed `a_chain_pruned_past_a_retired_keys_rows_no_longer_trusts_it`, which neither mutation reaches: its captured log was empty. The cause was in the tests' log capture, not the store. With one dispatcher registered, `tracing-core` judges a callsite first reached on another thread by that thread's default, which in the tests has none, and caches it as never wanted. Another test reaching the same `warn!` first while the capture ran dropped the event. The capture now keeps a second dispatcher registered; `a_capture_sees_an_event_whose_site_another_thread_reached_first` fails without that and passes with it. The two rows were run again and fail only the test named.

The fourth reading's fixes:

| Mutation | Test that failed |
|---|---|
| A chain that merely lists a key another holds under a ceiling not refused (`settle_contested` takes it) | `a_key_a_chain_lists_and_used_stays_with_it_in_either_order`, `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| A chain that lists a key and used it never counted as having used it | `a_key_a_chain_lists_and_used_stays_with_it_in_either_order` |
| A key listed as a source store's key too counted as used | `a_key_a_chain_lists_and_used_stays_with_it_in_either_order` |
| A signer not taking the key by being the signer | `a_key_a_chain_lists_and_used_stays_with_it_in_either_order`, `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| No key counted as held under another chain's ceiling at the trust step (`capped_elsewhere` empty) | `a_key_a_chain_lists_and_used_stays_with_it_in_either_order`, `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| The signer left out of the keys checked against another chain's ceiling | `a_key_a_chain_used_goes_to_another_only_as_its_signer` (once its plan did not list the signer's key; first run: none) |
| A stored ceiling takes a key another chain lists and used (`held_elsewhere` without that read) | `a_key_a_chain_lists_and_used_stays_with_it_in_either_order` |
| The tie-break between two ceilings reversed | `a_key_another_chain_holds_capped_or_the_stores_is_left_out` |
| No chain gives up a key taken (`take_from_others` not called) | `a_key_a_chain_lists_and_used_stays_with_it_in_either_order`, `a_key_a_chain_used_goes_to_another_only_as_its_signer`, `a_key_another_chain_holds_capped_or_the_stores_is_left_out` |
| `take_from_others` without the check that own keys are required | `before_own_keys_are_required_a_ceiling_takes_no_key_from_another_chain` |
| A fault at the signer step leaves the old signer | `a_store_fault_while_a_chains_signer_is_set_leaves_it_no_key` |
| `drop_key` leaves a source store's key | `a_key_a_chain_used_goes_to_another_only_as_its_signer` |
| `fail_closed` puts nothing in force | `a_store_fault_for_a_chain_never_given_keys_leaves_it_trusting_nothing`, `a_store_fault_while_a_chains_keys_are_given_leaves_it_its_signer_alone`, `a_store_fault_while_a_chains_signer_is_set_leaves_it_no_key` |
| `drop_key` keeps the signatures it checked | None: a second layer (SR-290) |
| `drop_key` does not bump the generation | None: a second layer (SR-290) |

The fifth reading's fixes:

| Mutation | Test that failed |
|---|---|
| A key merely listed refuses the whole trust again | `a_key_a_chain_lists_and_used_stays_with_it_in_either_order`, `a_key_a_chain_used_goes_to_another_only_as_its_signer`, `a_lister_pruned_past_a_keys_rows_loses_only_that_key_in_either_order` |
| A key merely listed kept in the trust | `a_key_a_chain_used_goes_to_another_only_as_its_signer`, `a_key_a_chain_lists_and_used_stays_with_it_in_either_order`, `a_lister_pruned_past_a_keys_rows_loses_only_that_key_in_either_order` |
| A key merely listed as a source store's key kept there | `a_key_a_chain_used_goes_to_another_only_as_its_signer`, `a_key_a_chain_lists_and_used_stays_with_it_in_either_order` |
| The signer step trusts a key another chain holds under a ceiling | `a_chain_whose_trust_is_refused_takes_no_key_as_its_signer` |
| That check of the signer step without the guard on own keys being required | `before_own_keys_are_required_a_ceiling_takes_no_key_from_another_chain` (once it gave a signer such a key; first run: none) |
| `fail_closed` does not take the signer's key from the holder | `a_store_fault_after_a_signer_takes_a_capped_key_leaves_it_one_holder` |
| A fault in the "used" read taken as "not used" | `a_store_fault_while_a_chains_use_of_a_key_is_read_fails_it_closed` |
| `capped_elsewhere` without the guard on own keys being required | `before_own_keys_are_required_a_ceiling_takes_no_key_from_another_chain` |
| The server leaves a refused trust's signer in force | `a_tenant_whose_chain_trust_is_refused_signs_with_nothing_meanwhile` (server) |

## Not covered

- **The reviewer ran nothing, in any of the five readings**: no build, no test, no query on Postgres, and it could not confirm the mutation runs. The fixes and the mutations were run here on a real Postgres 16 server.
- **The keys reload that records a ceiling.** No keys reload of a tenant or of the platform records a ceiling yet; it needs a change unit per chain. Its duty when it drops a key that signed ceilings is stated under SR-269.
- **The server's start with real chains.** The name order of a start was taken from `install_chain_keys_on` and reproduced in the tests by giving the chains their keys in both orders; no server was started with several chains' stored rows.
- **Old nodes during the step.** The failure of a schema 19 node's ceiling write after step 20 was read from the code, not run.
- **SQLite and memory** keep no ceilings and were not reviewed for them.
- **Several nodes.** Each node reads the rows when it puts a trust in force; two nodes that put a trust in force on either side of a new row can differ until the next reload, as for the default chain.
- **The server's contest for keys.** The contest logic of `key_reload.rs` and `judge_before_keys` were not read for ceilings. A chain with a key under a ceiling always differs from its keys file, so `judge_before_keys` judges it at every takeover.
- **The cluster digests.** Whether the digests that compare nodes' keys include the keys under a ceiling was not checked.
- **Files not read for this change:** `privileges.rs` and `row_security_ready`, the scan functions of `trust.rs` other than the retained search, `tenant_retention.rs`, `cluster.rs` and `cluster_status.rs`.
- **Export and archive verification** were traced only as far as SR-280 states.
- **The search bound.** No test fills more than 4,096 seqs to reach `RETAINED_SCAN_MAX`, and no test fills the anchor half of the search past one page.
