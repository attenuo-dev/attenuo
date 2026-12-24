# SAML and SCIM for console operators: plan

- Status: proposed, with [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md). The owner's answers are recorded there (2026-12-22). PR 1, the bridge guide, is merged. PR 2, the store part of the SCIM endpoint, is built. PR 3, the config and the login rule, PR 4, the calls for accounts, and PR 5, the calls for groups, are built. A start accepts `[admin_ui.scim]`, as experimental. The documents of PR 6 are written. One provider was tried, authentik 2026.11.1. A trial with a commercial one waits for test accounts.
- Date: 2026-12-22. Base: schema 21.
- Shape: no SAML in attenuo, a tested bridge guide instead; a small SCIM endpoint that can block a console account and end its sessions, lift that block, or end the sessions of a person who leaves a group, and can never give a role; off by default.
- Builds on: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 9 and PR 14 to PR 16 of the [multi-tenancy plan](multi-tenancy-plan.md) (console sign-in, sessions, step-up, revocation).

The plan follows the owner's answers. The facts about SCIM that PR 2 and PR 4 rely on were checked against RFC 7643 and RFC 7644, and the ADR lists them with their sections. It also lists what Entra ID and Keycloak do, from their own pages, and what is from memory and not checked: each PR checks the facts it relies on. New names (config keys, tables, codes, routes) were proposals; the references have those that were built.

## 1. What each step touches

| Part | Where today | Becomes | PR |
|---|---|---|---|
| Offboarding steps | `docs/guides/admin-console.md`, "Change who has which role" | a checklist that also covers static tokens and a bridge | 1 |
| Console sign-in against a real provider | none (test providers only) | Keycloak, by a local script | 1 |
| Operator list | none | table `console_accounts`, and `console_scim_state` for the change counter and the join settings | 2 |
| Groups | none | tables `console_groups`, `console_group_members` | 2 |
| Session rows | `console_sessions` (`crates/attenuo-audit/src/sqlite/console.rs`, `postgres/migrations.rs`) | two more columns, `external_id` and `client_id` | 2 |
| Session store trait | `ConsoleSessionStore` (`crates/attenuo-audit/src/console.rs`) | the account check in `console_finish_sign_in` and `console_step_up_session`; a trait of its own for accounts and groups, `ConsoleAccountStore` | 2 |
| Sign-in and step-up | `finish_login`, `finish_step_up` (`crates/attenuo-server/src/console_oidc/mod.rs`) | read `join_claim`, apply the account rule and the change counter | 3 |
| Listeners | main, admin, console, metrics, forwarded certificates | one more, for SCIM only | 3, 4 |
| Audit names | `PLATFORM_TOOLS` (`crates/attenuo-server/src/routes/mod.rs`) | the `admin.console.accounts.*` names, then `admin.console.groups.*` | 4, 5 |

## 2. Rules for every PR

- With `[admin_ui.scim]` absent, every route, record and cookie is as before.
- `[admin_ui.scim]` was refused at start until PR 5, and tests turned it on through a test-only constructor. Since PR 5 a start accepts it.
- **One schema change.** All of it is in PR 2. Its number is assigned when it lands, and no other schema change may be in work at that time.
- `Refs: ADR-0045` in each commit.
- No token-shaped text in tests or docs. Tokens are made at run time.
- Race tests use hooks, not sleeps.
- Each mutation is applied by hand, the named test fails, and the change is taken back. It is never committed.
- A security-marked PR gets its own written pass under `docs/research/`, linked from `docs/status.md`.

## 3. Steps

```
PR 1 (guide)            alone, any time
PR 2 (schema) --> PR 3 (login rule) --> PR 4 (accounts over SCIM) --> PR 5 (groups) --> PR 6 (docs, real IdPs)
```

None of these needs tenancy step 13c-8 of the [tenancy design](tenancy-enable-and-import.md). Section 4 says what would.

### PR 1. Bridge guide and offboarding checklist

- **Scope.** A new guide for IdPs that speak only SAML: first "add an OIDC app at your IdP", then "run Keycloak as a bridge". It covers a short bridge session, groups updated at every login, the company user id passed on as a claim, and step-up. A script in the style of `scripts/live-keycloak-smoke.sh`: one realm is the SAML IdP, another is the bridge, and a real `attenuo-server` runs with `[admin_ui.oidc]`. The offboarding checklist: disable at the IdP; end the bridge session; call the revoke route; remove the person's `[[admin.operators]]` entry and reload; change `[admin] token` if they knew it. The advice `session_max_hours = 1` for sites that want a smaller gap now.
- **Tests.** The script signs in through SAML and the bridge, and checks: the role from a group; a step-up, and whether the SAML IdP was really asked again; a group removed at the SAML IdP is gone at the next sign-in; a disabled user gets no new session after the bridge session ends. It needs docker, so it is not in CI, as the Keycloak script is not. The guide says which statements the script checked, and with which version.
- **Mutations.** Not security-marked. In the script, set the group mapper to "import once": the removed-group check must fail.
- **Must not break.** No server code changes. If step-up does not reach the SAML IdP, the guide says so in clear words. It is not hidden.
- **As built.** [The guide](../guides/console-saml-bridge.md), [the checklist](../guides/admin-console.md#when-a-person-leaves) and `scripts/live-saml-bridge-smoke.sh`, run with Keycloak 26.8.2 on 2026-12-22. What differs from the scope above:
  1. The bridge's own session is not made short. Its reuse is turned off (the `Cookie` step of the browser flow), so every sign-in goes to the SAML IdP. The script shows both: with the step on, a disabled user gets a new session; with it off, they are refused.
  2. Step-up does reach the SAML IdP: Keycloak turns `prompt=login` into `ForceAuthn`, also with "Force authentication" off.
  3. The company's user id is not passed on as a claim. Nothing could use it before the config was accepted. PR 6 added it to the guide, with `join_claim`; the script does not run that part.
  4. The mutation: `GROUP_SYNC=IMPORT` makes check 4 of the script fail.
  5. The script also checks that a response signed with another key is refused.

### PR 2. Accounts in the store. Security-marked.

- **Scope.** The tables `console_accounts` (with `last_change` and `held`, `NOT NULL`, false at first), `console_groups` and `console_group_members`, the change counter, the column `console_logins.started_at_change`, and the column `console_sessions.external_id`, on SQLite and Postgres. **Needs a migration, number to be assigned.** Store methods to create, read, find by `userName` or `externalId`, list by page, and set the state. Setting `inactive` or `deleted` deletes the account's sessions in the same transaction, under the `console_sessions` lock on Postgres. Methods to create, read, find, rename and delete a group and to set, add and take out members. Each works out who was taken out from the stored members, keeps what ADR section 5 says for a refused `PUT`, a refused `PATCH` and a repeated create, raises the counter, writes `last_change` on those accounts and deletes their sessions, in one transaction under the same lock. `console_finish_sign_in` and `console_step_up_session` check the account row in their own transaction when the caller asks for it. The counter is raised, and `last_change` written, for every account whose sessions a write ends by a rule of ADR sections 3 and 5, a known account that was not a stored member and the accounts of an `incomplete` group included, and by every write that leaves an account not `active` or sets `held`, a create with `active: false` and a delete included; `last_change` and `started_at_change` are `NOT NULL DEFAULT 0`, and `last_change` never goes down. The counter's row also holds the join settings (ADR section 6). Session rows are deleted in the order of `id_sha256`, in the revoke too. The new tables join the runtime grants and the list of platform tables in `tests/tenant_sql.rs`, and `store import` copies them.
- **Tests.** Conformance cases on memory, SQLite and Postgres: a deactivate ends all sessions of that account and no other; the same `externalId` at another issuer is not touched; a deleted row still blocks; `held` refuses a sign-in and a step-up, ends the sessions, stays after a refused call, and is cleared by an accepted `active` of either value, by a delete, and by a create after it; a create after a delete is active with a new id; the row cap refuses a create and never a deactivate. Groups: taking out one member ends that person's sessions and no other's; an add ends none; a `PUT` list without a member, a rename and a delete of the group each end the right ones; a `PUT` that takes one out and adds a known and an unknown one ends the first one's sessions, stores the known add, not the unknown one, and fails; a later `PUT` without that known one ends that person's sessions; a `PATCH` that takes out a known and an unknown id ends the known one's sessions, keeps the member row, does not mark the group, and fails; so does one that also adds a person who is a member already; a refused `PATCH` that adds one and takes one out stores neither, ends the second one's sessions and marks the group; a changed `externalId` of a group ends its members' sessions; a member who did not fit in a full table leaves, and the next full list ends that person's sessions and clears `incomplete`; a create that stored one known member and failed, sent again without that member, answers a conflict, ends that person's sessions and stores nothing; sent again with the stored name and members, it ends none and leaves the mark as it was; sent again with another name, it ends every member's sessions; a rename and a delete of an incomplete group end all sessions, and the renamed group is still `incomplete`; a known account that is not a member loses its sessions; an unknown id to take out is an error. An account deleted and created again keeps its memberships and its `last_change`: a list without it then ends its sessions. A `PATCH` that replaces or removes all members of an incomplete group ends the sessions of everyone not on the list. A second group with an `externalId` in use is refused. A sign-in started before the change makes no session, also when the clock was set back in between, and one started after it does. The same for a deactivate followed by an activate, for a known account that is not a member and is named in a removal, for an account not on the list that completes an incomplete group, and for a rename and a delete of an incomplete group: in each, a sign-in started before makes no session. Races: a deactivate, and a group removal, against a callback, against a step-up, and against `console_revoke_subject`. No session is left, and Postgres reports no deadlock. A migration test from schema 21.
- **Mutations.** Set the state without deleting the sessions. Delete the sessions in a second transaction. Skip the lock. Leave out the issuer in the `WHERE`. Remove the row on delete. Skip the account check in the callback, then in the step-up. Read the counter at the callback in place of the sign-in's start. Take the removed members from the request in place of the store. End sessions at an add. Write `last_change` only for stored members. Leave `held` out of the check at sign-in, then at step-up. Clear `held` in a refused call. Each fails a named case.
- **Must not break.** Nothing calls it yet. Sessions made before the migration keep working while SCIM is off.
- **As built.** `crates/attenuo-audit/src/console_accounts.rs` has the types, the trait `ConsoleAccountStore`, the rules and the memory store; `sqlite/console_accounts.rs` and `postgres/console_accounts.rs` have the statements. What is not in the scope above, or differs from it:
  1. **The rules are in one place.** A store gives rows in one transaction and decides nothing. `plan_group_change` is the one function that works out who is taken out of a group, for a change, a repeated create and a delete.
  2. **Names.** The lower-case form (ADR section 5) is a column of its own, worked out in Rust, because SQLite lowers ASCII letters only.
  3. **An update of an account** takes every value of `active` in the order of the call. The caller turns two different values in one object into one `false`. The rule is in `plan_account_update`.
  4. **A part that the caller cannot read** and that may name a member to add or to keep is a field of its own on a group change and a group create, `unread_members`. It marks the group and refuses the call. A list of which a part cannot be read is not whole (`MemberOp::Set`), so the caller gives every list of such a call with `whole: false`. Otherwise a marked group signs everyone else out at each repeat of the call, because the unread part keeps the mark.
  5. **A whole list that a refused `PUT` stores in full** ends the sessions of everyone who is not on it, and clears the mark. When the same call also names someone who is not stored, those sessions still end, and the mark stays.
  6. **A repeated create of a group** is a refused `PATCH` with the name and the list of the call (`repeated_create`), so there is no second set of rules for it.
  7. **People without a row.** `unknown_change` (ADR section 3) goes up when everyone but a list is signed out, and when a create with `active: false` stores no row for a person who has none. That is so for a call with a refused part, for a full table and for a user name in use, where the ADR's rule is that nobody is blocked: no account is, and the sessions of the person named by the `externalId` end. The answer has their number.
  8. **Every write that leaves an account not usable signs it out**, also a repeated one.
  9. **Caps.** A stored member keeps its place when a cap is lowered. New ones get the places left in the order in which the call names them. A deleted account that is created again needs no place.
  10. **`console_revoke_all` and `console_apply_join_settings`** are here for PR 3.
  11. **`console_sessions.client_id`** is written at each sign-in from now on. The [removal plan](tenant-removal-plan.md) and the [plan for customer-held keys](byok-plan.md) need it.
  12. **Postgres.** An account or group write, a callback and a step-up with an account rule take the lock `console_sessions` first. Every path takes rows in one order: sign-ins, groups, accounts, the state row, sessions by `id_sha256`. One path differs: a change of the join settings writes the state row last. That is safe because a running server writes that row only under the lock `console_sessions`. `console_revoke_subject` locks its sessions in that order now too. The order is written down in `postgres/console.rs`.
  13. **An older build** refuses the store on SQLite and on Postgres (`SchemaTooNew`). **`store import`** copies the four tables. It refuses a file of the version before and leaves it as it is; once a server of this version has opened the file, it copies.
  14. **Texts that cannot be stored** (ADR section 7). `Text::of` in `console_accounts.rs` is the one check, with the limit `MAX_ACCOUNT_TEXT_BYTES`. A lookup takes only a checked text, so no statement gets another one. The reason for the number: an index row of Postgres has at most 2704 bytes, and the issuer is in the same row.
  15. **A refused create of an account** has a field, `refused`, and an answer of its own, `AccountCreate::Refused`, with the reasons and the number of sessions that ended. The user name may be left out. For an account that is there the answer is `Exists`, as at every create of it. A group that cannot be created because its name or its `externalId` cannot be stored is `GroupCreate::Refused`.
  16. **Beside sealed sessions** ([plan for customer-held keys](byok-plan.md), PR 6). The rule reads the clear columns of the account and the session inside the transaction, so no key is asked for while a lock is held. The conformance cases of the accounts run on sealed sessions too, and `a_block_and_a_removal_need_no_key` tests a block, a removal from a group, a delete, a change of the join settings and the end of every session with the key service down.

  Mutations, each applied by hand, seen to fail, and taken back. Cases with no other note are conformance cases (`console_accounts_...`), run on memory and SQLite here, and on Postgres where the row names it; "Postgres test" is a test in `tests/postgres/console_accounts.rs`:

  | Mutation | What failed |
  |---|---|
  | Set the state without ending the sessions | `a_block_ends_every_session_of_the_account_and_no_other` and 10 more |
  | End the sessions in a second transaction (Postgres) | Postgres test `two_writes_that_end_the_same_sessions_do_not_deadlock` (it counts the transactions), and in some runs `a_step_up_and_a_change_leave_no_session` |
  | Skip the lock (Postgres) | Postgres tests `a_callback_waits_for_a_change_and_makes_no_session`, `a_change_waits_for_a_callback_and_ends_its_session` |
  | Leave out the issuer in the delete of the sessions (each store by itself) | `an_account_of_another_issuer_keeps_its_sessions` |
  | Remove the row on delete | `a_deleted_account_stays_blocked_until_it_is_created_again` and 4 more |
  | Skip the account check in the callback | `a_sign_in_and_a_step_up_check_the_account` and 9 more |
  | Skip it in the step-up | `a_sign_in_and_a_step_up_check_the_account`, `a_held_account_is_blocked_until_an_accepted_call_says_otherwise` |
  | Read the counter at the callback (SQLite) | `a_sign_in_started_before_a_change_makes_no_session` and 4 more |
  | Read the counter at the callback (Postgres) | Postgres tests `a_callback_waits_for_a_change_and_makes_no_session`, `migration_22_adds_the_accounts_and_groups` |
  | Take the removed members from the request | `a_change_of_a_group_ends_the_sessions_of_whoever_is_taken_out` and 7 more; 6 unit tests |
  | End sessions at an add | `a_change_of_a_group_ends_the_sessions_of_whoever_is_taken_out` and 3 more; 3 unit tests |
  | Write `last_change` only for stored members | `a_sign_in_started_before_a_change_makes_no_session`, `an_incomplete_group_signs_everyone_out_when_it_cannot_say_who_left` |
  | Leave `held` out of the check at sign-in | `a_held_account_is_blocked_until_an_accepted_call_says_otherwise`, `a_refused_update_blocks_and_gives_nothing` |
  | Leave `held` out of the check at step-up | `a_held_account_is_blocked_until_an_accepted_call_says_otherwise` |
  | Clear `held` in a refused call | `a_held_account_is_blocked_until_an_accepted_call_says_otherwise`, `a_refused_update_blocks_and_gives_nothing`; unit test `a_refused_update_of_an_account` |
  | Let a later `true` keep the sessions | `a_false_ends_the_sessions_whatever_comes_after_it`, `a_sign_in_started_before_a_change_makes_no_session`; 2 unit tests |
  | Make an account inactive, in place of `held`, at a create of one that is there | `an_account_is_created_once_and_a_create_can_block`, `a_mark_alone_does_not_change_the_time_of_the_last_change` |
  | End nothing at a create with `active: false` that stores no row | `a_create_that_is_not_stored_still_ends_the_access`, `a_deleted_account_stays_blocked_until_it_is_created_again` and 2 more |
  | Leave `unknown_change` as it is there | `a_create_that_is_not_stored_still_ends_the_access`, `a_refused_create_stores_nothing_and_still_ends_the_access` |
  | Leave `unknown_change` out of the sign-in check, or out of a new row | `a_sign_in_started_before_a_change_makes_no_session`, `a_create_that_is_not_stored_still_ends_the_access` |
  | Store the members of a refused `PATCH` | `a_refused_patch_of_a_group_stores_nothing_and_signs_out` and 3 more; 6 unit tests |
  | Apply "everyone who is not on it" to the list of a refused `PATCH` | `a_whole_list_in_a_refused_call_counts_for_what_it_stores`, `a_group_created_again_signs_out_who_is_not_on_its_list`; 2 unit tests |
  | Keep the mark at a list that a refused `PUT` stores in full | `a_whole_list_in_a_refused_call_counts_for_what_it_stores`; 2 unit tests |
  | Mark a group for any id that is only taken out, or for an unknown one | `a_refused_call_marks_a_group_only_for_a_missing_member`; 2 unit tests |
  | Do not mark a group for a member who is not stored | `unknown_members_do_not_hide_the_known_ones` and 10 more; 5 unit tests |
  | Leave `unread_members` out of the mark | `a_refused_call_marks_a_group_only_for_a_missing_member`, `a_group_created_again_signs_out_who_is_not_on_its_list`; 4 unit tests |
  | Leave the name out of a repeated create | `a_group_created_again_signs_out_who_is_not_on_its_list`; 1 unit test |
  | Take a change of case for no rename | `a_change_of_a_group_ends_the_sessions_of_whoever_is_taken_out` and 2 more; 2 unit tests |
  | Change `updated_at` with a mark (an update, a create and a group change, each by itself; a revoke of everything on SQLite and on Postgres) | `a_mark_alone_does_not_change_the_time_of_the_last_change` |
  | Compare names with regard to case | `names_are_compared_without_case_and_external_ids_are_not` and 3 more |
  | Lock the sessions in no order, in an account write or in the revoke (Postgres) | Postgres test `two_writes_that_end_the_same_sessions_do_not_deadlock` |
  | Do not mark the groups when everything is ended (memory) | `revoking_everyone_ends_everything_and_marks_every_group`, `new_join_settings_end_every_session_and_mark_every_group` and 1 more |
  | Leave `console_scim_state` out of `store import` | `import::a_pruned_store_round_trips` and 3 more |
  | Drop the check of a text | `a_text_that_cannot_be_stored_does_not_undo_a_block`, `a_text_that_cannot_be_stored_does_not_undo_a_removal`, `an_external_id_that_cannot_be_stored_gets_no_session`; on Postgres also `a_text_that_cannot_be_stored_finds_nothing`; 3 unit tests |
  | Leave the NUL out of the check, or the length in lower case | the same (the second one not run on Postgres) |
  | Raise the limit to 1200 bytes (Postgres) | `the_longest_texts_are_stored_and_found` (its issuer has 1600 bytes) |
  | Send a member id that cannot be stored to the database (Postgres) | `a_text_that_cannot_be_stored_does_not_undo_a_removal` |
  | Take a group name, or an `externalId`, that cannot be stored for no rename | `a_text_that_cannot_be_stored_does_not_undo_a_removal`; 1 unit test |
  | Leave a user name that cannot be stored out of the problems | `a_text_that_cannot_be_stored_does_not_undo_a_block`; 1 unit test |
  | Look a group up by its name when its `externalId` cannot be stored | `a_text_that_cannot_be_stored_does_not_undo_a_removal` |
  | Let such an `externalId` sign in under `"allow"`, or take it for another account at a step-up | `an_external_id_that_cannot_be_stored_gets_no_session` |
  | Store a refused create of an account | `a_refused_create_stores_nothing_and_still_ends_the_access` |
  | End nothing at a refused create with `active: false` | `a_refused_create_stores_nothing_and_still_ends_the_access`, `a_text_that_cannot_be_stored_does_not_undo_a_block` |
  | Let an update reach a deleted account | `a_deleted_account_stays_blocked_until_it_is_created_again` |
  | Keep someone who is on the list that completes a group and is then taken out | `an_incomplete_group_signs_everyone_out_when_it_cannot_say_who_left` |
  | Read the group with no row lock (Postgres) | Postgres test `a_rename_waits_for_a_revocation_of_everyone_and_keeps_the_mark` |
  | Leave out the issuer in the search of groups by name, in the count of the members, or in the write of `last_change` (each store by itself) | `a_name_the_cap_and_a_sign_out_stay_with_one_issuer` |

### PR 3. Config and the login rule. Security-marked.

- **Scope.** `[admin_ui.scim]` parsed and checked, refused beside `[encryption]` (ADR section 6), and still refused at start in any case: `listen`, `name`, one or two `token_sha256`, each with an optional expiry, `join_claim`, `unknown_accounts` (required, no default), the three row caps, TLS. `{"all": true}` on the revoke route, which ends every session and every sign-in in progress. It needs `[admin_ui.oidc]`. `email`, `preferred_username`, `upn` and the claims about the token (such as `iss`, `aud`, `exp`) are refused as `join_claim`; `sub` is allowed. The callback and the step-up read the claim and apply the rule table of ADR section 6. The start of a sign-in stores the counter, and the callback's transaction compares it with the account's `last_change`. New codes `console_account_inactive`, `console_account_unknown` and `console_sign_in_again`, in `ERROR_CODES` and the docs table. The settings that decide who may sign in join the cluster's `console_roles` digest, so nodes with different values are noticed.
- **Tests.** Each row of the rule table, for a sign-in and for a step-up. An ID token without the claim, with a list, or with an empty value is refused. A start with other join settings than the stored ones (SCIM first on, another issuer, `client_id`, `join_claim` or `unknown_accounts`, off and on again) ends every session and every sign-in in progress, under `"refuse"` and `"allow"` alike, and a start with the same ones ends none. The same start, and `{"all": true}`, mark every group `incomplete`. A step-up whose token has another `join_claim` value is refused. `{"all": true}` ends every session and sign-in, needs the `admin` role, and is refused together with `sub`; against a group removal and against a callback it leaves no session and no deadlock. An expired SCIM token is refused. The first start after the migration without SCIM ends no session. A token digest equal to that of an admin token or operator refuses to start. The reload swaps the digests: the old token stops, the new one works. Break-glass token login still works when every account is inactive. The section beside `[encryption]` is refused with a message that names both.
- **Mutations.** Read a missing claim as "unknown, allow". Compare without case. Apply the rule at sign-in only. Keep old sessions under `"allow"`. Accept `email` as `join_claim`.
- **Must not break.** The flow and step-up tests of `console_oidc` pass with no edits.
- **As built.** `config/console_scim.rs` has the section and its rules, `console_scim.rs` the provider's tokens in force, `join_settings.rs` the end of all sessions when the settings change, and `console_oidc/reload.rs` what the operators reload reads again. The rule itself is one call in each of the two paths of `console_oidc/mod.rs` (`account_of`) and one argument to the store. What is not in the scope above, or differs from it:
  1. **The tokens are entries**, `[[admin_ui.scim.tokens]]`, with the two keys of `[[admin.operators]]`. The caps are 5000 accounts, 500 groups and 20000 members by default. `tls_proxy = true` says that a proxy ends TLS. Every key is in the [config reference](../reference/config.md#adminuiscim).
  2. **`join_claim`**: more claims are refused than the scope names: every name and contact claim of OpenID Connect Core 1.0 section 5.1, `unique_name`, and the claims with one value for many people (`tid`, `client_id`, `groups` and others). The names are compared without case, so `Sub` is refused too. No list can know every claim that a person may edit, so the config reference, the error text and ADR section 5 say that `join_claim` must not be one.
  3. **Order of the start.** The rules of the section run first and name a mistake, then the start refused the section, until PR 5. The two seams that turned it on for tests are gone since then.
  4. **A value that names no account** answers `console_login_id_token_invalid` with a fixed reason: `join_claim_missing`, `join_claim_not_a_string`, `join_claim_empty`, `join_claim_nul` or `join_claim_too_long`. One warning a minute for each issuer and reason names the claim, never the value. A step-up refused like this leaves the session as it was.
  5. **A refused step-up** of an unknown or a blocked account ends the session in the store, and the page's next request shows the sign-in, as after `console_step_up_no_role`.
  6. **When the join settings are applied.** A single node does it at the end of its start, before a listener answers. A cluster does it in the takeover, after the digests were compared and the promotion was recorded, and before the node serves. Both do it always, also without `[admin_ui.scim]` and without `[admin_ui.oidc]`. A failure fails the start or the takeover.
  7. **The record** of it is `console.sessions.reset`, by `urn:attenuo:admin:server.start` or `urn:attenuo:admin:cluster.takeover`. No operator can have such a name: it has a dot. It is written for every change, also when nobody was signed in, because the change is another rule for who may sign in. The change stands without it.
  8. **The digest.** `console_roles` covers `join_claim`, `unknown_accounts`, `name`, the three caps and the token entries, only when the section is on. `listen`, `tls_proxy` and the certificate are each node's own.
  9. **The reload** checks each token against the operators of the same file. When the file has no `[admin_ui.scim]`, the tokens in force stay, and a new operator with one of them is refused. A reload that only takes a token away, or ends it earlier, counts as one that takes access away. The answer and the record have `console_scim_tokens`. The digests of an empty token and of the tokens that examples use are refused, at start and in a reload.
  10. **A tenant's operators.** The operators reload also refuses a provider's token that a loaded tenant's operator has. A tenants reload, the one in a takeover too, and a start with tenancy on did not look at the provider's tokens in this step: that code is under `src/tenancy`, which this step left alone. PR 5 closed that, with one function in `console_scim.rs` (its point 11).
  11. **Beside `[encryption]`** the section is refused by `Config::check_console_scim`, which names both. Until `[encryption]` is accepted, its own refusal comes first at a real start. Accounts and groups that are left in the store after the section was removed are not seen by this check: the start rule for them is PR 7 of the [plan for customer-held keys](byok-plan.md).
  12. **The files of `[admin_ui.scim.tls]`** were not read at start in this step. PR 4 reads them, with the listener.
  13. **PR 2 and PR 3 go into one release.** A build with PR 2 alone signs people in without an `external_id` and does not tell the store that accounts are off, so a session of such a build could stay when the section is turned on again.

  Mutations, each applied by hand, seen to fail, and taken back. All tests are in the library of `attenuo-server`: those of `flow_tests/scim_tests.rs` have no note, "cluster" is `join_settings/cluster_tests.rs` (Postgres), "config" is `config/console_scim.rs`:

  | Mutation | What failed |
  |---|---|
  | Read a missing claim as an unknown account | `an_id_token_whose_join_claim_names_no_account_is_refused`, `the_warning_about_a_join_claim_is_bounded_and_holds_no_value` |
  | Compare without case (lower case of the claim's value) | `a_join_claim_is_compared_exactly` |
  | Skip the rule at the sign-in | `a_sign_in_needs_an_account_that_may_sign_in` and 6 more |
  | Apply the rule at the sign-in only (the step-up does not read the claim) | `a_step_up_needs_an_account_that_may_sign_in`, `an_id_token_whose_join_claim_names_no_account_is_refused` and 3 more |
  | Skip the rule at the step-up only (the claim is read) | `a_step_up_needs_an_account_that_may_sign_in`, `a_join_claim_is_compared_exactly`, `an_unknown_commit_with_the_rule_records_what_happened` |
  | Read a list with one entry as its entry | `an_id_token_whose_join_claim_names_no_account_is_refused` |
  | Keep old sessions under `"allow"` | `a_start_with_other_settings_ends_every_session`, `turning_it_on_ends_the_sessions_of_before`, `off_and_on_again_ends_every_session`; cluster `a_standby_with_other_settings_ends_no_session_until_accepted` |
  | Accept `email` as `join_claim` | config `the_join_claim_must_be_able_to_name_one_person`; the test of a real start (now `a_start_takes_the_section_and_says_that_it_is_experimental`) |
  | Apply the join settings before the digests are compared | cluster `a_standby_with_other_settings_ends_no_session_until_accepted`, `a_takeover_that_cannot_apply_the_settings_does_not_serve` |
  | Do not apply them without `[admin_ui.oidc]` | `off_and_on_again_ends_every_session`; cluster `a_leader_without_the_section_in_between_ends_the_sessions` |
  | Leave the token entries out of the digest | `the_digest_covers_the_settings_and_the_tokens`, `a_reload_changes_the_providers_tokens`; cluster `a_standby_with_a_token_that_was_taken_away_does_not_take_over` |
  | Do not check the tokens against the operators in a reload | `a_refused_reload_leaves_the_tokens_in_force` |
  | Check only the tokens of the file, not those in force | `a_refused_reload_leaves_the_tokens_in_force` |
  | Accept an expired token | `console_scim.rs` `a_token_is_live_until_it_expires`; `a_reload_changes_the_providers_tokens` |
  | Read `{"all": true, "sub": ...}` as `sub` | `a_revocation_names_one_account_or_everyone` |
  | Do not put the tokens back after a failed takeover | cluster `a_standby_with_a_token_that_was_taken_away_does_not_take_over` |
  | Read a `sub` or `issuer` that is `null` beside `all` as one left out | `a_revocation_names_one_account_or_everyone` |
  | Write no record of a change of the settings when nobody was signed in | `a_change_of_the_settings_with_no_session_leaves_its_record` and 6 more; cluster `a_standby_with_other_settings_ends_no_session_until_accepted` |
  | Do not check the provider's tokens against the operators of tenants in the operators reload | `tenant_views_tests.rs` `an_operators_reload_that_takes_a_tenant_operators_token_for_the_provider_is_refused` |
  | Count a reload with a new token of the provider as one that only takes away | `routes/admin.rs` `an_operators_reload_that_gives_anything_does_not_only_take_away` |
  | Say that new tokens are only fewer, without a look at them | `a_new_token_of_the_provider_gives_and_a_removed_one_takes_away` |
  | Accept the section beside `[encryption]` | config `it_does_not_go_with_encryption` |
  | Accept the digest of an example token | config `the_tokens_are_the_providers_alone` |
  | Lose the term of the request at a call to the session store (Postgres) | `a_console_sign_in_works_on_the_leader_of_a_cluster`; 4 cluster tests |
  | Lose it at a record of a sign-in (Postgres) | `a_console_sign_in_works_on_the_leader_of_a_cluster` |

### PR 4. Accounts over SCIM. Security-marked.

- **Scope.** The listener, `/scim/v2/Users` and the three description routes, as in ADR section 7. SCIM error bodies. The bearer check comes before the body is read, in constant time. Audit records, limits, metrics, leader only. `GET /admin/console/accounts`, read only. Still refused at start. A warning at start when the section was removed but blocked rows remain, because they then block nobody. A record keeps its arguments only as a digest, so this step also decides how an admin finds the records of one person: what `GET /admin/console/accounts` shows, or a clear field of the record.
- **Tests.** One negative test for each point of ADR section 9:
  1. A create or change with `roles`, `groups` or `entitlements` for a platform admin gives no role, and nothing of it is stored.
  2. The SCIM token gets `401` on the admin, console and main listeners. `[admin] token`, an operator's token and a session cookie get `401` on the SCIM listener. A source test lists the routes mounted there.
  3. A row of another issuer is `404`.
  4. A login held at the fake IdP while the account is deactivated makes no session.
  5. `active` as `"False"` blocks. `"no"`, `0`, `null` and an unknown `PATCH` path that names `active` are refused, and the account does not become active.
  6. The admin credentials in force are the same before and after every SCIM call.
  7. A store fault answers `500`, never success.

  Also: `active: false` beside a changed `externalId` answers an error and blocks: a `PUT` with `inactive`, a `PATCH` with `held`, after which a `GET` shows the account as before the call; `active` twice in one object with different values blocks and answers success with `active: false`; `active: false` and then `active: true` as two operations of one `PATCH` leave the account active with no session, and a sign-in started before makes none; a create for a blocked account answers `409` and does not lift the block, and a create with `active: false` for an active one answers `409` and sets `held`, but not when only the `userName` is that of another account; `active: true` for a held account clears the mark and writes a record, and without the record it does neither; a `PATCH` with `active: false` and then `active: true` whose record cannot be written is refused and sets `held`; a mark does not change `meta.lastModified`; a `PUT` and a `PATCH` without `active` leave a blocked account blocked; `Active`, `ACTIVE` and the name with the schema's URN, as a field and as a path, block; a path with `active` in a form we do not read, and a `remove` of `active`, are errors; `active: true` in a refused call lifts nothing; a full table opens with a higher cap, warns from 80 percent on, and still lets a deleted account be created again; a create without `externalId`, or with a `userName` in use, is refused; two different values of `active` in one create make a blocked account; a `PUT` with a `userName` in use and `active: false` blocks and answers `409`; the old SCIM id of a deleted account answers `404`; a deactivate stands without its record, a create does not; a repeated call writes no record; a wrong token writes no record; deactivates get through while lookups are at their limit; `503 not_leader` on a standby. A fuzz target for the filter and the `PATCH` body.
- **Mutations.** Read an unknown `active` value as true. Mount an admin route on the listener. Check the token after the body. Answer success on a store fault. Let lookups use the share kept for deactivates. Drop the actor's `scim:` part.
- **Must not break.** The admin API, the console and `ROUTE_ROLES`. `POST /admin/console/sessions/revoke` works as before.
- **As built.** `crates/attenuo-server/src/scim/`. `mod.rs` has the router, the token check and the form of the errors. `read.rs`, `names.rs`, `filter.rs`, `project.rs` and `query.rs` read a call and know neither a store nor HTTP. `accounts.rs` makes each store call with its record, `users.rs` and `describe.rs` have the routes, `limits.rs` and `metrics.rs` the counts, and `admin.rs` the list for an admin. What is not in the scope above, or differs from it:
  1. **How an admin finds one person's records.** The arguments of every record are the issuer and the `externalId` and nothing else, so their digest is the same in all of them. The list of accounts shows it, and the audit list and `attenuo audit tail` have the filter `arguments_digest`. It finds entries in the clear only (ADR section 8).
  2. **New in the store:** the row of an `externalId` whatever its state, the count of accounts by what they may do, and the check of a text by itself. Conformance cases `console_accounts_a_row_is_found_whatever_its_state` and `console_accounts_accounts_are_counted_by_what_they_may_do`, on all three stores. Names are compared as lower case and then NFC.
  3. **The list without a filter** is served, a page at a time, because one large IdP is said to ask for it at setup (ADR section 7). `/Me` and `/Bulk` are `501`.
  4. **`requests_per_minute`** is a new key, 600 by default, and counts twice: the calls that take access away, and the others. Whether a body takes access away is known only once it was read, so the body limit is 64 KiB. The listener has its own bound of 64 requests at once, outside `[limits] max_in_flight`, and at most 48 of them only read. Calls whose bodies come slowly are bounded only by the body timeout.
  5. **A create with `active: false`** makes the account and has two records, a create and a deactivate, so that the last record of a person says whether they may sign in.
  6. **A create and an `active: true` look at the account first**, so that a repeated call writes no record. When the look says that nothing changes, the store call is made without the word `active: true`. A block that another call sets between the look and the write is then not lifted without a record. When the look says that access is to be given, the store gets the `last_change` that it saw (`AccountUpdate::seen_last_change`, `NewAccount::seen_last_change`) and gives nothing when the person was signed out since: the answer is `409` and the provider sends the call again. A deactivate has no condition and waits for no other call. A create that saw no row passes 0, so that an account that was made and deleted since is not created again either. A record of a change that was then not made is followed by a `deny` with `change_not_applied`, or with `change_outcome_unknown` when the store cannot say: `AuditError::says_nothing_was_written` is true only for an answer of the database that it took the transaction back, and for a call that the store refused before it began.
  7. **A full table** is `507`, a status that SCIM does not name; its text names `max_accounts`.
  8. **The records of a block and of a delete** may use the slack of the audit log during an outage of the signer ([ADR-0035](../decisions/0035-external-signer.md)), as an operator's defensive actions do, but only when the person could sign in before the call, or a session ended. When a record cannot be written all the same, the IdP gets its usual answer, and the metric `admin_actions_unaudited_total` counts it. An error would make it send the call again for a change that is made.
  9. **A wrong token never holds the IdP up**, also from the IdP's own address. The token is checked first, and the count of wrong ones changes only the answer to a wrong one. So nothing slows down whoever guesses, and the references say that the token must be random (ADR section 8).
  10. **What is refused although it could be read:** two different values of `externalId` in one `PATCH`; a user in the place of the operations of a `PATCH`, as SCIM 1.1 had it (an `active: false` in it blocks); and a body without the right `schemas`. A body that is not JSON at all blocks nobody, whatever its text holds. The same is so when a name, or a text that is kept or decides something, holds half of a surrogate pair.
  11. **The certificate** of the listener is read at the start, at `POST /admin/tls/reload` and at a takeover, with the two others, all or none.
  12. **The warning at start** counts deleted accounts too, since they are blocked as well, and it comes each time a node starts to lead.
  13. **What is not kept is skipped, not read** (`json.rs`): a number that is too large, half of a surrogate pair and deep nesting there lose nothing beside them. serde_json does not check the encoding of a text that it skips, so such a text may also be no UTF-8. A `PATCH` is read twice, because the `path` that says whether a `value` is looked at may stand behind it.
  14. **Not in this step:** the console's page and the SDKs have no field for `arguments_digest`, and the console has no page for the accounts.

  Tests, all in the library of `attenuo-server` under `console_oidc/flow_tests/scim_tests/provider_tests/` unless a note says otherwise. The seven points above:

  | Point | Test |
  |---|---|
  | 1 | `a_call_gives_no_role_and_keeps_nothing_else` |
  | 2 | `each_credential_works_on_its_own_listener_only`, `the_listener_serves_nothing_but_scim`; `scim/listener_tests.rs` `the_listener_has_the_scim_routes_and_no_other`, `no_other_router_has_a_scim_route` |
  | 3 | `an_account_of_another_issuer_is_not_there` |
  | 4 | `a_person_who_is_switched_off_is_signed_out`, `off_and_on_in_one_call_signs_the_person_out`; on Postgres `the_providers_calls_work_on_the_leader_of_a_cluster` in `scim_tests/cluster_tests.rs` |
  | 5 | `active_is_read_in_every_form_the_providers_send`, `a_refused_call_blocks_when_it_says_so_and_lifts_nothing`; the unit tests of `scim/read.rs` |
  | 6 | `the_admins_credentials_are_the_same_after_every_call` |
  | 7 | `a_store_that_fails_is_never_a_success` |

  The rest: `an_account_from_its_create_to_its_delete`, `the_mark_of_a_refused_call_goes_with_the_next_word_of_the_provider`, `a_create_that_makes_no_account_still_blocks`, `of_many_creates_at_once_one_makes_the_account`, `a_repeated_call_changes_nothing_and_writes_no_record`, `the_list_is_paged_with_and_without_a_filter`, `a_full_table_opens_with_a_higher_number`, `a_change_that_was_recorded_and_not_made_has_a_second_record`, `a_call_between_the_look_and_the_write_is_not_undone`, `a_block_after_the_look_is_not_lifted`, `only_access_that_was_there_uses_the_slack_when_it_is_taken_away`, `a_session_that_a_refused_create_ends_uses_the_slack`, `access_is_taken_away_without_a_record_and_never_given_without_one`, `deactivates_get_through_while_lookups_are_at_their_limit`, `a_wrong_token_is_refused_before_the_body_and_bounded`, `an_expired_token_is_refused_as_an_unknown_one`, `a_body_has_a_type_and_a_size`, `a_value_that_is_not_kept_never_loses_a_block`, `the_listener_has_a_number_of_places_and_a_body_has_a_time`, `a_request_comes_over_tls_and_names_no_client_certificate`, `no_log_line_holds_a_name_a_token_or_a_query`, `every_answer_with_a_user_holds_the_parts_that_were_asked_for`, `the_listener_says_what_it_serves`, `an_admin_reads_the_accounts_and_nobody_else_does`, `a_start_without_the_section_warns_of_people_who_were_blocked`, `a_server_runs_the_listener_beside_the_others`, `a_certificate_that_cannot_be_read_refuses_the_start`, `the_calls_of_two_providers_in_their_own_shapes` (the shapes are from notes of the IdPs' pages, which were not checked again, and not from a running tenant). On Postgres: `the_providers_refused_calls_work_on_the_leader_of_a_cluster`, `a_node_that_does_not_lead_sends_the_provider_away`, `a_block_after_the_look_is_not_lifted_on_the_leader`, and what is recorded after a store fault: `a_change_whose_answer_was_lost_has_its_records`, `a_change_that_may_not_have_been_made_says_what_is_known`, `a_block_that_may_have_been_made_has_a_line_in_the_log`. In the store, on all three: the conformance case `console_accounts_a_change_after_the_look_gives_no_access`. The fuzz target is `scim_body`.

  Mutations, each written by hand, seen to fail, and taken back. Most were built into one test program behind a switch and run one at a time. Three were built in together and run once: the admin route, the leader's gate and the viewer. The tests ran on SQLite and on Postgres:

  | Mutation | What failed |
  |---|---|
  | Read an unknown `active` as true | `scim/read.rs` `active_is_a_boolean_or_its_word_and_nothing_else` and 2 more; `a_refused_call_blocks_when_it_says_so_and_lifts_nothing` and 4 more |
  | Mount an admin route on the listener | `the_listener_has_the_scim_routes_and_no_other`, `the_listener_serves_nothing_but_scim` |
  | Check the token after the body | `a_wrong_token_is_refused_before_the_body_and_bounded` |
  | Answer success on a store fault, at a delete | `a_store_that_fails_is_never_a_success`, `a_change_that_was_recorded_and_not_made_has_a_second_record` |
  | The same at an update | `a_change_that_was_recorded_and_not_made_has_a_second_record` |
  | Let lookups use the share kept for deactivates | `deactivates_get_through_while_lookups_are_at_their_limit` |
  | Count a delete with the lookups | the same |
  | Drop the actor's `scim:` part | `scim/accounts.rs` `no_operator_can_have_the_providers_subject` and 10 more |
  | Accept an expired token | `an_expired_token_is_refused_as_an_unknown_one` |
  | Do not count wrong tokens | `a_wrong_token_is_refused_before_the_body_and_bounded`; 2 unit tests of `scim/limits.rs` |
  | Leave one description path open without a token | `each_credential_works_on_its_own_listener_only` |
  | Leave out the gate of the leader | cluster `a_node_that_does_not_lead_sends_the_provider_away` and 2 more |
  | Give access though its record cannot be written | `access_is_taken_away_without_a_record_and_never_given_without_one` |
  | Take access away only with its record | the same, `a_store_that_fails_is_never_a_success` and 3 more |
  | Lose an `active: false` of a refused call | `a_refused_call_blocks_when_it_says_so_and_lifts_nothing` and 9 more |
  | Of `active` twice in one object, take the last | `active_is_read_in_every_form_the_providers_send` and 3 more |
  | Make the account of a create that is refused or not recorded | `a_create_that_makes_no_account_still_blocks` and 2 more |
  | Show a held account as not active | `a_refused_call_blocks_when_it_says_so_and_lifts_nothing`; cluster `the_providers_refused_calls_work_on_the_leader_of_a_cluster` |
  | Ignore `attributes` | `every_answer_with_a_user_holds_the_parts_that_were_asked_for` |
  | Refuse a wrong `attributes` before the body is read | the same |
  | Write no second record of a change that was not made | `a_change_that_was_recorded_and_not_made_has_a_second_record`, `a_call_between_the_look_and_the_write_is_not_undone` |
  | Send `active: true` to the store for an account that is active already | `a_call_between_the_look_and_the_write_is_not_undone` |
  | Write a record of a repeated call | `a_repeated_call_changes_nothing_and_writes_no_record` and 6 more |
  | Add something to the arguments of a record | `scim/accounts.rs` `the_digest_is_one_for_each_person` and 10 more |
  | Read any filter as one on `userName` | `scim/filter.rs` `every_other_filter_is_refused` |
  | Let a viewer read the list of accounts | `an_admin_reads_the_accounts_and_nobody_else_does` |
  | Leave the listener's certificate out of the TLS reload | `a_server_runs_the_listener_beside_the_others` |
  | Leave out the warning at start | `a_start_without_the_section_warns_of_people_who_were_blocked` |

  Mutations of the second round, for what is in points 4, 6, 8, 9 and 13 above. All but the last were built behind a switch into the test programs of the server and of the store, and run one at a time, on SQLite and on Postgres:

  | Mutation | What failed |
  |---|---|
  | Refuse a live token from an address with too many wrong ones | `a_wrong_token_is_refused_before_the_body_and_bounded` and 2 more |
  | Answer every wrong token 401, past the limit too | the same; 2 unit tests of `scim/limits.rs` |
  | Count a call without a token as a wrong token | the same; `wrong_tokens_are_bounded_for_each_address` |
  | Let reads take all 64 places | `scim/limits.rs` `reads_leave_places_for_the_other_calls` |
  | Leave out the bound of 64 | the same, `the_listener_has_a_number_of_places_and_a_body_has_a_time` |
  | Leave out the deadlines | `the_listener_has_a_number_of_places_and_a_body_has_a_time` |
  | Leave out the check of TLS, or that of the `Client-Cert` header (one each) | `a_request_comes_over_tls_and_names_no_client_certificate` |
  | Log a `userName`, the URI, or the wrong token (one each) | `no_log_line_holds_a_name_a_token_or_a_query` |
  | Read every value, also what is not kept | `a_value_that_is_not_kept_is_skipped_whatever_it_is`, `a_value_that_is_not_kept_never_loses_a_block`, both property tests of a readable `false` and 1 more |
  | Look at the value of an operation whatever its path is | the first two |
  | Do not skip the byte order mark | `one_byte_order_mark_in_front_is_skipped`, `a_value_that_is_not_kept_never_loses_a_block` |
  | Ignore the URN of the user schema with a list, or with a colon behind it (one each) | `the_user_in_a_form_that_is_not_read_is_refused_and_its_false_is_kept` |
  | Refuse it and lose its `false` | the same |
  | Lose the `false` of an operation whose path is no text | `a_path_that_cannot_be_read_keeps_the_false` |
  | Refuse a `$` in a path | `scim/names.rs` `paths_have_the_form_of_the_rfc` |
  | Store: ignore the `last_change` of the look, in an update or in a create (one each) | `console_accounts_a_change_after_the_look_gives_no_access`; `a_block_after_the_look_is_not_lifted` |
  | Store: take it as a condition of a call that gives no access, in an update or in a create (one each) | `console_accounts_a_change_after_the_look_gives_no_access` |
  | Do not give it to the store, in an update or in a create (one each) | `a_block_after_the_look_is_not_lifted` |
  | Give none when a create found no row | the same |
  | Answer such a call with `uniqueness` | the same; `scim/accounts.rs` `a_refusal_of_the_store_says_what_to_do` |
  | Use the slack for every block | `only_access_that_was_there_uses_the_slack_when_it_is_taken_away` |
  | Use it for none | the same |
  | Take every store error for one that says that nothing was written | `a_change_whose_answer_was_lost_has_its_records` and 2 more |
  | Take none for one | `a_change_that_was_recorded_and_not_made_has_a_second_record` and 2 more |
  | The same for a lost connection to Postgres, or for an I/O error of SQLite (one each) | `error.rs` `only_a_certain_answer_says_that_nothing_was_written`, `a_postgres_error_says_it_only_with_the_code_of_a_rollback` |
  | Write no `change_outcome_unknown`, for a create or an activate (one each) | `a_change_that_may_not_have_been_made_says_what_is_known` |
  | Take an activate for made when another call changed the account | the same |
  | Write no record of a block, or of a delete, whose answer was lost (one each) | `a_change_whose_answer_was_lost_has_its_records` |
  | Give a refused call's block the reason of an accepted one | the same |
  | Leave out the second record of a create with `active: false` whose answer was lost | the same |
  | Write a record of a repeated block whose answer was lost | the same |
  | Write the record of a block for a person who may sign in again | `a_block_that_may_have_been_made_has_a_line_in_the_log` |
  | Say nothing in the log when a block or a delete may have been made | the same |
  | Say nothing when the look before a delete failed too | the same |
  | Do not use the slack for a session that a refused create ends (built and run by itself) | `a_session_that_a_refused_create_ends_uses_the_slack` |

  The third round. What it changed:

  1. **A first record that may be in the log.** When the audit log cannot say whether it took the record of a create or an activate, the change is not made and a `deny` with `change_not_applied` is tried. Only `record_first` in `scim/accounts.rs` writes a record before its change. The records of a block and of a delete come after it and stand.
  2. **`active` in a form that is refused.** A `false` inside a list or an object under `active`, or under a name like `User.active` or `active.value`, was lost. Now it blocks as in any refused call, and the call is always a 400 (a repeated create is its 409). In an object only `value` and `active` are looked at, and 8 levels are kept (`json.rs`, `Place::Active`): with no bound a very deep value would make the whole body one that is not read. A path `User.active` with `false` was a success before, as an attribute that is not kept. `User` alone, or with another attribute behind it, is still such an attribute.
  3. **Tests of the TLS reload and of a refused takeover** with the third listener.
  4. **Texts** about the 503s after which a call may have been done, `last_change`, a create that finds no row, and what holds the 64 places.

  Tests: on Postgres `a_first_record_that_may_be_in_the_log_has_a_second_one` in `scim_tests/cluster_tests.rs` and `a_refused_takeover_puts_every_certificate_back` in `join_settings/cluster_tests.rs`; in `read_limits_tests.rs` `the_files_of_three_listeners_have_one_limit`, `a_bad_file_of_the_providers_listener_changes_no_certificate` and `a_second_reload_waits_for_the_lock_of_the_providers_listener`; in `scim/read.rs` `a_false_inside_the_value_of_active_is_kept_and_refused` and `a_false_under_a_name_of_active_that_is_not_read_is_kept_and_refused`. The property tests of a readable `false`, the fuzz target `scim_body` and `active_is_read_in_every_form_the_providers_send` (SQLite, and Postgres in `the_providers_calls_work_on_the_leader_of_a_cluster`) make the new forms too.

  Mutations of the third round, built behind a switch into the test program of the server and run one at a time, with the tests of these parts:

  | Mutation | What failed |
  |---|---|
  | Try no second record when the log cannot say whether it took the first | `a_first_record_that_may_be_in_the_log_has_a_second_one` |
  | Write it after every failed record, also one that is not in the log for certain | the same |
  | Do not put the certificate of the provider's listener back after a refused takeover | `a_refused_takeover_puts_every_certificate_back` |
  | Take no lock for `[admin_ui.scim.tls]` in a TLS reload | `a_second_reload_waits_for_the_lock_of_the_providers_listener` |
  | Give its files a limit of their own | `the_files_of_three_listeners_have_one_limit` |
  | Put the other certificates in force when its files are refused | `a_bad_file_of_the_providers_listener_changes_no_certificate`, `the_files_of_three_listeners_have_one_limit` |
  | Lose a `false` inside a list or an object: under a path, in an object, in an operation that is not read, or where only what takes away is looked for (one each) | `a_false_inside_the_value_of_active_is_kept_and_refused`; all but the third also a property test |
  | Take such a value for a good one | the same, `an_active_that_is_not_read_is_never_a_success` and 2 more |
  | Count a `false` under any name in the object | the same, `active_is_a_boolean_or_its_word_and_nothing_else` |
  | Do not look at `value` in the object | the same, both property tests of a readable `false` and 1 more |
  | Keep any number of levels | `a_false_inside_the_value_of_active_is_kept_and_refused` |
  | Ignore `User.active` as an attribute that is not kept | `scim/names.rs` `a_kept_name_in_another_form_is_never_taken_for_an_unknown_one` and 7 more |
  | Lose a `false` under a name of `active` that is not read, as a path or as a field (one each) | `a_false_under_a_name_of_active_that_is_not_read_is_kept_and_refused`, `active_is_read_in_every_form_the_providers_send` and more |

  The fourth round. What it changed:

  1. **What cannot be read under `active`** (half of a surrogate pair, a number that no float holds, a member name that is not readable) made the whole body one that is not read, so an `active: false` beside it blocked nobody. Now it is skipped by itself, the call is refused, and the `false` counts. `serde_json` checks the body, and then `Rest` in `json.rs` finds each value and reads each text by itself. The feature `raw_value` of `serde_json` would do it with less code, but it also changes how a `Value` is read: `{"$serde_json::private::RawValue": "..."}` becomes the JSON inside that text. It is on for the whole program or not at all, and the proxy decides about arguments that are read into a `Value`. A user in a form that is refused is read in the same way.
  2. **`User` alone,** as a path or a field, is the user in a form that is not read: a 400, and a `false` in it blocks. `User.roles` is still an attribute that is not kept.
  3. **An attribute beside `op`, `path` and `value`** is refused (`Problem::Beside`, as for groups in PR 5), also in an operation that is right without it. A `false` for `active` there blocks, in a `remove` too, and a `true` is not applied.
  4. **A test lists the starts that accept `[admin_ui.scim]`,** on SQLite and on Postgres, and asks that each is built for tests only. It went away with `accept_scim` in PR 5.
  5. **Texts:** the lengths of the two lists in the CHANGELOG, the comment on `UNAUDITED_TOOLS`, and the log line after a second record that failed.

  Tests: in `scim/read.rs` `an_active_that_cannot_be_read_loses_no_false_beside_it`, `attributes_beside_the_value_are_refused_and_their_false_is_kept`, `a_text_that_cannot_be_read_as_the_value_of_an_operation` and `a_value_ends_where_it_ends`, and more rows in the tables of the third round; `only_the_tests_constructors_accept_the_scim_section` in `tenancy/guard_tests.rs`. The property tests of a readable `false`, the fuzz target and `active_is_read_in_every_form_the_providers_send` make the new forms too.

  Mutations of the fourth round, built behind a switch into one test program of the server and run one at a time. Without a mutation all 43 tests of these parts passed:

  | Mutation | What failed |
  |---|---|
  | Refuse the whole body for a text that cannot be read under `active` | `an_active_that_cannot_be_read_loses_no_false_beside_it`, both property tests of a readable `false` and 3 more |
  | The same for a member name | the first three and 2 more |
  | The same for a number out of range, anywhere | the first three and 5 more |
  | The same for a text where only an object is read, or do not do it under the path `userName` (one each) | `a_text_that_cannot_be_read_as_the_value_of_an_operation` |
  | Count the levels of `active` with those around it | `the_deepest_bodies_do_not_use_up_the_stack` |
  | End a text at a quote behind a backslash | `a_value_ends_where_it_ends` and 3 more |
  | Take `User` for an attribute that is not kept | `a_user_in_another_form_is_never_taken_for_an_unknown_name`, both property tests of a readable `false` and 4 more |
  | Ask that all of a refused user is readable, as a field or under a path (one each) | `the_user_in_a_form_that_is_not_read_is_refused_and_its_false_is_kept` |
  | Keep more levels of `active` in such a user | `a_false_inside_the_value_of_active_is_kept_and_refused` |
  | Drop what stands beside the value; refuse it and lose its `false`; do not read `active` there (one each) | `attributes_beside_the_value_are_refused_and_their_false_is_kept`, `a_readable_false_of_an_operation_is_never_lost`, `active_is_read_in_every_form_the_providers_send` |
  | Do not look beside the value of a `remove` | the first two of these |
  | Apply a `true` there, or ask that a `userName` there is readable (one each) | the first of these |
  | Accept the section in the real start on SQLite, in the one on Postgres, in `from_config_with`, or in the start with the keys of chains (one each) | `only_the_tests_constructors_accept_the_scim_section` |
  | Build a constructor of the tests that accepts it into every server | the same |

### PR 5. Groups that only take away. Security-marked.

- **Scope.** `/scim/v2/Groups` as in ADR sections 3 and 7, on the store methods of PR 2. `GET /admin/console/accounts` shows the groups. `ServiceProviderConfig`, `ResourceTypes` and `Schemas` describe groups too. Records `admin.console.groups.*`, with how many sessions ended. The config is accepted from here on, as experimental, with a warning at start, and the config and HTTP references are written in the same PR. The provider's tokens and the operators of tenants are compared in a tenants reload, the one in a takeover too, and at a start with tenancy on (PR 3, point 10). The guide for high availability and the HTTP reference name the settings and the tokens as a part of `console_roles`, and say how to change a token on every node: the new entries in every node's file, then the reload on the leader. The description of the callback and of the step-up in the HTTP reference and in the console guide gets the refusals for an account, which end the session of a step-up.
- **Tests.** For each group call, the roles that every live session has afterwards are the same as before or the session is gone. No group call changes an account's state: a blocked account stays blocked. A source test: the code that works out roles does not name the group tables. A callback held at the fake IdP while the person is taken out makes no session, and the next sign-in has the role of the new claims. An unknown member, a group as a member, and a `PATCH` path that names `members` in a way we do not read are refused, and the refused member is not stored. The same `POST /Groups` twice makes one group, and the second answers `409` with `uniqueness`. After a refused `PATCH`, a `GET` of the group shows it as before. A `PUT` without `members`, with `null` and with an empty list each end every member's sessions. A `PATCH` with a good removal and an operation we do not read, and a `PUT` with a name we do not take and one member fewer, each end the right sessions and answer an error. A list at the member cap fits the body limit. `Members` and the name with the URN are read as `members`. Taking the present id of a deleted account out succeeds. A group without `externalId`, created twice, is one group. A `remove` on `members` with a list takes out only that list. `members` twice in one object keeps only those on both, in a `PUT` and a first create; in a `PATCH` it is refused, the members stay stored, and those it takes out in either reading lose their sessions. After a `PUT` without `members`, a later list without one person ends that person's sessions. A `PATCH` that adds and then takes out one person stores no member. A rename of a group without `externalId` to a name in use, and a change to an `externalId` in use, still end the sessions that the call takes away: with the same members in the call, those of every member, for a `PUT` and a `PATCH` alike. A group removal stands without its record. The memberships of a deleted account are not shown, and a list that names its present id is no error. Group removals get through while lookups are at their limit. The fuzz target of PR 4 takes group bodies too.
- **Mutations.** Set `active` from a group call. Answer success for an unknown member. Skip the change counter. Treat a rename as no change. Commit the members first and delete the sessions in a second transaction. Refuse the whole call for one unknown member. Check the whole call before the removal. Leave `incomplete` out. Store the known adds of a refused `PATCH`. Roll the ended sessions back together with a refused `PATCH`. Answer success to a repeated create.
- **Must not break.** With no group ever sent, everything is as after PR 4.
- **As built.** `crates/attenuo-server/src/scim/`. `body.rs` bounds the long bodies, `fold.rs` and `group_json.rs` read a body as JSON whose names have any case, and `group_read.rs` says what a call asks of the store and what is wrong with it: these know neither a store nor HTTP. `group_calls.rs` makes each store call with its record and its answer, `groups.rs` has the routes, `admin.rs` the list for an admin. No new rule was needed in the store: whom a call signs out is worked out by PR 2 alone. What is not in the scope above, or differs from it:
  1. **The store goes first, always.** No group call gives access, so none waits for a record and each stands without it. After a fault of the store nobody can say from outside whether a session ended, so there is a record of what can be seen in the group and a line at error level about the rest.
  2. **What has a record** is in ADR section 8: a session that ended, a name, a delete, and the mark `incomplete`. Members who come or go without the end of a session have none. The arguments are the issuer and the SCIM id of the group only. The reasons are those of accounts: `admin_action`, and `refused_call_ended_access` for a refused call. The slack of the audit log is for calls that ended a session.
  3. **`GET /admin/console/groups`** is new, because nobody could see the mark `incomplete`, or a group without members, in the list of accounts. That list shows the names of each person's groups.
  4. **How a body is read.** A `PATCH` is read twice, as in PR 4. A key that is there twice, in any case or with the URN, is joined and not lost. The ADR (section 7, "More forms of a group call") lists each form that is refused and whom it signs out. A body that is not a JSON object signs nobody out and marks the group; one that did not come in full does nothing.
  5. **Which calls count as taking access away:** every `PUT` and `DELETE`, before the body is read, and a `PATCH` with a `remove`, a whole list, a name, or anything that is not read. A create, and a `PATCH` that only adds, count with the lookups.
  6. **Of several refusals the first counts:** what is not read, a text that cannot be stored, an unknown member (each `400`), a name in use (`409`), a full table (`507`). A repeated create is always `409`. An answer names ten members at most, and only what has the form of an id of attenuo.
  7. **The body limit** of a call for a group is 64 KiB and 512 bytes for each member of `max_members`. All bodies over 64 KiB share a bound on memory (second round, 8), and wait for a place. A short body never waits. The time a body waits for a place was a part of its time until the fourth round.
  8. **New in the store**, read only: a page of groups without their members, the members of a page, the names of the groups of a page of accounts, and the count of groups and members. The Postgres store plans each account call for its own list of ids (`plan_cache_mode`, for the transaction only): a plan that was kept from a short list made the sign-out of a very large group more than twice as slow.
  9. **The metrics** have the groups, the members and their caps, and the log warns from 80 percent on.
  10. **The section is accepted**, with a warning at start that it is experimental, and the two test-only ways to turn it on are gone. The server has no command that checks a config without a start, the CLI does not read the server's config, and there is no OpenAPI file, so nothing had to be changed there.
  11. **The provider's tokens and the tenants' operators** (PR 3, point 10). `refuse_provider_tokens` in `console_scim.rs` refuses a tenant whose operator has one of the provider's tokens in force, expired or not. The start with tenancy on and the tenants reload call it, and a takeover runs that same reload. Such a tenant is not served at a start and keeps what it had at a reload, as for the token of a platform credential, and the reason has the same form. The operators it keeps can include one whose token the provider has now, after a takeover with other tokens. So each request of a tenant's admin routes compares the token with those of the provider too (`CredentialsNow::providers_operator`), and such an operator is nobody there. The provider's listener does not ask.
  12. **What a large group costs.** Measured on a machine with 4 CPUs, with the client in the same process, 4096 live sessions, and every account in one group:

  | Call | SQLite, default caps (5000 accounts) | Postgres, same | SQLite, largest caps (100000 accounts) | Postgres, same |
  |---|---|---|---|---|
  | `PUT` of all into an empty group | 68 ms | 164 ms | 1.2 s | 3.3 s |
  | `PUT` of the same list again | 33 ms | 59 ms | 0.7 s | 1.0 s |
  | `PUT` of an empty list, all signed out | 51 ms | 113 ms | 0.7 s | 1.8 s |
  | `DELETE` of the full group | 49 ms | 127 ms | 0.6 s | 2.1 s |
  | `PATCH` that takes one person out | 13 ms | 33 ms | 0.3 s | 0.4 s |

  At the largest caps on Postgres one call holds the account tables for 2 to 3 seconds, and a sign-in waits for it. That is under the timeout of a statement (5 s).

  Tests, all in the library of `attenuo-server` unless a note says otherwise. "Tables" are the four tests of `provider_tests/group_tests.rs`, one row for each form of a call: `a_put_signs_out_whoever_is_not_on_its_list`, `a_patch_signs_out_whomever_it_takes_out`, `a_refused_patch_leaves_the_group_and_signs_people_out` and `a_repeated_create_is_no_success_and_signs_people_out`. After each call they look at the answer, every session and its role, the state of every account (one of them blocked), the stored members, the mark, the records and the metric. On Postgres the same tables run in `every_group_change_works_on_the_leader_of_a_cluster`:

  | From the list above | Test |
  |---|---|
  | The role stays or the session is gone; no group call changes an account | tables |
  | The code for roles does not name the group tables | `scim_tests.rs` `no_role_is_worked_out_from_an_account_or_a_group` |
  | A callback that is overtaken | `a_sign_in_that_a_removal_overtakes_makes_no_session` |
  | An unknown member, a group as a member, another path for `members` | tables; `group_read_tests.rs` `a_group_is_no_member`, `a_path_that_names_members_in_another_form_is_refused` |
  | The same create twice, with and without `externalId`; a name or an `externalId` in use | `a_name_and_an_external_id_are_in_use_once`, tables |
  | A `GET` after a refused `PATCH` | tables |
  | A `PUT` without `members`, with `null`, with an empty list | tables |
  | A good removal beside something refused | tables |
  | A list at the member cap | `a_list_at_the_member_cap_fits_the_body_limit`; `body_tests.rs` `a_full_list_fits_into_the_limit` |
  | `Members`, and the name with the URN | tables; `group_read_tests.rs` `members_and_their_keys_are_read_in_any_case_and_with_the_urn` |
  | A deleted account: its id is taken out or named, it is not shown | `a_deleted_account_keeps_its_groups_and_is_not_shown` |
  | A `remove` with a list; an add and a removal of one person | tables |
  | `members` twice in one object | tables; `group_read_tests.rs` `members_twice_keep_only_those_on_every_list` |
  | A later list after a `PUT` without `members` | `after_a_list_that_is_not_complete_the_next_whole_one_signs_out_all_others` |
  | A removal without its record | `a_group_change_stands_without_its_record` |
  | Removals while lookups are at their limit | `group_removals_get_through_while_lookups_are_at_their_limit` |
  | The fuzz target | `scim_body` takes group bodies and filters |
  | The provider's tokens against the operators of tenants | `tenant_views_tests.rs` `a_tenant_operator_with_the_providers_token_is_refused_at_start`, `a_tenants_reload_refuses_a_tenant_operator_with_the_providers_token`; cluster `a_takeover_refuses_a_tenant_operator_with_the_providers_token` in `join_settings/cluster_tests.rs` |

  The rest: `a_group_from_its_create_to_its_delete`, `an_answer_without_members_reads_no_member`, `the_groups_are_paged_with_and_without_a_filter`, `group_calls_at_one_moment_are_one_after_the_other`, `the_admins_credentials_are_the_same_after_every_group_call`, `a_group_of_another_issuer_is_not_there`, `the_calls_of_a_large_provider_in_their_order` (the shapes of Microsoft's page; no provider was asked; the shapes that Okta is said to send are in `a_patch_in_forms_that_were_not_checked`), `a_full_table_of_groups_or_members_names_its_setting`, `the_log_warns_before_a_table_of_groups_is_full`, `long_bodies_share_a_bound_and_hold_no_short_call_up`, `an_answer_and_the_log_hold_no_value_of_a_group_call`, `a_store_that_fails_changes_no_group`, `only_a_group_change_that_ends_a_session_uses_the_slack`, `an_admin_reads_the_groups_and_nobody_else_does`, `a_start_takes_the_section_and_says_that_it_is_experimental`, and the property tests of `group_read_prop_tests.rs` (`a_removal_is_never_lost`, `a_part_that_names_a_kept_attribute_is_applied_or_refused` and 3 more). On Postgres: `the_group_calls_work_on_the_leader_of_a_cluster`, `a_group_change_whose_answer_was_lost_has_a_record_or_a_line`, and in the store `a_call_with_a_list_is_planned_for_that_list`. With the real binary: `tests/scim.rs` `the_binary_ends_the_session_of_a_person_who_leaves_a_group`, and with two nodes `tests/cluster_postgres.rs` `a_person_who_leaves_a_group_is_signed_out_on_the_next_leader`. The example config: `the_example_config_has_a_section_that_is_accepted`.

  Mutations, each written by hand, seen to fail, and taken back. They were built behind a switch into the test programs and run one at a time. The tests of the server ran on SQLite and on Postgres, and at least one of the cluster tests failed for each mutation. "Unit" and "conformance" are the tests of the store in `attenuo-audit`. A conformance case counts once for each form of the memory and SQLite stores (sealed or not, default or other tenant). Its Postgres cases ran without a mutation only:

  | Mutation | What failed |
  |---|---|
  | Set `active` from a group call | tables, `a_deleted_account_keeps_its_groups_and_is_not_shown`; both cluster tests |
  | Answer success for an unknown member | `a_put_signs_out_whoever_is_not_on_its_list`, `a_refused_patch_leaves_the_group_and_signs_people_out` and 4 more; both cluster tests |
  | Skip the change counter | `a_sign_in_that_a_removal_overtakes_makes_no_session` and 6 more; 96 conformance |
  | Treat a rename as no change | tables, `a_group_from_its_create_to_its_delete`, `a_name_and_an_external_id_are_in_use_once` and 7 more; 5 unit, 70 conformance |
  | Commit the members first and delete the sessions in a second transaction | `a_store_that_fails_changes_no_group`, `a_group_change_stands_without_its_record` and 6 more; 20 conformance |
  | Refuse the whole call for one unknown member | `a_put_signs_out_whoever_is_not_on_its_list`, `a_refused_patch_leaves_the_group_and_signs_people_out` and 4 more; 5 unit, 120 conformance |
  | Check the whole call before the removal | the same two and 12 more; 11 unit, 130 conformance |
  | Leave `incomplete` out | `after_a_list_that_is_not_complete_the_next_whole_one_signs_out_all_others` and 8 more; 12 unit, 130 conformance |
  | Store the known adds of a refused `PATCH` | `a_refused_patch_leaves_the_group_and_signs_people_out` and 3 more; 4 unit, 30 conformance |
  | Roll the ended sessions back together with a refused `PATCH` | `a_refused_patch_leaves_the_group_and_signs_people_out` and 11 more; 7 unit, 60 conformance |
  | Answer success to a repeated create | `a_repeated_create_is_no_success_and_signs_people_out`, `a_name_and_an_external_id_are_in_use_once` and 8 more |
  | Do not check the provider's tokens at a start with tenancy on | `a_tenant_operator_with_the_providers_token_is_refused_at_start` |
  | Do not check them in a tenants reload | `a_tenants_reload_refuses_a_tenant_operator_with_the_providers_token`, `a_takeover_refuses_a_tenant_operator_with_the_providers_token` |
  | Check only those that have no end | `a_tenants_reload_refuses_a_tenant_operator_with_the_providers_token` |

  **Second round.** What changed after the first build. The forms are in the ADR, section 7, "More forms of a group call":

  1. **A group as a member without an id that can be read** was dropped, and the call answered success. It is refused, and marks the group where it could be added or kept. A property test and the fuzz target ask for each item of each list of members, in each call: the store gets its id, or the call is refused.
  2. **`Group.members`, `Group.displayName` and `Group.externalId`,** also behind a URN, were taken for attributes that are not kept. They are refused, as `User.active` is (PR 4, third round). `is_attribute_itself` in `names.rs` says which names can mean nothing but the attribute. The value of such a `members` is read for what it takes away. One with a sub-attribute or a filter (`Group.members.value`) is refused without a look at its value.
  3. **An attribute beside `op`, `path` and `value`** (`{"op": "add", "members": [...]}`) is refused with an error of its own, and members there mark the group. Beside a path and a value that are right it was dropped, and the call answered success.
  4. **The answer to a refused removal** says "not taken out", and not "not taken as members".
  5. **A bound on the calls inside the store** (`store_places.rs`): one on SQLite, a quarter of the pool and at most four on Postgres. A call waits for a place without a thread and without a connection, and one that takes access away goes first. Before, the calls of a large sync could hold every connection while they waited for the lock of the console's tables. An audit record is written outside of the place. A `PATCH` or `PUT` is read before the call takes one. The ADR, section 8, says what stays shared.
  6. **A removal in a form that is refused signs out whom it names,** and not everyone or nobody. The table is in the [HTTP reference](../reference/http-api.md#groups-from-the-identity-provider). A value that cannot be told from "all of them" still signs everyone out. One in which nobody can be read has a line in the server log.
  7. **`Group` alone** as a path or a key is a name that is not read, and is refused. An `add` or a `replace` of members without a `value` sets the mark.
  8. **The bound on long bodies counts memory** and not text, with factors that were measured with a counting allocator. Reading takes at most 2.3 bytes for each byte of text, text included, and 3 are charged. The store takes 767 bytes for each id with an account and 335 to 433 on average for the most ids that a call can have; 800 and 450 are charged. So that this is a bound, a call has at most `max_accounts` and `max_members` ids and operations together, and a text that is no id of attenuo is counted and not kept.
  9. **An item of a list is read in the time that its length takes,** whatever it holds. `group_members.rs` compares an id only with the first one of the item. The test counts the comparisons, not the time.
  10. **A timeout of the store** was only described before. A test on Postgres shows that a sign-out which passes `statement_timeout_ms` or `lock_timeout_ms` changes nothing and what the log says.
  11. **Beside the calls:** a sign-in that crosses a takeover while the person is taken out has a test, the message for a missing key names its own table, and `attenuo admin operator reload` prints `console_scim_tokens`.

  What the bound of point 5 does. A debug build on 4 CPUs, 5001 accounts, one group, and clients that send `PUT` with one of two lists of 2500 people in turn, for 20 seconds. Median and worst time of a call beside them:

  | Store, clients, places | `/readyz` | Look up a lease | Mint a token | Console sign-in | Delete of a person | `PUT`s done, refused |
  |---|---|---|---|---|---|---|
  | Postgres, none | 7 / 10 ms | 5 / 9 ms | 18 / 30 ms | 23 / 42 ms | 6 / 9 ms | |
  | Postgres, 40, no bound | 2.8 s | 2.6 s | not measured | 9.6 s | 5.2 s | 138, 7 |
  | Postgres, 40, 4 places | 14 / 34 ms | 10 / 21 ms | 40 / 58 ms | 440 / 494 ms | 5.1 / 5.3 s | 239, 0 |
  | SQLite, none | 3 / 20 ms | 2 / 3 ms | 5 / 40 ms | 10 / 12 ms | 2 / 3 ms | |
  | SQLite, 16, no bound | 132 / 299 ms | 57 / 339 ms | 4.4 / 5.4 s | 5.7 s | 1.5 s | 254, 0 |
  | SQLite, 16, 4 places | 86 / 238 ms | 171 / 466 ms | 639 / 816 ms | 774 / 1069 ms | 1.3 / 1.5 s | 272, 0 |
  | SQLite, 16, 1 place | 48 / 120 ms | 16 / 135 ms | 50 / 170 ms | 179 / 221 ms | 1.1 / 1.3 s | 323, 0 |

  Mutations of the second round, built behind a switch into one test program of the server and run one at a time, on SQLite. Without a mutation all 70 tests of these parts passed:

  | Mutation | What failed |
  |---|---|
  | Say nothing about a group without an id | `every_item_of_a_list_is_taken_or_refused`, `a_group_without_an_id_is_never_dropped`, `after_a_list_that_is_not_complete_the_next_whole_one_signs_out_all_others`, tables |
  | Say nothing about an item that is no object | `every_item_of_a_list_is_taken_or_refused`, `an_item_that_is_not_an_object_with_one_id_is_not_read`, tables and 2 more |
  | Do not know `Group` in front of a name | `a_group_has_names_of_its_own`, `a_part_that_names_a_kept_attribute_is_applied_or_refused`, tables and 6 more |
  | Do not look at the value of a path `Group.members` | `members_under_another_name_are_refused_and_take_away`, `a_removal_is_never_lost`, tables |
  | The same for a key `Group.members` | the same three and `attributes_beside_the_value_are_refused_and_take_away` |
  | Do not count it as a second list in a `PUT` | `members_under_another_name_are_refused_and_take_away`, `a_put_signs_out_whoever_is_not_on_its_list` |
  | Take `members.value` for `members` | `a_name_with_nothing_behind_it_is_the_attribute_itself`, `a_path_that_names_members_in_another_form_is_refused`, tables |
  | Let a list be whole beside a removal that is not read | `members_under_another_name_are_refused_and_take_away` |
  | Drop what stands beside the value | `an_attribute_beside_the_value_is_refused`, `attributes_beside_the_value_are_refused_and_take_away`, tables |
  | Refuse it without the mark | the first two of these |
  | Do not take out whom it takes out | `attributes_beside_the_value_are_refused_and_take_away`, tables |
  | Say "not taken as members" for a removal | `an_answer_tells_who_was_not_taken_out`, `an_answer_and_the_log_hold_no_value_of_a_group_call` |
  | Name ten ids of each kind | `an_answer_tells_who_was_not_taken_out` |

  Mutations for points 5 to 11, in the same way, on SQLite and with one node on Postgres. Without a mutation all 110 tests of the parts for the provider passed. "Tables" is `a_refused_patch_leaves_the_group_and_signs_people_out`:

  | Mutation | What failed |
  |---|---|
  | Give the provider the whole pool of Postgres | `a_store_has_a_few_places` |
  | Give it four places on SQLite | `one_call_at_a_time_is_inside_the_store`, `a_delete_overtakes_the_lookups_that_wait` and 3 more |
  | Leave the bound out | `one_call_at_a_time_is_inside_the_store`, `calls_that_wait_for_a_lock_leave_the_pool_to_the_gateway` and 7 more |
  | Give the place back before the call is in the store | the same two and 4 more |
  | Give the other calls every place | `a_place_is_left_for_a_call_that_takes_access_away`, `calls_that_wait_for_a_lock_leave_the_pool_to_the_gateway` |
  | Let the other calls go first | `a_delete_overtakes_the_lookups_that_wait`, `the_order_of_those_that_wait` and 3 more |
  | Put a change whose record is written behind the others | `the_order_of_those_that_wait` |
  | Count a place that was given to a call that is gone | `a_call_that_gives_up_takes_no_place` and the tests that wait after it do not end |
  | Write the first record inside of the place | `a_record_that_takes_its_time_holds_no_other_call_up`, `a_create_that_finds_no_place_again_makes_no_account` |
  | Write the late records inside of it | `a_record_that_takes_its_time_holds_no_other_call_up` |
  | Go on when no place comes free again; write no second record then (one each) | `a_create_that_finds_no_place_again_makes_no_account` |
  | Look through all ids of an item for each new one | `an_item_is_read_in_the_time_that_its_length_takes` |
  | Do not read an id in a list that is no object | `a_removal_in_another_form_takes_out_whom_it_names`, `a_removal_is_never_lost`, tables and 1 more |
  | Do not read an id in the place of the list | `a_removal_in_another_form_takes_out_whom_it_names`, tables |
  | Take one object in the place of the list for all | `a_removal_in_another_form_takes_out_whom_it_names`, `a_value_that_is_no_list_is_never_a_whole_list`, tables |
  | Do not read a `$ref` alone | `a_removal_in_another_form_takes_out_whom_it_names`, `a_removal_is_never_lost`, tables |
  | Read a `$ref` beside an id too | `a_removal_in_another_form_takes_out_whom_it_names` |
  | Do not take out whom a list without a path names | `a_removal_in_another_form_takes_out_whom_it_names`, `a_removal_is_never_lost`, tables |
  | The same for a path that names a part of one member | `a_removal_in_another_form_takes_out_whom_it_names`, `a_removal_is_never_lost`, tables |
  | The same for the value beside a path that is not read, or under such a key (one each) | `a_removal_in_another_form_takes_out_whom_it_names` |
  | Say nothing about a text that is no id, to add; to take out (one each) | `every_item_of_a_list_is_taken_or_refused`, `a_text_that_is_no_id_is_counted_and_not_kept` |
  | Refuse it without the mark | `every_item_of_a_list_is_taken_or_refused` |
  | Say that nobody can be read whenever a removal is refused | `a_removal_that_names_nobody_has_one_line_in_the_log`, `a_removal_in_another_form_takes_out_whom_it_names` and 2 more |
  | Leave the line in the log out | `a_removal_that_names_nobody_has_one_line_in_the_log` |
  | Take `Group` alone for a name that is not kept | `a_group_has_names_of_its_own`, `a_removal_is_never_lost`, tables and 5 more |
  | Sign nobody out at a `remove` of `Group` | `a_removal_is_never_lost`, `a_remove_without_a_path_is_refused_and_takes_out_whom_its_value_names` |
  | Leave the mark out at an `add` without a `value`; at a `replace` (one each) | `an_operation_on_members_without_a_value_sets_the_mark` |
  | Do not count the ids of a `PUT`; of a `PATCH`; sign nobody out at too many; set the mark at each such call (one each) | `a_call_with_too_many_members_is_refused_and_takes_everyone_out` |
  | Allow one id in a call | `a_list_at_the_member_cap_fits_the_body_limit`, tables and 18 more |
  | Keep a long text as it came | `a_text_that_cannot_be_stored_is_cut` |
  | Cut a long name to one that is read | `a_long_name_stands_for_the_same_when_it_is_cut` |
  | Count the text once; do not count the ids (one each) | `a_body_is_counted_by_the_memory_that_it_can_take` |
  | Do not look at the counter of changes when a sign-in ends | `a_sign_in_that_crosses_a_takeover_sees_who_was_taken_out` |
  | Name the table above the one that misses a key | `a_missing_key_is_named_with_its_table` |
  | Take the header for every kind of error | `toml_error_text_never_repeats_a_value` |
  | Do not print `console_scim_tokens` | `operator_cmd.rs` `reload_says_what_became_of_the_providers_tokens` |
  | Take no lock in `lock_accounts` (`attenuo-audit`, Postgres) | `a_callback_waits_for_a_change_and_makes_no_session`, `a_change_waits_for_a_callback_and_ends_its_session` |

  **Third round.** The last round of PR 4 and main are merged in, and four things changed:

  1. **One reader of JSON for both.** `fold.rs` reads the body of a group from the same `Rest` as `json.rs` reads that of a user, and no longer through a visitor of `serde_json`. So a value or a name that cannot be read is refused in its place in a call for a group, and whom the rest takes out is signed out. Before, half of a surrogate pair anywhere in the body lost every removal in it. `Rest::of` checks the JSON and skips the byte order mark for both. `User` alone and `Group` alone are one rule in `names.rs`.
  2. **The section is accepted.** `accept_scim`, the two constructors for the tests and the test that listed them are gone. In their place are a real start with the section on SQLite, which refuses it beside `[encryption]`, and one on Postgres. `tenants_are_put_in_force_only_after_their_operators_were_compared` reads the source: wherever the tenants of the directory are put in force, those with an operator that has the token of the provider are refused first. There are two such places, the start and the reload, and a takeover uses the second.
  3. **A short call that takes access away goes before the long lists** that wait (`Turn` in `store_places.rs`; the ADR, section 8, has the order). A long list has its turn after eight short calls.
  4. **A wait for the lock of the console's tables that takes too long is a 503 `overloaded`.** The store tells it apart from a statement that is slow, as it does for the quotas of a tenant (`ACCOUNTS_BUSY` in `attenuo-audit`). A slow statement stays a 500.

  What point 3 does, measured as in the table of the second round. Before it a delete had its place behind the lists that waited. The second round measured 5.1 s on Postgres before long bodies shared a bound on memory; the numbers here are of the same day and the same program, with a switch:

  | Store, clients | Delete of a person before | Delete of a person now | `PUT`s done before, now | Console sign-in now |
  |---|---|---|---|---|
  | Postgres, 40 | 1.07 / 1.38 s | 237 / 436 ms | 216, 225 | 296 / 499 ms |
  | SQLite, 16 | 1.12 / 1.21 s | 54 / 146 ms | 178, 231 | 204 / 334 ms |

  Mutations of the third round, built behind a switch as before. Without a mutation all tests that were run passed:

  | Mutation | What failed |
  |---|---|
  | Say nothing about a name that cannot be read: in a member; among the attributes; in an operation; beside `Operations` (one each) | `a_name_that_cannot_be_read_loses_nobody_who_is_taken_out` |
  | End the object at such a name | the same, and the property tests do not end |
  | Say nothing about a text that cannot be read | `a_value_that_cannot_be_read_loses_nobody_who_is_taken_out`, `every_item_of_a_list_is_taken_or_refused`, `an_attribute_beside_the_value_is_refused` |
  | Read 3 levels of a group | `the_message_of_a_patch_must_be_one`, `a_removal_is_never_lost` and 27 more |
  | Do not skip the byte order mark | `one_byte_order_mark_in_front_of_a_group_is_skipped`, `one_byte_order_mark_in_front_is_skipped` |
  | Take `User` and `Group` alone for names that are not kept | `a_user_in_another_form_is_never_taken_for_an_unknown_name`, `a_group_has_names_of_its_own` and 10 more |
  | Know only `User` alone | `a_group_has_names_of_its_own`, `a_removal_is_never_lost` and 4 more |
  | Refuse the section at a start | `a_start_takes_the_section_and_says_that_it_is_experimental`, `a_start_takes_the_section_for_a_scim_provider` and all tests of the provider that were run |
  | Do not compare the tokens of tenants at a start | `a_tenant_operator_with_the_providers_token_is_refused_at_start` |
  | The same at a reload | `a_tenants_reload_refuses_a_tenant_operator_with_the_providers_token`, `a_takeover_refuses_a_tenant_operator_with_the_providers_token` |
  | Take either check out of the source | `tenants_are_put_in_force_only_after_their_operators_were_compared` |
  | Leave the issuer out of the line about ended sessions | `the_log_names_the_settings_that_changed` |
  | Let the long lists go first | `a_short_call_that_takes_access_away_overtakes_the_long_lists`, `the_order_of_those_that_wait` and 3 more |
  | Give them every place | `a_place_is_left_for_a_short_call_that_takes_access_away`, `calls_that_wait_for_a_lock_leave_the_pool_to_the_gateway` |
  | Do not count them among those inside | `one_call_at_a_time_is_inside_the_store` and 2 more |
  | Never give a long list its turn; do not count again after one; count while none waits (one each) | `many_short_calls_do_not_hold_a_long_one_up` |
  | Put a call that comes back behind the others | `a_call_steps_out_and_comes_back` |
  | Take a deactivate for a long call; a delete; a short `PATCH` (one each) | `a_short_call_that_takes_access_away_overtakes_the_long_lists` |
  | Take the delete of a group for a short call; a `PATCH` that shows the members (one each) | the same |
  | Take a rename for short; another `externalId`; members that are not read; a whole list; any number of ids (one each) | `a_short_call_names_a_few_people` |
  | Answer a wait that took too long with a 500 | `a_change_that_waits_too_long_for_the_others_is_to_be_sent_again`, `a_full_writer_share_is_an_overload_and_a_full_queue_a_fault` |
  | Know only `lock_timeout_ms` | `a_change_that_waits_too_long_for_the_others_is_to_be_sent_again` |
  | Take a slow statement for such a wait | `a_change_that_passes_a_timeout_of_the_store_is_not_made` |
  | Do not know that nothing was written then (`attenuo-audit`) | `only_a_certain_answer_says_that_nothing_was_written` |

  **Fourth round.** Nothing new is asked of the store. What changed:

  1. **A call that gives access never undoes a block that arrived after it.** Before, a deactivate that went ahead of a waiting `active: true` was undone by it. `arrivals.rs` gives each call for an account a number before the body is read. A call that takes access away leaves its number at the account (id, `externalId`, `userName`) before its write, also when it then changes nothing or fails. A call that gives access looks there after its look at the account, and again after its record, and answers the `409` of `ChangedMeanwhile`. The store's counter of changes, read at the arrival, was the other choice. It would need a store call before the call has its place, and a sign-out by a group raises it too, so people who are only moved between teams would get a `409`.
  2. **All changes of groups keep their order**, and one is inside at a time (`Turn::Group`). Only a `PATCH` that removes at most 100 named people and does nothing else goes ahead. That is not safe in every order by itself: ahead of an earlier `add` it is, because whom it names is signed out in any case; but a later `add` of the same person must not go ahead of it. So nothing passes a short call that came earlier. A `remove` of all members is no short call, because it signs out only who is stored.
  3. **Every line has its turn** after eight calls of the lines before it: lookups, creates and lifted blocks too.
  4. **The lists of an operation with several `op`** are counted once for each reading, as each is kept.
  5. **An empty list beside a path that names one member** is like no value, so the member is taken out. It was refused before, and the provider would have sent it for ever.
  6. **The time of a long body** begins when it has room.
  7. **A panic after a change** loses no record: `Drop` of `Accounts` writes it, or logs and counts it.
  8. **`tenancy::merge` takes a `Compared`**, which only `compare_tokens` makes. This takes the place of the test of the third round that read the source.
  9. **`scim_store_calls`** shows the calls inside the store and those that wait.
  10. **`Rest` and `serde_json`** are compared by property tests and by the fuzz target (`alike.rs`).

  What point 2 does, measured with a debug build, 4 CPUs, 5120 accounts, and clients that each send whole lists of 2500 without a pause for 20 s, while people are deleted one after the other (median / worst). The program is another one than that of the third round, and its lists change every member each time, so the numbers of the two are not to be compared:

  | Store, clients | Delete of a person | Lookup | `PUT`s done |
  |---|---|---|---|
  | Postgres, 40, up to three group changes inside | 461 / 485 ms | 1.32 / 1.45 s | 186 |
  | Postgres, 40, one inside | 28 / 178 and 30 / 553 ms (two runs) | 4 / 9 ms | 161, 160 |
  | SQLite, 16 | 191 / 388 ms | 1.26 / 1.32 s | 159 |

  On SQLite a delete waits for the one list that is inside, and a lookup for eight of them.

  Mutations of the fourth round, built behind a switch as before. Without a mutation all tests that were run passed:

  | Mutation | What failed |
  |---|---|
  | Do not look for a later block in an update; in a create; after the record (one each) | `a_call_that_waits_does_not_undo_a_later_block`, and the same on Postgres (`_on_the_leader`) |
  | Look for it only before the look at the account | the same two, `a_block_beside_a_call_that_is_inside_is_not_undone` |
  | Leave the number only after the write | `a_block_beside_a_call_that_is_inside_is_not_undone` |
  | Leave it only when the account was active; not at a create; not at a delete; only at the id (one each) | `a_call_that_waits_does_not_undo_a_later_block` and more |
  | Give the number after the body was read | `a_block_while_the_body_comes_is_the_later_one` |
  | Do not compare the `externalId`; the `userName`; compare the `userName` as it is written (one each) | `a_call_that_waits_does_not_undo_a_later_block`, `a_block_counts_for_the_calls_that_came_before_it` |
  | Do not compare the id | `a_block_counts_for_the_calls_that_came_before_it` and 2 more |
  | Count an earlier block too | `a_block_counts_for_the_calls_that_came_before_it` |
  | Keep the number of the block that is made last, not of the one that arrived last | `the_later_one_of_two_blocks_counts` |
  | Forget nothing; forget all when one call ends (one each) | `nothing_is_kept_for_calls_that_are_gone` and more |
  | Take an `add` for a short call | `the_changes_of_a_group_keep_their_order`, `a_short_removal_names_a_few_people` and 1 more |
  | Take a whole list, or a `remove` of all, for one | `a_short_removal_names_a_few_people` |
  | Take the delete of a group for one; a removal that shows the members (one each) | `a_short_call_that_takes_access_away_overtakes_the_changes_of_groups` |
  | Put the create of a group in the last line | `the_changes_of_a_group_keep_their_order` |
  | Let the last change of a group go first | the same and 3 more |
  | Let two changes of groups inside; let one inside beside a short call that came earlier (one each) | `the_changes_of_groups_are_made_one_after_the_other` |
  | Let a turn go ahead of a short call that came earlier | `no_turn_goes_ahead_of_a_short_call_that_came_before` |
  | Give no turn to the changes of groups; to those with a record; to the others (one each) | `no_line_waits_for_good_while_another_keeps_coming` and 1 or 2 more |
  | Do not count again after a turn; count while nobody waits (one each) | `many_short_calls_do_not_hold_a_change_of_a_group_up` |
  | Count the ids of an operation once | `a_call_with_too_many_members_is_refused_and_takes_everyone_out` |
  | Refuse the empty list beside one member | `one_member_in_a_path_can_only_be_removed` |
  | Do not begin the time of a body again | `a_body_that_waited_for_room_has_its_whole_time` |
  | Write nothing at a panic; do not log when that write fails; keep the place meanwhile (one each) | `a_panic_after_a_change_does_not_lose_its_record` |
  | Swap `inside` and `waiting` | `the_metrics_show_the_line_at_the_store` |
  | End a text at a wrong quote; count brackets inside of texts; do not count `[`; keep the byte order mark (one each) | `every_json_is_read_as_it_was_written` and more |
  | Do not check what is behind the JSON | `any_bytes_are_read_alike`, `a_broken_json_is_refused_by_both_or_read_alike` |
  | Leave the tokens of the provider out of `compare_tokens` | `a_tenant_operator_with_the_providers_token_is_refused_at_start`, `a_tenants_reload_refuses_a_tenant_operator_with_the_providers_token`, `a_takeover_refuses_a_tenant_operator_with_the_providers_token` |
  | Leave the platform's out | `a_tenant_operator_with_a_platform_token_is_refused_at_start`, `a_tenants_reload_refuses_a_tenant_operator_with_a_platform_token` |

  Mutations for the tokens compared at each request (point 11), by hand, one at a time. "Flow" is `the_providers_token_is_no_tenant_operators_token` (SQLite, the main, the admin and the console listener), "takeover" is `after_a_takeover_the_providers_token_is_no_tenant_operators_token` (Postgres), and "unit" is `a_tenants_operators_are_its_own_and_a_shared_digest_is_nobodys`:

  | Mutation | What failed |
  |---|---|
  | Do not compare in `CredentialsNow::authenticate` | flow, takeover, unit |
  | Give the request no tokens of the provider | flow, takeover |
  | Compare with the provider's live tokens only | flow, unit |
  | Do not log the tenant and the operator | flow |

  A last change after the fourth round: the number of a call for an account is given in front of the leader gate (`limits::in_flight`), and no longer when its handler starts. Calls wait at that gate while a node begins to lead, and go on in any order. `a_node_that_does_not_lead_sends_the_provider_away` counts the numbers of calls that the gate refused, and fails when the number is given behind it. The ADR now says that a change of a group takes its place in the line once its body is read, and what follows from that.

### PR 6. Docs, and real IdPs when there are test accounts

- **Scope.** The threat model (a stolen SCIM token, an open port, a wrong `join_claim`, a restore or a lossy failover and the steps after it), the upgrading guide, and a setup page per IdP with the day-one test. The admin console guide says that no person may be able to set the value of `join_claim` for themselves. The notes from the vendors' pages in the ADR are read again at the pages and get their links.
- **Tests.** The docs' config shapes are parsed by the real server. Then, by hand, each IdP the owner has a test tenant for: create, look up, deactivate, activate, delete, wrong token, a person taken out of a group (does the next ID token have the new groups?), and how long a change takes.
- **Must not break.** An IdP that was not tried is marked **untested**. The experimental mark stays until at least one commercial IdP was tried for sign-in and for SCIM.
- **As built: the documents.** The [guide](../guides/console-scim.md), a page each for [Okta](../guides/console-scim/okta.md), [Microsoft Entra ID](../guides/console-scim/entra-id.md) and [another provider](../guides/console-scim/other-provider.md), the threat model, and parts in the guides for the bridge, upgrades, backups and high availability. What differs from the scope above, or is left:
  1. Keycloak has no page: its SCIM support is a server, and its documentation describes no client.
  2. The notes in the ADR on Entra ID and Keycloak have links now. What is said about Okta is not checked, and marked so.
  3. Microsoft writes that its service accepts TLS 1.2 only, and the listener speaks TLS 1.3 only. So Entra ID needs a TLS proxy in front. The guide, the page and the config reference say so.
  4. **authentik 2026.11.1 was tried** on 2026-12-24, with every test by hand of the list above but the wrong token, by a script that anyone can run again (`scripts/live-authentik-scim-smoke.sh`), and has a [page](../guides/console-scim/authentik.md). The trial found one thing: authentik renames a group with a `PATCH` that has no `schemas`, and attenuo refused it. It is read now (`a_patch_in_the_form_of_authentik`, `a_patch_may_leave_out_its_schemas`; with the old check back, both fail, and so does the script). No commercial provider was tried. The first of the tests above is left too: the examples in the guide have only keys that the server reads, but no test starts a server with them. A test starts from the example config, which has the same values.
  5. The guide has one order for the first setup, and the page of each provider says which of its steps it is. In that order one small group is sent before the day-one test, because the test takes a person out of a group. A call from outside shows that the address, the certificate and the token are right before anyone opens the provider's admin pages. It was not run against a server.
  6. The [high availability guide](../guides/high-availability.md#changing-the-identity-providers-token) has the steps for a new token on every node, and what a node shows between them. The guide and the HTTP reference name the settings and the tokens in the digest of the cluster. The texts on the callback and the step-up say what the account check adds.
  7. The guide has a part for the person on call, [When a call fails](../guides/console-scim.md#when-a-call-fails): each answer that is about the server, with what to do, the order in which waiting calls are made, and what `scim_store_calls` shows. The ways back say what to do on a Postgres cluster, where a restart alone leaves no node that serves.

## 4. What depends on tenancy

| Item | Needs 13c-8? |
|---|---|
| PR 1 to PR 6 | No. One console provider, one connection, platform tables. PR 2 only waits its turn for the schema |
| Records in the platform chain, not the default chain | Follows tenancy by itself (`audit_platform` chooses the chain) |
| A SCIM connection per tenant | Yes, and first a console provider per tenant, which has no design. It needs its own ADR |

## 5. Local proof and real proof

| Question | Local | Real IdP |
|---|---|---|
| A blocked account cannot get in, races included | yes | |
| A SCIM call gives no role | yes | |
| Leaving a group ends the sessions | yes | |
| The next ID token has the new groups | | yes, per IdP |
| SAML through Keycloak works | yes, realm to realm | the company's IdP |
| The IdP accepts our answers at setup | | yes |
| `join_claim` equals `externalId` | | yes, per IdP |
| How long a removal takes | | yes, per IdP |

## 6. Later, only if asked

- **B5, asking the IdP again with a refresh token:** when users cannot open a port. It needs its own design for keeping the token sealed.
- **B4, back-channel logout:** when users of an IdP that sends it ask.
- **A2, SAML in attenuo:** only under owner decision 2, with its own ADR.
