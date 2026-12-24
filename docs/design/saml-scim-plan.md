# SAML and SCIM for console operators: plan

- Status: proposed, with [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md). The owner's answers are recorded there (2026-12-22). PR 1, the bridge guide, is merged. PR 2, the store part of the SCIM endpoint, is built. PR 3, the config and the login rule, is built; every start still refuses the config, so only tests turn it on. PR 4 to PR 6 are to be built next.
- Date: 2026-12-22. Base: schema 21.
- Shape: no SAML in attenuo, a tested bridge guide instead; a small SCIM endpoint that can block a console account and end its sessions, lift that block, or end the sessions of a person who leaves a group, and can never give a role; off by default.
- Builds on: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 9 and PR 14 to PR 16 of the [multi-tenancy plan](multi-tenancy-plan.md) (console sign-in, sessions, step-up, revocation).

The plan follows the owner's answers. The facts about SCIM that PR 2 relies on were checked against RFC 7643 and RFC 7644, and the ADR lists them with their sections. What it says about each IdP, and the rest about SCIM, is from memory: each PR checks the facts it relies on. PR 4 and PR 5 first read RFC 7644 sections 3.12, 3.14 and 4, and the part about groups in RFC 7643 section 8.7.1. New names (config keys, tables, codes, routes) are proposals.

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
- `[admin_ui.scim]` is refused at start until PR 5. Tests turn it on through a test-only constructor.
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
  3. The company's user id is not passed on as a claim. Nothing can use it before the config is accepted. PR 6 adds it to the guide with `join_claim`.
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
  3. **Order of the start.** The rules of the section run first and name a mistake, then the start refuses the section. The seam for tests is `AppState::from_config_accepting_scim_for_tests` (`cfg(test)`), and one more for Postgres.
  4. **A value that names no account** answers `console_login_id_token_invalid` with a fixed reason: `join_claim_missing`, `join_claim_not_a_string`, `join_claim_empty`, `join_claim_nul` or `join_claim_too_long`. One warning a minute for each issuer and reason names the claim, never the value. A step-up refused like this leaves the session as it was.
  5. **A refused step-up** of an unknown or a blocked account ends the session in the store, and the page's next request shows the sign-in, as after `console_step_up_no_role`.
  6. **When the join settings are applied.** A single node does it at the end of its start, before a listener answers. A cluster does it in the takeover, after the digests were compared and the promotion was recorded, and before the node serves. Both do it always, also without `[admin_ui.scim]` and without `[admin_ui.oidc]`. A failure fails the start or the takeover.
  7. **The record** of it is `console.sessions.reset`, by `urn:attenuo:admin:server.start` or `urn:attenuo:admin:cluster.takeover`. No operator can have such a name: it has a dot. It is written for every change, also when nobody was signed in, because the change is another rule for who may sign in. The change stands without it.
  8. **The digest.** `console_roles` covers `join_claim`, `unknown_accounts`, `name`, the three caps and the token entries, only when the section is on. `listen`, `tls_proxy` and the certificate are each node's own.
  9. **The reload** checks each token against the operators of the same file. When the file has no `[admin_ui.scim]`, the tokens in force stay, and a new operator with one of them is refused. A reload that only takes a token away, or ends it earlier, counts as one that takes access away. The answer and the record have `console_scim_tokens`. The digests of an empty token and of the tokens that examples use are refused, at start and in a reload.
  10. **A tenant's operators.** The operators reload also refuses a provider's token that a loaded tenant's operator has. A tenants reload, the one in a takeover too, and a start with tenancy on do not look at the provider's tokens yet: that code is under `src/tenancy`, which this step left alone. PR 5 closes it before it accepts the section.
  11. **Beside `[encryption]`** the section is refused by `Config::check_console_scim`, which names both. Until `[encryption]` is accepted, its own refusal comes first at a real start. Accounts and groups that are left in the store after the section was removed are not seen by this check: the start rule for them is PR 7 of the [plan for customer-held keys](byok-plan.md).
  12. **The files of `[admin_ui.scim.tls]`** are not read at start yet. PR 4 reads them when it builds the listener.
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
  | Accept `email` as `join_claim` | config `the_join_claim_must_be_able_to_name_one_person`; `a_real_start_refuses_the_section` |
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

### PR 5. Groups that only take away. Security-marked.

- **Scope.** `/scim/v2/Groups` as in ADR sections 3 and 7, on the store methods of PR 2. `GET /admin/console/accounts` shows the groups. `ServiceProviderConfig`, `ResourceTypes` and `Schemas` describe groups too. Records `admin.console.groups.*`, with how many sessions ended. The config is accepted from here on, as experimental, with a warning at start, and the config and HTTP references are written in the same PR. The provider's tokens and the operators of tenants are compared in a tenants reload, the one in a takeover too, and at a start with tenancy on (PR 3, point 10). The guide for high availability and the HTTP reference name the settings and the tokens as a part of `console_roles`, and say how to change a token on every node: the new entries in every node's file, then the reload on the leader. The description of the callback and of the step-up in the HTTP reference and in the console guide gets the refusals for an account, which end the session of a step-up.
- **Tests.** For each group call, the roles that every live session has afterwards are the same as before or the session is gone. No group call changes an account's state: a blocked account stays blocked. A source test: the code that works out roles does not name the group tables. A callback held at the fake IdP while the person is taken out makes no session, and the next sign-in has the role of the new claims. An unknown member, a group as a member, and a `PATCH` path that names `members` in a way we do not read are refused, and the refused member is not stored. The same `POST /Groups` twice makes one group, and the second answers `409` with `uniqueness`. After a refused `PATCH`, a `GET` of the group shows it as before. A `PUT` without `members`, with `null` and with an empty list each end every member's sessions. A `PATCH` with a good removal and an operation we do not read, and a `PUT` with a name we do not take and one member fewer, each end the right sessions and answer an error. A list at the member cap fits the body limit. `Members` and the name with the URN are read as `members`. Taking the present id of a deleted account out succeeds. A group without `externalId`, created twice, is one group. A `remove` on `members` with a list takes out only that list. `members` twice in one object keeps only those on both, in a `PUT` and a first create; in a `PATCH` it is refused, the members stay stored, and those it takes out in either reading lose their sessions. After a `PUT` without `members`, a later list without one person ends that person's sessions. A `PATCH` that adds and then takes out one person stores no member. A rename of a group without `externalId` to a name in use, and a change to an `externalId` in use, still end the sessions that the call takes away: with the same members in the call, those of every member, for a `PUT` and a `PATCH` alike. A group removal stands without its record. The memberships of a deleted account are not shown, and a list that names its present id is no error. Group removals get through while lookups are at their limit. The fuzz target of PR 4 takes group bodies too.
- **Mutations.** Set `active` from a group call. Answer success for an unknown member. Skip the change counter. Treat a rename as no change. Commit the members first and delete the sessions in a second transaction. Refuse the whole call for one unknown member. Check the whole call before the removal. Leave `incomplete` out. Store the known adds of a refused `PATCH`. Roll the ended sessions back together with a refused `PATCH`. Answer success to a repeated create.
- **Must not break.** With no group ever sent, everything is as after PR 4.

### PR 6. Docs, and real IdPs when there are test accounts

- **Scope.** The threat model (a stolen SCIM token, an open port, a wrong `join_claim`, a restore or a lossy failover and the steps after it), the upgrading guide, and a setup page per IdP with the day-one test. The admin console guide says that no person may be able to set the value of `join_claim` for themselves.
- **Tests.** The docs' config shapes are parsed by the real server. Then, by hand, each IdP the owner has a test tenant for: create, look up, deactivate, activate, delete, wrong token, a person taken out of a group (does the next ID token have the new groups?), and how long a change takes.
- **Must not break.** An IdP that was not tried is marked **untested**. The experimental mark stays until at least one commercial IdP was tried for sign-in and for SCIM.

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
