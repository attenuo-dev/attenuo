# Security review, pass 82

- Date: 2026-12-24
- Pull requests: [#700](https://github.com/attenuo-dev/attenuo/pull/700) (merged as `140d6bb5`)
- Related: [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md), [the plan](../design/saml-scim-plan.md) (PR 3), [config reference](../reference/config.md), [pass 70](security-review-2026-12-23-pass70.md)

## Scope and method

The rule that a console sign-in and a step-up need an account that the identity provider has not switched off, with its config section `[admin_ui.scim]`. Every start refuses that section, so console sign-in works as before. One part works now: `POST /admin/console/sessions/revoke` takes `{"all": true}`, which signs everyone out.

Four independent readings, by reading only. Two read the first version side by side: one the sign-in (SR-1166 to SR-1173, and one point of SR-1178), which asked for changes, the other the config and the tokens (SR-1174 to SR-1185), which said to merge once SR-1174 is in. The third read the whole change after a merge of the main branch, found SR-1186 to SR-1194 and what was left of two earlier ones, and said to merge. The fourth read what had changed since, up to the final change, found SR-1195 to SR-1198 and what was left of two earlier ones, and said to merge. The project's own review before the merge read all the source, but not the tests or the config reference, which the independent readings covered. After that review came one merge of the main branch.

No reader found a sequence in which a person who was blocked, is unknown or was signed out gets or keeps a session, as long as they cannot choose the value of the claim (SR-1166). No real identity provider was tried.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 16 | 12 | 1 | 1 | 2 |
| Info | 16 | 8 | 1 | 5 | 2 |
| **Total** | **33** | **21** | **2** | **6** | **4** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1166 | Medium | docs | Nothing said that a person must not be able to edit the claim that names their account | Fixed: the config reference, the error text and ADR-0045 say it. The guide comes with the plan's PR 6 |
| SR-1167 | Low | `POST /admin/console/sessions/revoke` | A `null` for `sub` beside `"all": true` counted as not there, so it signed everyone out | Fixed on the branch: such a body is refused |
| SR-1168 | Low | answers | The text of `console_sign_in_again` was not true in every case | Fixed |
| SR-1169 | Low | docs | The reference did not say which values of the claim are never taken | Fixed |
| SR-1170 | Low | docs | ADR-0045 had old marks for what is built, and said that a record tells how many sessions ended | Fixed: the record holds a digest of it |
| SR-1171 | Low | tests | No test had an account change during a step-up | Fixed |
| SR-1172 | Info | docs | The texts on the callback and the step-up do not name what the account check adds | Open before the account check at console sign-in is turned on |
| SR-1173 | Info | console sign-in | One comparison after a lost commit has no test that needs it | Accepted: it only makes the check stricter |
| SR-1174 | Low | config | No rule refused `[admin_ui.scim]` beside `[encryption]` | Fixed |
| SR-1175 | Low | provider's tokens | They were not compared with the tokens of a tenant's operators everywhere, and no test held the one place that does | Fixed in part: the operators reload compares them, with a test. A tenants reload, the one in a takeover and a start with tenancy on do not yet, and every start refuses the section until they do: open before the account check at console sign-in is turned on |
| SR-1176 | Low | audit record | A change of the settings left no record when nobody was signed in | Fixed |
| SR-1177 | Low | audit record | When the server stops between the change of the settings and its record, there is no record | Accepted: the change stands, and the config reference says so |
| SR-1178 | Low | docs | Three sentences on a change of the settings were not exact | Fixed |
| SR-1179 | Low | docs | The high availability guide and the HTTP reference do not say that the cluster's digest covers the new settings and tokens, or how to change a token on every node | Open before the account check at console sign-in is turned on |
| SR-1180 | Low | tests | No test held whether a reload with a new token of the provider counts as one that only takes access away | Fixed |
| SR-1181 | Low | config | The digest of an example token, or of an empty one, was taken for the provider | Fixed: it is refused |
| SR-1182 | Low | config | A claim that names a group of people was taken as the one that names an account | Fixed: more such names are refused |
| SR-1183 | Info | docs | A single node applies the settings before its ports are open | Fixed: the reference says so |
| SR-1184 | Info | docs | The reference did not say how to stop a token at once | Fixed |
| SR-1185 | Info | plan | Nothing said that the store part and this rule belong in one release | Fixed: the plan says so |
| SR-1186 | Low | `POST /admin/console/sessions/revoke`, Postgres | A revocation whose commit gives no answer has no record, which no text said | Fixed: the reference says that a 500 can come after the sessions ended, and to send the call again |
| SR-1187 | Info | docs | The reference said that a sign-in stands only with its record, also when the server stops between the two | Fixed |
| SR-1188 | Info | server log, docs | The texts on a change of the settings left out a lost answer, and the log line does not name all four settings | Fixed in part: the lost answer is there. The log line names two of the four, and the reference reads as if it named all: open before the account check at console sign-in is turned on |
| SR-1189 | Info | docs | ADR-0045 said that the guide has a rule which it does not have yet | Fixed |
| SR-1190 | Info | docs | The text on example tokens said more than the check does | Fixed |
| SR-1191 | Info | `POST /admin/console/sessions/revoke` | The body can also be a JSON array, which no text says | Accepted: an array can never mean everyone |
| SR-1192 | Info | plan | It did not say where a store with accounts left over is refused encryption | Fixed: it names the step |
| SR-1193 | Info | comments, docs | Three small texts were not exact | Fixed |
| SR-1194 | Info | tests, Postgres | The section turned off and on again is tested on SQLite only | Accepted: both stores decide by the same code |
| SR-1195 | Low | tests | No test holds the refusal of the section at the start on Postgres; the refusal itself is there | Open before the account check at console sign-in is turned on |
| SR-1196 | Info | test builds | A test function that skips the tenancy refusal skips that of the section too | Accepted: no release build has it |
| SR-1197 | Info | docs | The reference does not name the 503 that a revocation can give on an encrypted platform | Open before customer-held keys are turned on |
| SR-1198 | Info | comments | Two comment lines were too long | Accepted: layout only |

## Earlier findings

None of an earlier pass is closed by this change.

## Checks

The changes made by hand and the test that each one fails are in the plan, PR 3. The tests ran on SQLite and Postgres against a fake provider, and CI ran them on the merged code.
