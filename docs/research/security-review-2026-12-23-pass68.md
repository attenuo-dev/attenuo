# Security review, pass 68

- Date: 2026-12-23
- Pull requests: [#687](https://github.com/attenuo-dev/attenuo/pull/687) (merged as `a0062282`)
- Related: [ADR-0046](../decisions/0046-per-user-upstream-credentials.md), [its plan](../design/per-user-credentials-plan.md) (PR 2b), [guide](../guides/per-user-credentials.md), [pass 61](security-review-2026-12-23-pass61.md)

## Scope and method

Calls to an upstream with a token of the run's own user: the request to the token broker, the memory that keeps the tokens, the search of answers for them, and what happens when there is no token. The feature is experimental, off unless configured, refused with tenants, and in no release yet.

Three independent readings; the readers also ran tests and made changes by hand. Two read the first version side by side: one whose token goes where and what can get out (SR-868 to SR-877), the other the limits, the failures and the HTTP client (SR-878 to SR-887, and again a part of SR-870 and SR-871). Both asked for fixes. The third read the whole change again, found SR-888 to SR-893 and said to merge. The one line of code that changed after it, for SR-888, is the fix that reader proposed and tried; no reader has seen it in place. The project's own review before the merge read the production code and the docs of the final change whole, that line among them, and its tests in part.

No reader found a way to a token of another user, other agents or another upstream, to a shared credential in place of a user's, or to a token or secret in what the server writes.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 3 | 3 | 0 | 0 | 0 |
| Low | 13 | 13 | 0 | 0 | 0 |
| Info | 10 | 7 | 0 | 3 | 0 |
| **Total** | **26** | **23** | **0** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-868 | Medium | answer search | An answer was searched once for each token of the user, and not for all in one pass | Fixed: one pass, with an index of the ends of the tokens |
| SR-869 | Medium | docs | The Keycloak steps lacked the client scope, and did not limit the token to one MCP server | Fixed: the steps were run on Keycloak 26.8.2 |
| SR-870 | Low | docs | What a user blocked at the broker can still do was not said for an open stream | Fixed: the stream goes on until its token or the run's token expires |
| SR-871 | Low | docs | How long tokens stay in memory, and which ones are searched for, was told too short | Fixed |
| SR-872 | Low | docs | That the links at the broker must be made again when `idp` or `user_key_claim` changes was not said | Fixed |
| SR-873 | Low | docs | `sub_id` was described for each statement; it is there only with `sub` | Fixed |
| SR-874 | Low | broker client | A token could hold characters that JSON escapes, and the search does not find those | Fixed: only the characters of RFC 6750 section 2.1 are taken |
| SR-875 | Low | tests | Five rules had no test | Fixed |
| SR-876 | Low | docs | `README.md` and `docs/status.md` still counted SR-792 as open | Fixed with this note |
| SR-877 | Info | docs | The guide did not say that the broker's reason in the log can name a user | Fixed |
| SR-878 | Medium | token memory | A connection that the broker closed for one user paused the broker for all users | Fixed: only the calls for that user, agents and upstream wait |
| SR-879 | Low | token memory | On a quiet server, a broker that hangs for one user stopped the others for some seconds | Fixed: the pause needs time-outs of two users |
| SR-880 | Low | docs | From when the 10 seconds between two fetches count | Fixed |
| SR-881 | Low | docs | The text on the metric outcome `from_memory_refusal` left out a longer `Retry-After` | Fixed |
| SR-882 | Low | tests | Two rules of the memory and the broker client had no test | Fixed |
| SR-883 | Info | tests | A comment named a case that the test did not have | Fixed: the case is there |
| SR-884 | Info | tests | The reason text of an entry in a guard list was not exact | Fixed |
| SR-885 | Info | metrics | A server without these settings has two new header lines in `/metrics` | Accepted: the help text says so |
| SR-886 | Info | token memory | Expired tokens leave the memory only with later calls | Accepted: their number has a limit |
| SR-887 | Info | docs | A broker whose tokens live less than 45 seconds can leave a gap between two tokens | Fixed: the guide says so |
| SR-888 | Low | answer search | The search in one pass gave up for more kinds of tokens than the text said | Fixed: the limit grows with the number of tokens, and the texts are exact |
| SR-889 | Low | tests | No test had the token in a second value of a header | Fixed |
| SR-890 | Info | tests | No test had a failed connection between the time-outs of two users | Fixed |
| SR-891 | Info | token memory | A broker that hangs for two users stops part of the calls of others on a quiet server | Accepted: the rule of ADR-0046, which says so |
| SR-892 | Info | docs | The guide did not say that a gateway that asks through `[[ext_authz]]` gets no token of the user | Fixed |
| SR-893 | Info | docs | A comment on `max_cache_seconds` said "kept" where "sent" is right | Fixed |

## Earlier findings

SR-792 of pass 61 is fixed by this change: the broker of a key is found by the name and the URL of its upstream, and a key without such a broker gets no token.

## Checks

About 220 changes made by hand, one at a time, each fail a test; the table is in the plan. The readers made 110 more, and the rules that these showed to be without a test have one now. `tests/user_exchange.rs` runs a whole server against a fake provider, a fake broker and fake upstreams, and compares each token that arrives at an upstream with the statement it was made for. When this change was merged, attenuo itself had not been run against Keycloak, and no other broker had been tried.
