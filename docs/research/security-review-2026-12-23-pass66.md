# Security review, pass 66

- Date: 2026-12-23
- Pull requests: [#682](https://github.com/attenuo-dev/attenuo/pull/682) (merged as `12ac89f0`)
- Related: [ADR-0007](../decisions/0007-actor-authentication.md), [`[[actor_trust]]`](../reference/config.md#actortrust), [pass 59](security-review-2026-12-23-pass59.md)

## Scope and method

The header `typ` that an `actor_token` may have: absent, `JWT`, `JOSE`, or a type that its issuer's `[[actor_trust]]` entry lists in `token_types`. An entry with `spiffe_trust_domain` lists none.

One independent reading. The reader also ran tests and made 35 changes by hand. It found no way to have a refused `typ` accepted and no token of a known issuer that is refused, and said to merge. After it only tests and the texts named below changed, and `main` was merged in; no reader has read that. The project's own review before the merge read the code and the docs of the final change whole.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 3 | 3 | 0 | 0 | 0 |
| Info | 5 | 3 | 0 | 2 | 0 |
| **Total** | **8** | **6** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-844 | Low | docs | A guide promised a separation of token kinds that only the `aud` gives | Fixed |
| SR-845 | Low | docs | ADR-0007 stated the earlier rule | Fixed: one line amended, with its date |
| SR-846 | Low | tests | Four changes to the comparison and to the allowed characters failed no test | Fixed |
| SR-847 | Info | docs | A row of the plan for per-user credentials named a test that no longer fails for it | Fixed |
| SR-848 | Info | tests | A comment stated the earlier rule | Fixed |
| SR-849 | Info | logs | The whole `typ` goes to a debug line | Accepted: it is escaped, and `iss` and `alg` are treated the same |
| SR-850 | Info | tests | The order of the checks of `typ` and `alg` has no test | Accepted: only the code of the refusal differs |
| SR-851 | Info | docs | The note of pass 59 lists SR-746 as open | Fixed: see Earlier findings |

## Earlier findings

SR-746 of pass 59 is fixed by this change: an actor token has one of the listed types, and no type that attenuo signs can be listed.

## Checks

Of the reader's 35 changes, 30 failed a test. Tests were added for four of the other five; the last is SR-850. The header types of the identity tokens of Google's metadata server, AWS, Okta and Auth0 could not be confirmed, and the upgrading guide says how to look at one.
