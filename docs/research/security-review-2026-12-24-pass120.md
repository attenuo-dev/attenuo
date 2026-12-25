# Security review, pass 120

- Date: 2026-12-24
- Pull requests: [#770](https://github.com/attenuo-dev/attenuo/pull/770) (merged as `763a15b9`)
- Related: [HTTP API](../reference/http-api.md), [threat model](../spec/threat-model.md), [deploying](../guides/deploying.md), [upgrading](../guides/upgrading.md)

## Scope and method

The server compares the chain of a token with what it recorded when it issued the leases, in the same read that checks the leases, on every route that acts on a token. A chain that differs is refused with the reason `chain_not_issued`. Tokens in use are not affected. No release has this change yet.

One independent reading, which also ran the tests and made changes by hand. It found SR-1952 to SR-1960 and said to merge. The commit with the answers had no independent reading. The project's own review read all the source and the docs, and that commit line by line; the tests rest on the independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 5 | 5 | 0 | 0 | 0 |
| Info | 4 | 2 | 0 | 2 | 0 |
| **Total** | **9** | **7** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1952 | Low | tests | No test held the answer 500 to a request with an unsigned chain when the lease store cannot be read | Fixed |
| SR-1953 | Low | tests | No test held that an issued chain with a revoked lease stays a decision and is no 403 | Fixed |
| SR-1954 | Low | docs | The HTTP reference did not name the dry run of the policies, which checks neither the leases nor the chain | Fixed |
| SR-1955 | Low | docs | A new sentence stood where it changed what the next one is about | Fixed |
| SR-1956 | Low | server log, docs | The warning named neither the tenant nor the run, and no guide said what the reason means for an operator | Fixed |
| SR-1957 | Info | renewal | It compared the chain before it asked whether the lease is held, and the other routes do it after | Fixed: the order is the same everywhere, with a test |
| SR-1958 | Info | tests | The line in the server's log and one member of the record of a renewal had no test | Fixed |
| SR-1959 | Info | digest of the chain | A point on how very large numbers are written | Accepted: it is not of this change and needs the server's own signing key |
| SR-1960 | Info | tests | A test on the fetch of a trust bundle can fail on a machine under load | Accepted: it is a matter of the test's clock and of no code in this change |

## Earlier findings

None is closed by this change.

## Checks

The reader put 28 faults in by hand, and the tests caught 21. The answers added tests for five of the other seven. One of the last two needs a store that was changed from outside, and the other is about a check that is older than this change. CI ran the tests on the merged code.
