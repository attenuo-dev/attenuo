# Security review, pass 52

- Date: 2026-12-23
- Pull requests: [#650](https://github.com/attenuo-dev/attenuo/pull/650) (merged as `706dc2be`)
- Related: [ADR-0030](../decisions/0030-upstream-credentials.md), [per-user credentials plan](../design/per-user-credentials-plan.md), [pass 44](security-review-2026-12-22-pass44.md)

## Scope and method

Two changes to the MCP proxy. An event stream that the proxy cuts, because an event holds the upstream's credential, now ends at once on both sides. Two `[[upstreams]]` entries of one name are refused, in the server's file and in a tenant's.

Two independent readings. The first read the code only and found SR-609 to SR-614. The second also ran the tests, compared the output of the old and the new stream code on about 24,000 generated bodies, and found SR-615 to SR-617. It found no defect in the code, and asked for a fix in the docs, SR-615, before the merge.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 3 | 3 | 0 | 0 | 0 |
| Info | 5 | 1 | 0 | 4 | 0 |
| **Total** | **9** | **5** | **0** | **4** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-609 | Low | docs | The advice for a renamed upstream was wrong for the entry that keeps the name | Fixed |
| SR-610 | Low | docs | The text did not say that a tenant's file with two entries of one name stops that tenant only | Fixed |
| SR-611 | Info | metrics | A stream that the proxy cuts is counted as ended by the upstream | Accepted: the cut has its own log line and counter |
| SR-612 | Info | streams | A client that resumes a cut stream can be cut again | Accepted: the event stays withheld |
| SR-613 | Info | Rust API | A program that builds a `ProxyConfig` itself is not held to one entry for each name | Accepted: the check is in the server's configuration |
| SR-614 | Info | docs | A comment did not name the new check | Fixed |
| SR-615 | High | docs | A benchmark table in the plan did not show what it said | Fixed: the table was removed, and the benchmark is still to be run |
| SR-616 | Low | docs | The plan was not exact about when two entries of one name are refused | Fixed |
| SR-617 | Info | docs | The upgrade guide does not say which of two entries of one name was in use | Accepted: it says to compare the two |

SR-615 has the severity its reader gave it. It is about the docs, not about a weakness in the code.

## Checks

The second reader made 21 changes by hand; 19 fail a test. The other two change nothing that a client can see.
