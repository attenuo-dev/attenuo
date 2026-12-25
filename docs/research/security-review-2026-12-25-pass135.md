# Security review, pass 135

- Date: 2026-12-25
- Pull requests: [#805](https://github.com/attenuo-dev/attenuo/pull/805) (merged as `c07e233e`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md), [config](../reference/config.md)

## Scope and method

A record that has to be sealed takes its place at the audit writer after it has its keys, and no longer holds one while the key service is asked. No server has such keys yet, because `[encryption]` is refused at every start.

One independent reading, by reading only. It found SR-2158 to SR-2164 and said to merge. The project's own review read the source whole; the tests rest on the independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 4 | 4 | 0 | 0 | 0 |
| Info | 3 | 2 | 0 | 1 | 0 |
| **Total** | **7** | **6** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2158 | Low | audit writer | The record of an outage was counted among those that wait for their keys | Fixed |
| SR-2159 | Low | tests | No test held both counts at the same time | Fixed |
| SR-2160 | Low | plan | What a waiting record holds was not exact | Fixed as text |
| SR-2161 | Low | config and HTTP references | They did not name the new count | Fixed |
| SR-2162 | Info | docs | A sentence was not exact | Fixed |
| SR-2163 | Info | comments | A comment was not exact | Fixed |
| SR-2164 | Info | audit writer | A sealer that is set between two looks is seen at the second one only | Accepted: the record is then sealed or refused as every other |

## Earlier findings

One finding of [pass 56](security-review-2026-12-23-pass56.md) was open before customer-held keys are turned on. It is closed.

| ID | Severity | Status now |
|---|---|---|
| SR-685 | Low | Fixed: an append holds no place in the tenant's share while the key service is asked |

## Checks

8 changes made by hand each fail a test. CI ran the tests on the merged code.
