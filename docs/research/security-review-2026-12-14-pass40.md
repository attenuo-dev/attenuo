# Security review, pass 40

- Date: 2026-12-14
- Pull requests: [#561](https://github.com/attenuo-dev/attenuo/pull/561)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [plan](../design/byok-plan.md) (PR 4)

## Scope and method

The key rows and the key ring of customer-held encryption keys. No running server builds a ring, and a config with `[encryption]` is refused at start, so nothing here is reachable. Four independent readings, with a round of fixes after each of the first three. The fourth said to merge.

The reports of these readings were not kept. This note was put together on 2026-12-22 from the pull requests, their commits and the design documents. A finding has a number here only when one of those names it. Where they give no severity, the table says "not recorded". The readings may have found more than is listed.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 16 | 10 | 0 | 0 | 6 |
| **Total** | **16** | **10** | **0** | **0** | **6** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-443 | Not recorded | key ring | The ring threw a healthy key away after an idle gap, an outage or a push out of the cache | Fixed |
| SR-444 | Not recorded | key ring | A key's age and the choice of index key came from the row's time, which nothing hashes. They now come from the record in the audit chain | Fixed |
| SR-445 | Not recorded | key ring | The cache could be set too small for the ring ever to seal. `max_cached_keys` is now at least 5 | Fixed |
| SR-446 | Not recorded | key ring | The ring kept a key that the key service could not give back within the bound | Fixed |
| SR-447 | Not recorded | key ring | A key service that wraps but does not unwrap made a new row at every try. There is now a pause | Fixed |
| SR-448 | Not recorded | key ring | A forget during an operation could leave a key installed | Fixed |
| SR-449 | Not recorded | key ring | One failed call retired a healthy key. The bound is now dated from the service's last good answer | Fixed |
| SR-450 | Not recorded | key ring | A forget did not stop uses already under way, or clear the tenant in the cache | Fixed |
| SR-451 | Not recorded | key ring | A refused key read from a row dropped the ring's own keys | Fixed |
| SR-452 | Not recorded | key ring | The timer could retire a spare that had just been taken into use | Fixed |
| SR-453 | Not recorded | key ring | The pause after a failed make does not cover the read of an existing index row, and a refused wrap does not start it | Open before customer-held keys are turned on |
| SR-454 | Not recorded | key ring | An operation under way at a forget can call the key service once more | Open before customer-held keys are turned on |
| SR-455 | Not recorded | key ring | A seal that has passed its check can finish after a forget returned | Open before customer-held keys are turned on |
| SR-456 | Not recorded | key ring | A refusal at the refresh of a kept key still drops the ring's own keys | Open before customer-held keys are turned on |
| SR-457 | Not recorded | key ring | After a refusal on a key read from a row, the ring's own key objects stay in memory until their next use or the timer | Open before customer-held keys are turned on |
| SR-458 | Not recorded | key ring | A refusal of another key can label a healthy new key as withdrawn for one pause | Open before customer-held keys are turned on |

The open rows are items (a) to (f) of point 18 in the plan's "As built" note for PR 4. The next step that uses the ring starts with them.

## Checks

The mutation tables are in the plan. The ring's tests ran ten times in a row, half of them under CPU load, and the key rows were tested on a real Postgres cluster.

## Limits that stay

Point 16 of the same note lists them.
