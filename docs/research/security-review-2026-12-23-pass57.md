# Security review, pass 57

- Date: 2026-12-23
- Pull requests: [#669](https://github.com/attenuo-dev/attenuo/pull/669) (merged as `7ccd05fb`)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md), [tenancy design](../design/tenancy-enable-and-import.md) (section 4.2), [pass 43](security-review-2026-12-22-pass43.md)

## Scope and method

The hold of a tenant whose chain did not get its keys, on every path that gives a tenant keys: a start, a takeover, a tenants reload and the tenant's own keys reload. Also what counts as a pruned import record, and which chain gets a record while a tenant is held. Tenancy is refused at start, so nothing listed here can be reached in a release.

Three independent readings of the code; the readers ran nothing. The first found SR-697 to SR-704 and the second SR-705 to SR-714; both asked for fixes. The third found SR-715 to SR-723 and said to merge. What changed after it has no independent reading. The project's own review before the merge read the code and the docs of the final change whole, and its tests in part.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 4 | 3 | 1 | 0 | 0 |
| Low | 15 | 12 | 1 | 0 | 2 |
| Info | 8 | 4 | 1 | 0 | 3 |
| **Total** | **27** | **19** | **3** | **0** | **5** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-697 | Medium | keys on a chain, Postgres | Load on the tenants' share of the connections could get a tenant held at a tenants reload | Fixed: the step takes no place in that share, and a busy store is asked again |
| SR-698 | Medium | import check | A prune anchor that nobody signed could make a missing import record read as pruned | Fixed: the anchor must verify under the keys the chain is about to get |
| SR-699 | Low | policy reload | One that waited behind a tenants reload wrote in the chain of a tenant just held | Fixed: it is refused |
| SR-700 | Low | tenant's keys reload | The `deny` of a refused reload went in the chain of a tenant held for some other causes | Fixed: it goes in the platform chain |
| SR-701 | Low | retire, name reuse | A store fault as the import was read let the record in | Fixed: it is refused, and the answer says to try again |
| SR-702 | Low | tenant's keys reload | A key read again with the same `kid` kept the old signer | Fixed |
| SR-703 | Low | docs | The changelog claimed more than the code does | Fixed |
| SR-704 | Info | tests | Three smaller points on a source guard, a name and a missing test | Fixed |
| SR-705 | Medium | tenant's keys reload | The key that signed the anchor over an import record could be dropped before the prune had deleted its rows | Fixed in part: a prune that commits in the last step of the reload is not seen; open before tenancy is turned on |
| SR-706 | Medium | tenants reload | A hold set while the reload ran was lost, and the answer said `complete` | Fixed |
| SR-707 | Low | tenant's keys reload | A store fault at the second import check held the tenant | Fixed: nothing changes |
| SR-708 | Low | tenant's keys reload | The `deny` of a refused reload went in the chain of a tenant disabled or removed meanwhile | Fixed |
| SR-709 | Low | keys on a chain, Postgres | The platform's own work has no connection of its own | Open before tenancy is turned on |
| SR-710 | Low | keys on a chain, Postgres | Tries inside a try added up, and closing a chain read the import | Fixed; the sum over many tenants is SR-718 |
| SR-711 | Low | tenants reload | The answer did not name a tenant whose key could not be read | Fixed: `without_keys` names it |
| SR-712 | Low | tenant's keys reload | Workers of a tenant that lost its keys ran on when the term ended | Fixed |
| SR-713 | Info | docs | Four sentences said more than the code does | Fixed |
| SR-714 | Info | logs, answers | Four smaller points | Fixed |
| SR-715 | Low | takeover | The hold for a missing anchor key ends at the next tenants reload | Fixed in part: the design says so; the hold itself is open before tenancy is turned on |
| SR-716 | Low | platform access | It could write in the chain of a tenant held after the request was checked | Fixed: it asks again before each record |
| SR-717 | Low | docs | Two sentences on load named only the default tenant | Fixed |
| SR-718 | Low | keys on a chain, Postgres | With no free connection the keyring lock is held for the sum of all tenants' tries | Open before tenancy is turned on |
| SR-719 | Info | takeover | One over a digest marked `unreadable` is recorded as one with no difference | Open before tenancy is turned on |
| SR-720 | Info | tenant's keys reload | Another tenant that lists the key can lose its keys to a reload that then fails | Fixed: the design says so |
| SR-721 | Info | tenants reload | In a narrow case a newer hold is replaced by keys the reload has checked | Open before tenancy is turned on |
| SR-722 | Info | import check, Postgres | The limit on anchors that do not verify had no text and no test | Fixed in part: it is in the design; the test is open before tenancy is turned on |
| SR-723 | Info | rollback check, Postgres | A chain with no keys whose newest attested row was pruned can read as rolled back | Open before tenancy is turned on; no server path deletes such rows today |

Rows that are open, or fixed in part with the rest open, are to be settled before tenancy can be turned on. The design describes most of them under "Known limits" in section 4.2.

## Earlier findings

This change was made for what pass 43 left open, SR-504 to SR-512. Each was checked against the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-504 | Medium | Fixed in part: every outcome but success holds the tenant. One moment is left on Postgres, in the keys reload of a served tenant, between a failed signer step and the hold; open before tenancy is turned on |
| SR-505 | Medium | Fixed: the tenant is held when its import disagrees under the new keys and under those in force |
| SR-506 | Low | Fixed: a hold is in force as soon as it is found, and a refused reload keeps it |
| SR-507 | Low | Fixed in part: the server asks before it writes a record of its own. Records the store writes by itself, and a request let in before the hold, are not covered; open before tenancy is turned on |
| SR-508 | Low | Fixed: the answer has the code and a general text |
| SR-509 | Low | Fixed: only a prune anchor that verifies makes a missing import record read as pruned |
| SR-510 | Low | Fixed: the test compares the answer with the store's text for every kind of refusal |
| SR-511 | Low | Fixed: the entry covers a key of the store a tenant was imported from |
| SR-512 | Info | Fixed: a tenant given keys has routes only once its chain has taken them |

SR-379 (Medium) of pass 33 stays fixed in part: what is left of the hold is in SR-504 and SR-507.

## Checks

The design's section 4.2 lists the changes made by hand; each fails a named test. The pull request ran the Postgres tests on a local cluster, but not through PgBouncer.
