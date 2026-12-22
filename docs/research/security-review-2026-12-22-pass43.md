# Security review, pass 43

- Date: 2026-12-22
- Pull requests: [#632](https://github.com/attenuo-dev/attenuo/pull/632) (merged as `cafab395`)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md), [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (section 4.2), [pass 33](security-review-2026-12-11-tenant-import.md)

## Scope and method

The check of a tenant's import wherever the tenant gets keys: a start, a Postgres takeover, a tenants reload and the tenant's keys reload. Also the store's rule for the first own record of an imported chain, the latch acknowledgement per chain, and the CLI's `form_signed`. This release still refuses to turn tenancy on, and `attenuo tenant import` still answers `not_available`, so no running server reaches the import code. The change to `form_signed` is in use today.

Two independent readings. The first read the branch at `9766fd9` and found SR-494 to SR-503, all fixed on the branch. The second read it at `ef40898` and found SR-504 to SR-513. It found no High, and it held the store's rule for the first record to be sound on both stores. The design had claimed more than the code did; once that was corrected, the reader said to merge. SR-514 to SR-517 come from the reading of an earlier change, [#568](https://github.com/attenuo-dev/attenuo/pull/568), and were left for this one.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 5 | 3 | 0 | 0 | 2 |
| Low | 14 | 8 | 0 | 0 | 6 |
| Info | 5 | 3 | 0 | 1 | 1 |
| **Total** | **24** | **14** | **0** | **1** | **9** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-494 | Medium | tenants reload | A tenants reload neither held nor reported an imported tenant that already had keys | Fixed: it checks the import of every tenant |
| SR-495 | Medium | tenant's keys reload | The answer could name another tenant and carry the store's error text | Fixed: a code and a general text; the rest is in the server log |
| SR-496 | Low | import records | An import record could be written while a takeover holds its records back | Fixed |
| SR-497 | Medium | SQLite, latch acknowledgement | One import marker that did not agree stopped every append of the server after a latch acknowledgement | Fixed: that tenant's chain waits alone |
| SR-498 | Low | docs | The docs gave the tenant's keys reload as a way out of a hold that it cannot reach | Fixed |
| SR-499 | Info | takeover | A comment on why the install of the platform key needs no lock was wrong | Fixed |
| SR-500 | Low | default tenant's keys reload | It did not compare its keys with the platform key a takeover had read | Fixed |
| SR-501 | Low | tests | The check at a takeover's own re-read had no test | Fixed |
| SR-502 | Info | docs | The limits on availability after a store fault in a takeover were not written down | Fixed: in the design's known limits |
| SR-503 | Info | docs | Some comments and sentences were not exact | Fixed |
| SR-504 | Medium | keys on a chain | Only an import's refusal holds the tenant; other failures of that step do not | Open before tenancy is turned on |
| SR-505 | Medium | tenant's keys reload | A reload that finds the import no longer agrees leaves the tenant served | Open before tenancy is turned on |
| SR-506 | Low | tenants reload | A reload refused after its check puts none of its holds in force | Open before tenancy is turned on |
| SR-507 | Low | store | The import marker is checked for the chain's first own record only | Open before tenancy is turned on |
| SR-508 | Low | tenant's keys reload | The text of `tenant_chain_unjudged` is not general yet | Open before tenancy is turned on |
| SR-509 | Low | import check | A missing import record above the chain's first own position reads as pruned | Open before tenancy is turned on |
| SR-510 | Low | tests | One test of a refused keys reload checks less than its name says | Open before tenancy is turned on |
| SR-511 | Low | docs | The error table's entry for `tenant_key_shared` does not fit an import's refusal | Open before tenancy is turned on |
| SR-512 | Info | keys on a chain | A refused tenant has routes for a moment before it is held | Open before tenancy is turned on |
| SR-513 | Info | SQLite, latch acknowledgement | An acknowledgement that names a chain that cannot be parsed stops every chain | Accepted: it fails closed |
| SR-514 | Low | platform key | A missing platform key was installed without the lock that key reloads take | Fixed |
| SR-515 | Low | tenant's keys | A tenant's keys were compared with the platform keys the store trusts only, not with its retired ones | Fixed |
| SR-516 | Low | `audit verify --file` | `form_signed` was true for a file with no checkpoint | Fixed: it needs a verified checkpoint that proves the form |
| SR-517 | Low | `audit verify --file` | `form_signed` ignored shipped items that disagree with the file | Fixed |

The design describes the open rows, under "Known limits: blockers of 13c-8" in section 4.2, except the two on tests and docs.

## Earlier findings

SR-379 (Medium) of pass 33 is fixed in part by this change: the import is checked on every path that gives a tenant keys, and what is left of the hold is in SR-504 to SR-512. SR-389 (Info) of pass 33 is fixed: a held tenant's digest is that of the keys read. SR-380, SR-387 and SR-388 stay open.

## Checks

Of 33 mutations of the branch, 32 made a named test fail. The one left removes an explicit rollback that the drop of the savepoint repeats. The pull request ran the Postgres tests on a local cluster, but not through PgBouncer.
