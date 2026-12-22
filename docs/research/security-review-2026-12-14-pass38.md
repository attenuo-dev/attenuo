# Security review, pass 38

- Date: 2026-12-14
- Pull requests: [#560](https://github.com/attenuo-dev/attenuo/pull/560), [#565](https://github.com/attenuo-dev/attenuo/pull/565), [#568](https://github.com/attenuo-dev/attenuo/pull/568)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md), [enabling tenancy and importing tenants](../design/tenancy-enable-and-import.md) (sections 3.8, 3.9, 3.15 and 3.16)

## Scope and method

The platform chain's audit routes and key reload, the export format for chains other than the default one, and the console's view of the platform chain. This release still refuses to turn tenancy on, so no running server mounts these routes. #560 had two independent readings, and #565 and #568 one each. The last reading of each said to merge.

The reports of these readings were not kept. This note was put together on 2026-12-22 from the pull requests, their commits and the design documents. A finding has a number here only when one of those names it. Where they give no severity, the table says "not recorded". The readings may have found more than is listed.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 6 | 6 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 4 | 4 | 0 | 0 | 0 |
| **Total** | **10** | **10** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-418 | Not recorded | imported export | The end of an imported section was taken from the file's own header, which nothing signs | Fixed: the operator states where the import ended (`--imported-through`) |
| SR-419 | Not recorded | platform keys reload | A store fault during the key swap could leave the platform chain with no signer | Fixed: the signer in force before is put back |
| SR-420 | Not recorded | standby's report | After the leader changed the platform key, a standby reported the digests in force as unverified | Fixed: it checks with the keys in its files |
| SR-421 | Not recorded | platform routes | The routes were not all held back on a node without the platform key | Fixed: each answers `platform_chain_not_ready` |
| SR-422 | Low | platform keys reload | After a store fault during the key swap the verifying keys were not put back, though the answer said so | Fixed in #565 |
| SR-423 | Low | platform keys reload | A failed swap left no `deny` record, and a refusal under the lock was recorded with keys read before it | Fixed in #565 |
| SR-424 | Low | platform verify | A verify during a reload could report a good checkpoint as bad | Fixed in #565: it waits for the reload |
| SR-425 | Low | `audit verify --file` | The report did not say that a chain's form came from an unsigned header | Fixed in #565: `form_signed` |
| SR-426 | Low | platform keys reload | A dropped key was judged by the store's keys only, not by the keys the chain holds in memory | Fixed in #568 |
| SR-427 | Low | `audit verify --file` | `form_signed` ignored a failed verify, and an imported file that ended before the import's end | Fixed in #568 |

## Checks

The mutation tables are in the design, sections 3.15 and 3.16. #560 and #565 also ran the Postgres job's steps against a real primary and a streaming standby.

## Limits that stay

- `[[audit.export]]` cannot name the platform chain yet.
- The console does not show whether the platform chain's checkpoints were delivered. No route reports it.
