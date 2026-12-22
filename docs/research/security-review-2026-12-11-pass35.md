# Security review, pass 35

- Date: 2026-12-11
- Pull requests: [#548](https://github.com/attenuo-dev/attenuo/pull/548)
- Related: [ADR-0036](../decisions/0036-audit-export-to-siem.md), [ADR-0037](../decisions/0037-postgres-and-high-availability.md), [audit to a SIEM](../guides/audit-to-siem.md), [high availability](../guides/high-availability.md)

## Scope and method

Two fixes that followed an outside review of the project: the console's sign-in settings in the cluster digests, and an export with `omit_arguments` that leaves no plain hash in a record. Two independent readings. The first found the four below. The second found nothing at Low or above.

The reports of these readings were not kept. This note was put together on 2026-12-22 from the pull requests, their commits and the design documents. A finding has a number here only when one of those names it. Where they give no severity, the table says "not recorded". The readings may have found more than is listed.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Medium or Low | 4 | 4 | 0 | 0 | 0 |
| **Total** | **4** | **4** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-404 | Medium or Low | `omit_arguments` export | `chain_digest` was sent as a plain hash. It is an unsigned SHA-256 of the token chain, constraints included, so a receiver could check a guess against it | Fixed: blinded with the sink's key and listed in `stream.blinded` |
| SR-405 | Medium or Low | `console_roles` digest | The digest covered the role mappings only, not the sign-in settings that decide who gets a role and for how long | Fixed: the issuer, client, scopes, claims, step-up and session settings are covered |
| SR-406 | Medium or Low | takeover | A refused or failed takeover did not put back the console role mappings it had in memory | Fixed |
| SR-407 | Medium or Low | docs | The docs said more than holds about matching a blinded hash across chains | Fixed: it matches within one chain only, and the members that cross chains are named |

The pull request counts two Medium and two Low. It does not say which row has which.

## Checks

23 hand mutations over two rounds, all failed by a test. The workspace tests ran with Postgres: 5,725 passed.

## Limits that stay

- A node of an older build ignores the `console_roles` set, so the check is complete once every node is upgraded.
- Ids and subjects stay plain in an `omit_arguments` line, so a receiver can link records.
- `console_roles` is an unsalted digest of short text. Someone who can read it can confirm a guess of an issuer or group name.
