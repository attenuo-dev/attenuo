# Security review, pass 76

- Date: 2026-12-23
- Pull requests: [#698](https://github.com/attenuo-dev/attenuo/pull/698) (merged as `4f44448e`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (section 4.13), [HTTP reference](../reference/http-api.md), [pass 26](security-review-2026-12-10-pass26.md), [pass 28](security-review-2026-12-10-pass28.md), [pass 33](security-review-2026-12-11-tenant-import.md)

## Scope and method

Which keys a server takes for a tenant. The platform's config pins each import marker by its digest; a tenant's key directory is held to the owner and mode rule of the platform key's; the digests in force keep the last keys of a tenant that is off; and on Postgres a key of a tenant's audit chain is not dropped with `allow_drop_audit_key` alone. None of it can be reached yet: a start refuses `[tenancy] enabled = true`, and `attenuo tenant import` answers `not_available`.

Four independent readings, by reading only. The first found SR-1041 to SR-1045 and asked for three fixes; the second found SR-1046 to SR-1049 and asked for three more. The third found SR-1050 to SR-1053 and the fourth SR-1054 to SR-1056; both said to merge. The fix made after the fourth reading and the last merge of the main branch had no independent reading before the merge. The project's own review read the whole change with that fix in it, and then the last merge, and had no point.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 10 | 9 | 0 | 1 | 0 |
| Info | 6 | 5 | 0 | 1 | 0 |
| **Total** | **16** | **14** | **0** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1041 | Low | last keys, Postgres | After a retire whose commit gave no answer, the digest of the tenant's last keys stayed in the digests in force | Fixed: the next tenants reload or takeover takes a retired name out |
| SR-1042 | Low | last keys, Postgres | Turning off a tenant that was held and never served kept a digest of keys that were never in force | Fixed for a tenant that a tenants reload loaded first; after a takeover it counts as one that had keys, as the design says |
| SR-1043 | Low | docs | The advice for a volume with an `fsGroup` does not hold with the default `fsGroupChangePolicy` of Kubernetes | Fixed: it names the policy to set; not tried on a cluster |
| SR-1044 | Info | docs | Three texts were behind the code | Fixed |
| SR-1045 | Info | tenant import | An import run again prints the pin of the marker that the store holds | Accepted: that marker has to agree with the source given |
| SR-1046 | Low | last keys, Postgres | The fix of SR-1042 could mark a tenant that had keys in force as one that never had any | Fixed: the leader remembers the last keys in force itself |
| SR-1047 | Low | last keys, Postgres | A tenant that was served, then held, then not readable at a tenants reload lost the digest of its last keys | Fixed |
| SR-1048 | Low | last keys, Postgres | A tenant turned off while its own keys reload ran kept the digest of the new keys, which never went in force | Fixed; more on it in SR-1050 and SR-1054 |
| SR-1049 | Info | docs | Two texts said that a tenant held at its first load keeps no digest, also where a takeover holds it | Fixed |
| SR-1050 | Low | last keys, Postgres | The digests in force still named those new keys while the tenant was off, which counted when the leader was lost at that moment | Fixed |
| SR-1051 | Low | last keys, Postgres | The texts read as if a tenant that is held and stays enabled were bound to its last keys on that leader | Accepted: the texts say so now, and no reload makes a key for such a tenant. That the leader takes other keys from its files stays, a known limit in the design: only the server's account or root may write them |
| SR-1052 | Low | last keys, Postgres | Keys that a tenant's chain did not take are noted as its last ones, which no text said and no test held | Fixed: the design says so, with a test |
| SR-1053 | Info | docs | Small texts on the digests in memory were behind the code | Fixed; SQLite now notes no last keys |
| SR-1054 | Low | last keys, Postgres | With the tenant on again while that keys reload still waited, the digests in force named the refused keys once more | Fixed: turning a tenant off takes that name out for good, and each change takes out only its own |
| SR-1055 | Info | docs | Three texts on a missing key file were not exact | Fixed |
| SR-1056 | Info | tests | No test held that SQLite notes no last keys | Fixed |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-380 | Medium | Fixed: the import marker still authenticates nothing by itself on SQLite, so the platform's config pins it by its digest, and a tenant whose marker is not the one pinned is held with no keys |
| SR-244 | Low | Fixed: what was left to the check of the import marker. A section with no marker, or with one that is not pinned, holds its tenant |
| SR-265 | Info | Fixed: the rule held in the code already, which refuses every version 1 checkpoint at a tenant's place in the sink; this change adds the test that keeps it |
| SR-309 | Info | Fixed: the rule of the platform key's directory holds for each tenant's |

SR-387, SR-388 and SR-403 stay open before the tenant import is turned on, and the eight findings that are open before tenancy is turned on stay so.

## Known limits

The design lists them in section 4.13. The main ones: about 20 tenants fit one Postgres cluster, since the record of the digests in force has a fixed size; SQLite keeps no last keys of a tenant that is off; and the pin does not protect the rest of a SQLite file.

## Checks

The design has a table of mutations, each seen to fail a named test. The readers compiled and ran nothing. The tests ran on SQLite and on Postgres 16, and CI ran them on the merged code.
