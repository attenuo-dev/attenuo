# Security review, pass 144

- Date: 2026-12-25
- Pull requests: [#809](https://github.com/attenuo-dev/attenuo/pull/809) (merged as `eb991a50`)
- Related: [upgrading](../guides/upgrading.md), [config](../reference/config.md)

## Scope and method

The library that checks the tokens of other parties, `jsonwebtoken`, goes from version 9 to 12 and uses `aws-lc-rs`. No release has this change yet.

Two independent readings, which also compared both versions side by side on thousands of tokens and keys. The first found SR-2315 to SR-2324 and asked for changes. The second found SR-2325 to SR-2328 and said to merge.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 1 | 1 | 0 | 0 | 0 |
| Low | 8 | 8 | 0 | 0 | 0 |
| Info | 5 | 4 | 0 | 1 | 0 |
| **Total** | **14** | **13** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2315 | Medium | issuer key | A key file in an older form loaded, and then no token could be signed with it | Fixed before the merge: one library reads the key and signs |
| SR-2316 | Low | changelog | That a `jwk` in the header, which attenuo does not read, no longer makes it refuse a token was not said | Fixed |
| SR-2317 | Low | changelog | The list of refused header members was not exact | Fixed |
| SR-2318 | Low | changelog | More of the fetched key sets are kept than it said | Fixed: a key that is not a JWK is looked at first |
| SR-2319 | Low | upgrade guide | What a program has to do that embeds attenuo with other features was not said | Fixed |
| SR-2320 | Low | changelog | One entry could be misread | Fixed: it is gone |
| SR-2321 | Low | changelog | A change of the Rust API had no line | Fixed |
| SR-2322 | Info | comments, docs | Several were no longer exact | Fixed |
| SR-2323 | Info | keys | An Ed25519 key that no private key stands behind is refused in a second form too | Accepted: nobody can lose a working key |
| SR-2324 | Info | tests | No test had a right signature of a key just below 2048 bits | Fixed |
| SR-2325 | Low | config | An inline key of an unknown type was refused with a wrong reason | Fixed |
| SR-2326 | Low | upgrade guide | It left out one kind of key that stops a start | Fixed |
| SR-2327 | Info | changelog | That a key of the wrong length is left out of a fetched set was not said | Fixed |
| SR-2328 | Info | design | Its lists of refused keys were not complete | Fixed |

## Earlier findings

None is closed by this change.

## Checks

13 changes made by hand each fail a test. CI ran the tests on the merged code.
