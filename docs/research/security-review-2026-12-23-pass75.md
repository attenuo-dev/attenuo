# Security review, pass 75

- Date: 2026-12-23
- Pull requests: [#697](https://github.com/attenuo-dev/attenuo/pull/697) (merged as `81b70d12`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md), [HTTP reference](../reference/http-api.md), [pass 72](security-review-2026-12-23-pass72.md)

## Scope and method

Every start of the server, and every takeover on the experimental Postgres store, now reads whether the store was enabled for tenancy, with `[tenancy]` on or off. The server refuses when that cannot be read, or when the store holds audit rows of tenants with no mark. The pass also covers what comes with it while tenancy is on, which a real start still refuses: config faults found before the store opens, the gauge `tenancy_store_state`, and `checks.platform_chain` of `/readyz`.

Three independent readings, by reading only. The first found SR-1028 to SR-1033 and asked for two fixes. The second found SR-1034 to SR-1037 and said to merge. The third, of the answers to those, found SR-1038 to SR-1040, asked for one sentence, and said to merge after a look at the last change. What came after it, one entry in a list of a source test and two merges of the main branch, has no independent reading; the project's own review read the change with the first of these merges in it and had no point, and then looked at the second merge.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 3 | 3 | 0 | 0 | 0 |
| Info | 10 | 10 | 0 | 0 | 0 |
| **Total** | **13** | **13** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1028 | Low | docs | The changelog, the design and a comment named `tenancy_required_by_store` for a store that this build refuses earlier, by its `min_reader_version` | Fixed: all three say which refusal comes first |
| SR-1029 | Low | readiness, tenancy on | A standby of a pending store kept `nokey`, and its 503, after a later read of the platform key had passed | Fixed: a read that passes clears it, with a test |
| SR-1030 | Info | readiness, tenancy on | A comment said that no fault of the store or the sink is kept as `unjudged` | Fixed: it says which are kept and until when |
| SR-1031 | Info | docs | The design did not say that Postgres also opens a newer schema that is compatible with the build | Fixed |
| SR-1032 | Info | docs | A comment said more than is so on which reads a store without a mark is spared | Fixed |
| SR-1033 | Info | tests | Three takeover tests did not check why the node was refused | Fixed: each checks the reason |
| SR-1034 | Info | readiness, tenancy on | The fix of SR-1029 also cleared a `nokey` of a key that could not be made | Fixed: a flag of its own, which only a takeover that has the key or an installed key clears |
| SR-1035 | Info | docs | Two comments said that a rollback check clears what it does not clear | Fixed; more on it in SR-1039 |
| SR-1036 | Info | readiness, tenancy on | A sink that does not answer could be shown as `nokey` | Fixed: with no platform chain in the database it is `unjudged` |
| SR-1037 | Info | docs | The tenancy plan and a comment named what this change removed, and the reference did not have the new step of a takeover | Fixed |
| SR-1038 | Low | docs | The new paragraph of the reference named the refusal of SR-1028 for this build too | Fixed |
| SR-1039 | Info | docs | One comment still did not say all that clears a takeover's own judgement of the chain | Fixed |
| SR-1040 | Info | docs | The reference did not say that `nokey` is also shown for a key that could not be made | Fixed |

## What was looked at hardest

- **A server without `[tenancy]` on a store that was never enabled.** It makes one more read, in one read-only transaction, at a start and at a takeover. Nothing is written, and records, metrics and `/readyz` are as before.
- **A read that fails.** It is never taken for "not enabled": the server does not start, and a node does not take over.
- **A start or a takeover without the rules.** There is none from a config. A test reads the source for it: only the constructors of tests skip the rules.

## Checks

Each rule taken out by hand fails a named test; the table is in section 4.10 of the [design](../design/tenancy-enable-and-import.md). The readers compiled and ran nothing. The tests ran on SQLite and Postgres before the main branch was merged in, and CI ran them on the merged code.
