# Security review, pass 115

- Date: 2026-12-24
- Pull requests: [#762](https://github.com/attenuo-dev/attenuo/pull/762) (merged as `45ad7b3b`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 7), [HTTP API](../reference/http-api.md), [pass 108](security-review-2026-12-24-pass108.md)

## Scope and method

The audit list shows sealed entries opened, or says why not. What one reader can cost the key service and the calls that are being decided has a bound. No server has such keys yet, because `[encryption]` is refused at every start.

Three independent readings, by reading only. The first found SR-1844 to SR-1852, the second SR-1853 to SR-1861, and both asked for changes. The third read the join with the change of [pass 108](security-review-2026-12-24-pass108.md), found SR-1862 to SR-1867 and said to merge. The two commits after it had no independent reading. The project's own review found SR-1868. It read the source, the console and both SDKs at the last commits, and the merges.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 6 | 6 | 0 | 0 | 0 |
| Low | 15 | 14 | 0 | 1 | 0 |
| Info | 4 | 4 | 0 | 0 | 0 |
| **Total** | **25** | **24** | **0** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1844 | Medium | audit list | One page had no bound on its calls to the key service, its reads or its time | Fixed: at most `max_unwraps_per_request` calls, 20 seconds, and four pages at a time |
| SR-1845 | Medium | key ring | A page over refused key rows emptied the tenant's cached keys once for each row, so calls under way could be denied | Fixed: only a refusal of one of the ring's own keys does, and a refused row is not asked for again for a minute |
| SR-1846 | Medium | audit list | One damaged key row hid the rest of a page as if the key service were away | Fixed |
| SR-1847 | Low | audit list | An entry whose hash does not fit it was shown as opened | Fixed: the hash is checked before a key is asked for |
| SR-1848 | Low | console | Three views did not look at whether an entry was opened | Fixed |
| SR-1849 | Low | docs | A third error of a search was not named | Fixed |
| SR-1850 | Low | audit list | Whether an entry counts as withdrawn or as not opened depended on what the process had sealed | Fixed: a process with no key of its own asks for the newest keys of the store |
| SR-1851 | Info | both SDKs | The typed entry did not say that its record is a header | Fixed |
| SR-1852 | Info | tests | Many keys, a slow key service and refused rows had no test | Fixed |
| SR-1853 | Medium | key ring | As the key service begins to fail, a read could still take the keys from the calls | Fixed: they stay within their bound, and each is asked for at its next use |
| SR-1854 | Medium | ADR-0040 | The amendment did not say all that changed, and one sentence was not right | Fixed |
| SR-1855 | Low | key ring | A page that may not ask made the ring let go of its own index key | Fixed |
| SR-1856 | Low | key ring | A refusal that came with the last call of a page was not acted on | Fixed: the ring's keys are asked for at their next use |
| SR-1857 | Low | audit list | With a slow key service `not_asked_cursor` could stay at the same entry | Fixed |
| SR-1858 | Low | audit list | A search has no bound of its own on its calls | Accepted: each call has its time limit, and the docs say so |
| SR-1859 | Low | audit list | A search that found no free place was told as an outage of the keys | Fixed: it is `overloaded` |
| SR-1860 | Low | audit list, tenants | One tenant's readers could take all four places | Fixed: a tenant has two at most |
| SR-1861 | Info | docs, configuration | Small points: a small cache beside a large page, `--follow`, and the cost for a process with no key of its own | Fixed |
| SR-1862 | Medium | docs | The reason why a view of one entry takes no place was not complete | Fixed: the text here, and the change of [pass 116](security-review-2026-12-24-pass116.md) gives a view a place |
| SR-1863 | Low | docs | The pages of both SDKs had an older list of the reasons | Fixed |
| SR-1864 | Low | docs | The console guide said nothing of what is new | Fixed |
| SR-1865 | Low | console | The reason why an entry was not opened was in a tooltip only | Fixed |
| SR-1866 | Low | tests | The new function of the key cache had no test of its own | Fixed |
| SR-1867 | Info | docs, comments | Small points in texts and comments | Fixed |
| SR-1868 | Low | audit list | After one failure of the key service a page left out entries whose key was in memory | Fixed: found by the project's own review |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-539 | Not recorded | Fixed: a key row that is refused alone is remembered for a minute, and the refusal takes no key from the seals |

## Checks

73 changes were made by hand. One failed no test, and the plan says why. Two tests hold the answer for a log without encryption to the one before, byte for byte. CI ran the tests on the merged code.
