# Security review, pass 61

- Date: 2026-12-23
- Pull requests: [#673](https://github.com/attenuo-dev/attenuo/pull/673) (merged as `813d250b`)
- Related: [ADR-0046](../decisions/0046-per-user-upstream-credentials.md), [its plan](../design/per-user-credentials-plan.md) (PR 2a)

## Scope and method

The settings for calling an upstream with the user's own token, and the signed statement of who the user is. The settings are read and checked, and a server or a tenant that has one of them is then refused, so nothing listed here can be reached in a release.

Four independent readings; the readers also ran tests and made changes by hand. Two read the first version side by side, one the settings (SR-773 to SR-779) and one the statement (SR-780 to SR-785, and SR-779 again). The next read the whole change and found SR-786 to SR-792; all three asked for fixes. The last found SR-793 to SR-795 and said to merge. SR-776 came up in three readings, each time with another spelling, and has one number. Its last fix is the only code change after the last reading and has no independent reading. The project's own review before the merge read the final change whole. No reader found a way to a wrong user.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 7 | 7 | 0 | 0 | 0 |
| Low | 14 | 14 | 0 | 0 | 0 |
| Info | 2 | 0 | 0 | 1 | 1 |
| **Total** | **23** | **21** | **0** | **1** | **1** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-773 | Medium | settings | The `Debug` text of a broker could show a secret written in its `token_url` | Fixed |
| SR-774 | Low | docs | The reference said that no message shows any part of the URL | Fixed: the scheme and the host can be shown |
| SR-775 | Medium | tests | No test had a fault in a second entry | Fixed |
| SR-776 | Low | settings | Another spelling of a path could get around the rule of one provider for each `token_url` | Fixed: a path that servers can read in different ways is refused |
| SR-777 | Low | settings | Two resources that differ only in the query counted as one | Fixed |
| SR-778 | Low | docs | The reference left out some rules the code has | Fixed |
| SR-779 | Low | docs | The plan gave the rules for a user key in part | Fixed |
| SR-780 | Medium | docs | The threat model said too much on two brokers with one audience | Fixed |
| SR-781 | Medium | docs | The threat model left out runs from before a change of the settings | Fixed |
| SR-782 | Medium | user statement | The user the proxy checked and the user in the statement came from two calls | Fixed: the statement is signed from the value the proxy checked |
| SR-783 | Medium | tests | No test tied those two together | Fixed |
| SR-784 | Low | docs | A sentence on why the SDKs refuse a statement was not right | Fixed |
| SR-785 | Low | external signer | The statement was missing in the lists of what is signed, and two errors had no test | Fixed |
| SR-786 | Medium | user statement | It was not signed with a delegated token key | Fixed: it is signed with the key that signs tokens |
| SR-787 | Low | docs | A sentence said too much on the rule for a `sub` | Fixed |
| SR-788 | Low | docs | A design document named a constant that has moved | Fixed |
| SR-789 | Low | docs | The text on how URLs are compared was not exact | Fixed |
| SR-790 | Low | tests | Five rules had no test | Fixed |
| SR-791 | Low | docs | A comment stood above the wrong test | Fixed |
| SR-792 | Info | user statement | That the upstream of a key belongs to the broker is not checked here | Open before user credentials are turned on: a duty of the next step, in the plan |
| SR-793 | Low | docs | ADR-0046 left out the restart, after which a new key signs at once | Fixed |
| SR-794 | Low | docs | Two texts left the statement out of what a delegated key signs | Fixed |
| SR-795 | Info | user statement | One signed in the last second of a key lives less than a second | Accepted: a broker refuses it |

## Checks

The plan lists the changes made by hand under PR 2a, "As built"; each fails a named test. The last reader made 25 more, and each failed a test. No real broker was used.
