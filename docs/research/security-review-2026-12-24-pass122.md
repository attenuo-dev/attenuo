# Security review, pass 122

- Date: 2026-12-24
- Pull requests: [#783](https://github.com/attenuo-dev/attenuo/pull/783) (merged as `e601c673`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md) (PR 7), [encrypting stored data](../guides/encrypting-stored-data.md), [when the encryption key is lost](../guides/lost-encryption-key.md), [CLI](../reference/cli.md)

## Scope and method

`attenuo store enable-encryption` seals what an existing store holds under the customer's key. With it come the guide for operators and the runbook for a lost key. The command answers `not_available` in every build, because no server accepts `[encryption]` yet.

Three independent readings and a short last one, by reading only. The first two also read the server that runs with such keys; those points are in [pass 116](security-review-2026-12-24-pass116.md). What they said of the command and the guides is SR-1973 to SR-1977 and SR-1978 to SR-1986. The third found SR-1987 to SR-1995. The last read the answers, found SR-1996 and SR-1997 and said to merge. The project's own review read the source of the command whole, every other change of the source and the public texts; the tests, the golden logs and the body of the two guides rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 2 | 2 | 0 | 0 | 0 |
| Low | 17 | 17 | 0 | 0 | 0 |
| Info | 6 | 4 | 1 | 1 | 0 |
| **Total** | **25** | **23** | **1** | **1** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1973 | Low | CLI help | It said that the environment overrides `[encryption]` | Fixed: the file alone counts |
| SR-1974 | Low | dry run | On a store that is encrypted already, the JSON answer said that it was no dry run | Fixed |
| SR-1975 | Low | command, Postgres | A node that began to lead after the checks ended the command as an error and not as a refusal | Fixed: it is the refusal `in_use` |
| SR-1976 | Low | messages | A key service that did not answer was told as another key | Fixed |
| SR-1977 | Low | ADR-0004, READMEs | They did not know the new dependency of the CLI on the server crate | Fixed |
| SR-1978 | Medium | runbook, Postgres | The steps for a damaged key row showed and changed no row | Fixed: they set the tenant first |
| SR-1979 | Low | guide | It said that the audit list shows the sealed form of an entry | Fixed: it says what the list shows |
| SR-1980 | Low | command, Postgres | It did not say how long the old clear keys of the run limits stay on the disk | Fixed: it names the `VACUUM` |
| SR-1981 | Low | guide | What happens to the place in the outside sink of a store that starts before its sink does was not said | Fixed |
| SR-1982 | Low | report | It printed a code word where the others have a sentence | Fixed |
| SR-1983 | Low | console | The page of one sealed entry showed tags as if they were names | Fixed |
| SR-1984 | Info | guide | It quoted another error text than the command prints | Fixed |
| SR-1985 | Info | tests | No test stopped a process in the middle of the step | Fixed: one does, at each place |
| SR-1986 | Info | command | A store that was left in the middle of the step and has a damaged key row is refused for good | Accepted: the guide names the way back, a backup from before the step |
| SR-1987 | Medium | guide | It gave a wrong cause and a wrong remedy for `session_moved` | Fixed |
| SR-1988 | Low | guide | The table of what an outage of the key service stops left out the refunds | Fixed |
| SR-1989 | Low | guide | It did not say what the console answers for a withdrawn key | Fixed |
| SR-1990 | Low | runbook | Its short list promised more than the guide | Fixed |
| SR-1991 | Low | high availability guide | One row left out the reason `wrong_key` | Fixed |
| SR-1992 | Low | CLI reference | The table of exit statuses did not name the command | Fixed |
| SR-1993 | Low | plan | The list of tests was short of two files | Fixed |
| SR-1994 | Info | plan | The line on what is built was behind | Fixed |
| SR-1995 | Info | docs, golden logs | Small points of style | Fixed in part: one golden log keeps the path of a temporary directory |
| SR-1996 | Low | tests | After a change of its times, the test of a timer no longer held its rule | Fixed |
| SR-1997 | Info | tests | One sentence of a test was held by no check | Fixed: it is gone |

## Earlier findings

None is closed by this change.

## Checks

CI ran the tests on the merged code.
