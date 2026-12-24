# Security review, pass 107

- Date: 2026-12-24
- Pull requests: [#764](https://github.com/attenuo-dev/attenuo/pull/764) (merged as `64dd378e`)
- Related: [writing policies](../guides/writing-policies.md), [upgrading](../guides/upgrading.md), [configuration](../reference/config.md), [pass 91](security-review-2026-12-24-pass91.md)

## Scope and method

How large a Cedar schema may be. A schema is counted before Cedar reads it, and one over the bounds is refused with the bound in the message. It holds for every server and for the commands that read a schema.

SR-1674 and SR-1675 came up in a reading of [pass 91](security-review-2026-12-24-pass91.md), and this change is the answer. Five independent readings of it. The first found SR-1676 to SR-1683, the second SR-1684 to SR-1691, the third SR-1692 to SR-1697; these three asked for changes. The fourth found SR-1698 to SR-1702, the fifth SR-1703 to SR-1707, and both said to merge. The High ones are about what the count left out in the first two versions, on the branch only. The project's own review read all the source and the docs at the final commit.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 6 | 6 | 0 | 0 | 0 |
| Medium | 7 | 7 | 0 | 0 | 0 |
| Low | 11 | 11 | 0 | 0 | 0 |
| Info | 10 | 6 | 0 | 4 | 0 |
| **Total** | **34** | **30** | **0** | **4** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1674 | Low | schema | The size of a schema, and with it the memory that it takes, gets a bound | Fixed by this change |
| SR-1675 | Info | schema | The work to read a schema gets a bound | Fixed by this change |
| SR-1676 | High | schema size | The first version did not count a last statement without its end | Fixed |
| SR-1677 | High | schema size | Nor annotations, paths and the names of namespaces | Fixed |
| SR-1678 | High | schema size | Nor groups that have the name of another action | Fixed |
| SR-1679 | Low | schema size | A group that is named again was followed each time | Fixed |
| SR-1680 | Medium | schema size | A schema within the bounds could be slow to read | Fixed |
| SR-1681 | Medium | docs | The number of tools that fits was not true for every catalog | Fixed |
| SR-1682 | Low | docs | Sentences on what counts | Fixed |
| SR-1683 | Info | tests | Some rules had no test | Fixed |
| SR-1684 | High | schema size | In the second version one check took too long itself | Fixed |
| SR-1685 | High | schema size | A namespace of many parts was not counted | Fixed |
| SR-1686 | High | schema size | The word `namespace` in another place went past the bound on items | Fixed |
| SR-1687 | Medium | schema size | Memory was taken before the count | Fixed |
| SR-1688 | Medium | docs | The texts on sets and decimals were not exact | Fixed |
| SR-1689 | Low | schema size | Ordinary annotations were refused | Fixed |
| SR-1690 | Low | docs | More sentences on what counts | Fixed |
| SR-1691 | Info | policy check | What the bounds mean for the checks of policies was not said | Fixed |
| SR-1692 | Medium | schema size | In the third version a very long name went into one check | Fixed |
| SR-1693 | Medium | catalog | A large text was made from a catalog before the count | Fixed |
| SR-1694 | Low | schema size | An entity with the name `entity` was refused | Fixed |
| SR-1695 | Info | docs | The text on a catalog of 10,000 tools was not exact | Fixed |
| SR-1696 | Info | tests | A group that is named again had no test | Fixed |
| SR-1697 | Info | schema size | One check does not see three forms | Accepted: other checks do |
| SR-1698 | Medium | policies | The length of a name in a policy gets a bound too | Fixed by the change of [pass 109](security-review-2026-12-24-pass109.md) |
| SR-1699 | Low | docs | A text on the count of tools was not exact | Fixed |
| SR-1700 | Low | `policy lint` | It made the text before the count | Fixed |
| SR-1701 | Info | messages | A path is bounded by its parts only, so a message can be long | Accepted |
| SR-1702 | Info | comments | Small points in the texts of the code | Fixed |
| SR-1703 | Low | guide | It gave a tool 1,000 bytes, which is not enough for each | Fixed |
| SR-1704 | Low | `policy lint` | The exit status in the docs was wrong | Fixed |
| SR-1705 | Low | docs | That the text of annotations counts was not said | Fixed |
| SR-1706 | Info | messages | The message does not say which name is too long | Accepted |
| SR-1707 | Info | schema size | Quotes and escapes count too | Accepted: it errs on the safe side |

## Earlier findings

None is closed by this change.

## Checks

22 rules were changed by hand, and a test caught each. CI ran the tests on the merged code.
