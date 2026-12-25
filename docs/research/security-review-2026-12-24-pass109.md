# Security review, pass 109

- Date: 2026-12-24
- Pull requests: [#769](https://github.com/attenuo-dev/attenuo/pull/769) (merged as `0fcd1e0b`)
- Related: [writing policies](../guides/writing-policies.md), [turning tenancy on](../design/tenancy-enable-and-import.md), [upgrading](../guides/upgrading.md), [threat model](../spec/threat-model.md), [pass 107](security-review-2026-12-24-pass107.md)

## Scope and method

The work that the check of a tenant's policies can cost is counted before the check, and policies over the bound are refused. This is for servers with tenancy on, which a start still refuses. Two bounds hold for every server: the length of names in a policy, and how deep `is .. in` may be nested on the left side.

SR-1725 to SR-1730 came up in the readings of [pass 107](security-review-2026-12-24-pass107.md). Seven independent readings of this change. The first found SR-1731 to SR-1742, the second SR-1743 to SR-1756, the third SR-1757 to SR-1764, the fourth SR-1765 to SR-1770; these four asked for changes. The fifth found SR-1771 and SR-1772 and more of SR-1766 and SR-1767, the sixth SR-1773 and SR-1774 and more of SR-1766, the seventh SR-1775, and all three said to merge.

The High ones are, but for SR-1758, about what the count left out or got wrong in one of the versions on the branch. The project's own review read all the source and the docs at the final commit; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 19 | 19 | 0 | 0 | 0 |
| Medium | 9 | 9 | 0 | 0 | 0 |
| Low | 10 | 9 | 0 | 1 | 0 |
| Info | 13 | 10 | 1 | 2 | 0 |
| **Total** | **51** | **47** | **1** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1725 | High | policy work | The first version of the bound left templates and lists in the scope out | Fixed |
| SR-1726 | High | policy work | It left out that the cost grows with the schema | Fixed |
| SR-1727 | Low | tenants reload | A reload costs more than one load, and the text said one | Fixed |
| SR-1728 | Low | docs | Sentences on what counts | Fixed |
| SR-1729 | Info | check route | It was not looked at | Fixed |
| SR-1730 | Medium | policies | More kinds of names in a policy get the bound on their length | Fixed |
| SR-1731 | High | policy work | In the next version the cost of a path in `has` was counted too low | Fixed |
| SR-1732 | High | policy work | What `has` and `hasTag` tell the checker was not counted | Fixed |
| SR-1733 | High | policy check | The number of warnings had no bound | Fixed |
| SR-1734 | High | policy work | The keys of records had no bound | Fixed |
| SR-1735 | High | policy work | What a policy costs for each action and type was not counted | Fixed |
| SR-1736 | Medium | policy check | Mistakes between two constants were not counted | Fixed |
| SR-1737 | Medium | policy work | The use of a whole variable or tag was not counted | Fixed |
| SR-1738 | Medium | tests | The table of error codes on the page and in the source differed | Fixed |
| SR-1739 | Low | policy work | The server read the text itself before the count | Fixed |
| SR-1740 | Low | check route | It worked on a policy before the count | Fixed |
| SR-1741 | Low | docs | More sentences on what counts | Fixed |
| SR-1742 | Info | tests | Some rules had no test | Fixed |
| SR-1743 | High | policy work | In the next version the count itself could use up its stack on one form of the scope | Fixed |
| SR-1744 | High | policy work | A list of actions in a condition was not counted in full | Fixed |
| SR-1745 | High | policy work | Tests on long texts were not counted | Fixed |
| SR-1746 | High | policy work | A type named with its namespace was looked up in the wrong place | Fixed |
| SR-1747 | High | policy work | `in` between two namespaces was not counted | Fixed |
| SR-1748 | High | policy check | What the checker keeps of a mistake was not counted | Fixed |
| SR-1749 | High | policy work | `is .. in` with `&&` was not counted | Fixed |
| SR-1750 | High | policy work | Sets in sets were not counted | Fixed |
| SR-1751 | Medium | policy check | The mistakes that are told had no bound | Fixed |
| SR-1752 | Medium | policy work | A catalog of 3,000 tools was refused | Fixed: it fits, and the guide has numbers |
| SR-1753 | Low | policy check | What reading a large file takes in memory | Accepted: the docs give the number |
| SR-1754 | Low | docs | More sentences on what counts | Fixed |
| SR-1755 | Info | policy work | A subtraction could go below zero | Fixed |
| SR-1756 | Info | tests | Some rules had no test | Fixed |
| SR-1757 | High | policy work | In the next version the names of tags after an `if` were counted too low | Fixed |
| SR-1758 | High | policies | `is .. in` inside the left side of another one gets a bound | Fixed: at most four levels, on a server without tenancy too |
| SR-1759 | High | policy work | A list of `principal in ..` was counted twelve times too high, so right policies were refused | Fixed |
| SR-1760 | Medium | check route | The bound did not cover errors of the parser and the list of users | Fixed: it does, and the work has a thread of its own |
| SR-1761 | Medium | messages | The message for a policy of 20,000 bytes was not right | Fixed |
| SR-1762 | Low | docs | "As Cedar writes it" was not exact | Fixed |
| SR-1763 | Info | docs | The largest memory that a check takes was not given | Fixed |
| SR-1764 | Info | tests | No test holds the time and the memory | Fixed in part: the count is held, the time is not |
| SR-1765 | High | policy work | In the next version a number right before `is` hid a test from the count | Fixed |
| SR-1766 | Medium | policy work | A scope with very many types in a group was counted too low, and so was the rounding and an `action in ..` | Fixed |
| SR-1767 | Low | messages | Three messages could be very long | Fixed |
| SR-1768 | Low | docs | More sentences on what counts | Fixed |
| SR-1769 | Info | check route | It can run many times at once | Accepted: it needs an operator's token, and each run has its bound |
| SR-1770 | Info | policy work | What `is .. in` in a scope costs | Accepted: it is within the bound |
| SR-1771 | Info | changelog | That the time limit of the check route holds without tenancy too was missing | Fixed |
| SR-1772 | Info | comments | Lines that were too long | Fixed |
| SR-1773 | Info | messages | A long id can hide the reason | Fixed |
| SR-1774 | Info | docs | Small points in texts | Fixed |
| SR-1775 | Info | tests | No test held that the refusal of a guard cuts a long name | Fixed |

## Earlier findings

None is closed by this change.

## Checks

66 rules were changed by hand. A test caught 65; the one left is about the larger stack on which a schema in JSON is read. CI ran the tests on the merged code.
