# Security review, pass 104

- Date: 2026-12-24
- Pull requests: [#761](https://github.com/attenuo-dev/attenuo/pull/761) (merged as `3e2dcf42`)
- Related: [SCIM for the console](../guides/console-scim.md), [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md), [pass 98](security-review-2026-12-24-pass98.md), [pass 99](security-review-2026-12-24-pass99.md)

## Scope and method

A trial of the SCIM calls with a real identity provider, authentik 2026.11.1 on the same machine, with a guide page and a script that does it again. The trial found one defect: a PATCH without `schemas` was refused, which authentik sends when a group gets another name. It is read now. No release has the SCIM listener yet.

Four independent readings. The first found SR-1610 to SR-1626, the second SR-1627 and SR-1628 and more of earlier points, the third SR-1629 and SR-1630 and more of SR-1611; these three asked for changes. The fourth found SR-1631 and an exception to SR-1611, and said to merge. The three High ones were in the new guide page, on its branch only. The project's own review read the source, the tests, the docs and the script at the final commit.

One provider in one version was tried. No commercial provider was.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 3 | 2 | 1 | 0 | 0 |
| Medium | 5 | 5 | 0 | 0 | 0 |
| Low | 14 | 12 | 0 | 2 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| **Total** | **22** | **19** | **1** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1610 | High | guide | It said that a full sync runs every hour, and it runs every four | Fixed |
| SR-1611 | High | guide | It said that the next full sync repairs every call that was lost. The DELETE of a person or a group is tried only once | Fixed in part: the guide says so and how to compare. A group taken out of the group filter is left for a change of the docs |
| SR-1612 | High | guide | The way to block a person failed when the application had been taken from them first | Fixed: the guide has the order |
| SR-1613 | Medium | guide | After a restore a full sync does not repair everything | Fixed |
| SR-1614 | Medium | docs | Six sentences on other pages did not agree with what the trial showed | Fixed |
| SR-1615 | Medium | trial script | One picture was asked for from an outside address, though the header said that nothing leaves the machine | Fixed: it is turned off |
| SR-1616 | Medium | trial script | Some checks could pass for another reason than the one they name | Fixed |
| SR-1617 | Medium | guide | "Seen with this version" covered more than the trial had shown | Fixed |
| SR-1618 | Low | trial script | A run that was stopped could end as a success | Fixed |
| SR-1619 | Low | trial script | It did not always stop its server | Fixed |
| SR-1620 | Low | trial script | It took more answers for a refusal than it should | Fixed |
| SR-1621 | Low | trial script | A token was given to a program on its command line | Fixed |
| SR-1622 | Low | comments | A comment on `schemas` was not exact | Fixed |
| SR-1623 | Low | SCIM reader | Two readers treat a near spelling of `schemas` in two ways | Accepted: it is meant, and a comment says why |
| SR-1624 | Low | tests | `schemas` twice, and an empty body, had no test | Fixed |
| SR-1625 | Low | guide | The choice of the subject did not say what it changes | Fixed |
| SR-1626 | Low | guide | The setup left out which claims are needed | Fixed |
| SR-1627 | Low | guide | Sentences elsewhere in the guide said the old thing | Fixed |
| SR-1628 | Low | guide | The English of some sentences was hard to read | Fixed |
| SR-1629 | Low | trial script | The check of a blocked person took any refusal | Fixed: it asks for `console_account_inactive` |
| SR-1630 | Low | guide | It said that the provider sent nothing where that was not looked at | Fixed |
| SR-1631 | Low | guide | A full sync can try again sooner than the page says | Accepted: the operator loses nothing by it |

## Earlier findings

None is closed by this change.

## Checks

All nine steps of the script pass against authentik, and it fails at the new name of a group against a build without the fix. CI ran the tests on the merged code.
