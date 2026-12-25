# Security review, pass 133

- Date: 2026-12-25
- Pull requests: [#801](https://github.com/attenuo-dev/attenuo/pull/801) (merged as `a9f9934e`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [the plan](../design/byok-plan.md), [CLI](../reference/cli.md)

## Scope and method

`attenuo store import --config` reads the config of the servers that will run on the target, so that the import of a store with customer-held keys can be checked against it. In every build the command still answers `not_available` for such a store. No server has such keys yet, because `[encryption]` is refused at every start.

Three independent readings, by reading only. The first found SR-2119 to SR-2126 and the second SR-2127 to SR-2133, and both asked for changes. The third found SR-2134 to SR-2138 and said to merge. The code for SR-2137 came after it and had no independent reading. The project's own review read that code.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 5 | 5 | 0 | 0 | 0 |
| Low | 12 | 12 | 0 | 0 | 0 |
| Info | 3 | 3 | 0 | 0 | 0 |
| **Total** | **20** | **20** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2119 | Medium | command | The key that the config names was opened, and not held to the whole check of the key service | Fixed |
| SR-2120 | Medium | command | The config was not held to the rules that a start has for the section | Fixed |
| SR-2121 | Medium | command | It gave no warning when the config names another database than the target | Fixed |
| SR-2122 | Medium | tests | No test held the wiring of the shipped command | Fixed |
| SR-2123 | Low | docs | A text on the option was not exact | Fixed |
| SR-2124 | Low | docs | A second one was not | Fixed |
| SR-2125 | Low | docs | A third one was not | Fixed |
| SR-2126 | Low | docs | A fourth one was not | Fixed |
| SR-2127 | Medium | tests | The case of SCIM beside the section tested nothing, since its config was refused for another reason | Fixed |
| SR-2128 | Low | docs | The text of a refusal was not exact | Fixed |
| SR-2129 | Low | tests | The test did not compare the whole text | Fixed |
| SR-2130 | Low | docs of the code | The description of the module was behind | Fixed |
| SR-2131 | Low | plan | It was behind | Fixed |
| SR-2132 | Low | changelog | The wording was not exact | Fixed |
| SR-2133 | Info | tests | What happens when the process cannot be marked against core dumps could not be tested | Fixed: it is a function of its own |
| SR-2134 | Low | tests | Two tests would have failed on macOS with the feature `postgres` | Fixed |
| SR-2135 | Low | plan | One condition was not marked as built | Fixed |
| SR-2136 | Low | plan | It counted one test too few | Fixed |
| SR-2137 | Info | command | The warning on another database was missed for two addresses that share a host name and differ in `hostaddr` | Fixed |
| SR-2138 | Info | tests | The test of a key service that does not answer matched on a word that is always there | Fixed |

## Earlier findings

None is closed by this change.

## Checks

22 changes made by hand each fail a test. CI ran the tests on the merged code.
