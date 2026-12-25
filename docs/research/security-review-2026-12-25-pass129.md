# Security review, pass 129

- Date: 2026-12-25
- Pull requests: [#777](https://github.com/attenuo-dev/attenuo/pull/777) (merged as `9abeb571`)
- Related: [multi-tenancy plan](../design/multi-tenancy-plan.md), [config](../reference/config.md), [HTTP API](../reference/http-api.md), [threat model](../spec/threat-model.md)

## Scope and method

Three changes for servers with tenancy on, which a start still refuses. The policy reloads of several tenants run at once, up to a bound. The admin calls of one tenant count in one share on every listener. And a tenant's policy file must be a file of its own.

Three independent readings, by reading only, one for each part. The first found SR-2069 to SR-2078 and said to merge. The second found SR-2079 to SR-2086 and asked for changes, one of them, SR-2079, before the merge. The third found SR-2087 to SR-2094 and said to merge after small fixes. The first two graded their points as to be fixed or small, which is no severity of this list. The commit with the last answers had no independent reading; it was read line by line.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 3 | 3 | 0 | 0 | 0 |
| Info | 5 | 2 | 0 | 3 | 0 |
| Not recorded | 18 | 16 | 1 | 1 | 0 |
| **Total** | **26** | **21** | **1** | **4** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2069 | Not recorded | docs | 20 seconds was told as a bound of a reload, and a store that hangs has none | Fixed as text |
| SR-2070 | Not recorded | docs | They said that every change of a tenant's keys starts its notifiers and sinks again | Fixed as text: only one that gives keys or takes them |
| SR-2071 | Not recorded | docs | A tenants reload may wait for a check whose request went away, and the text said not | Fixed as text |
| SR-2072 | Not recorded | docs | The list of what a policy reload waits for was short | Fixed as text |
| SR-2073 | Not recorded | tests | Two rules of the shared record of the digests in force had no direct test | Fixed |
| SR-2074 | Not recorded | tenant files | The policy file could be another file of the tenant too, which the text on reloads left out | Fixed: such a tenant is refused |
| SR-2075 | Not recorded | comments | Some were behind | Fixed |
| SR-2076 | Not recorded | tests | Some could fail or hang on a slow machine | Fixed |
| SR-2077 | Not recorded | tests | The check of the sources looked at one way to write the lock only | Fixed for the ways the sources use; the plan names the one it does not see |
| SR-2078 | Not recorded | takeover | A takeover can use up its time behind one old reload | Accepted: it is tried again, and the plan says so |
| SR-2079 | Not recorded | threat model, docs | They said that the main listener refuses no admin elsewhere. It can, when it serves the admin routes itself | Fixed as text |
| SR-2080 | Not recorded | threat model, docs | They said that a revoke always finds a place. That holds for the routes of the platform | Fixed as text |
| SR-2081 | Not recorded | HTTP reference | That a full share answers before any credential is read was not said | Fixed |
| SR-2082 | Not recorded | tests | No test held that a call on the other listeners takes nothing of the tenants' total | Fixed |
| SR-2083 | Not recorded | docs | A verify whose caller went away gives its place back while its check runs on | Fixed as text: the threat model says so |
| SR-2084 | Not recorded | docs | What all tenants together may use on the other listeners was not said | Fixed |
| SR-2085 | Not recorded | HTTP reference | The row of `overloaded` did not name a tenant's share | Fixed in part: the pages on the tenants' routes and the table of metrics say so, the row does not |
| SR-2086 | Not recorded | tests | One test compared the status only | Fixed |
| SR-2087 | Low | tests | One half of a test on the policy file passed without the rule | Fixed |
| SR-2088 | Low | tests | A test did not see the simplest form of the mistake it is for | Fixed |
| SR-2089 | Low | tests | Nothing held the list of the paths in a tenant's file | Fixed |
| SR-2090 | Info | tenant files | On a file system that ignores case, two spellings of one file were taken for two | Fixed: the file itself is compared too |
| SR-2091 | Info | tests | The check of the sources does not see a renamed import | Accepted: the plan says so |
| SR-2092 | Info | guard reload | For one kind of refusal the policies are built once more | Accepted: it changes no outcome |
| SR-2093 | Info | HTTP reference | The new cause of `tenant_files_changed` was missing | Fixed |
| SR-2094 | Info | tenant files | Two file names that are not UTF-8 could be taken for one | Accepted: it refuses, and does not let through |

## Earlier findings

None is closed by this change.

## Checks

The changes made by hand and the tests that caught them are in the plan. CI ran the tests on the merged code.
