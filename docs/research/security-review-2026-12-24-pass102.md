# Security review, pass 102

- Date: 2026-12-24
- Pull requests: [#750](https://github.com/attenuo-dev/attenuo/pull/750) (merged as `97d8e91f`)
- Related: [turning tenancy on](../design/tenancy-enable-and-import.md) (sections 4.4 and 4.13), [HTTP API](../reference/http-api.md), [threat model](../spec/threat-model.md), [upgrading](../guides/upgrading.md)

## Scope and method

What the server does when it cannot know whether a tenant's name was retired, and clear refusals of the two import commands. It is for servers with tenancy on, which a start still refuses.

Four independent readings, by reading only. The first found SR-1573 to SR-1583 and said to merge. The second found SR-1584 to SR-1591 and asked for a change. The third found SR-1592 to SR-1595 and said to merge. The fourth read the merges with the main branch, found SR-1596 to SR-1598, and asked for the texts to be put right. SR-1599 comes from a separate reading of who writes the digests in force. The last commits had a short reading of their own, which said to merge.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 9 | 9 | 0 | 0 | 0 |
| Info | 17 | 13 | 1 | 3 | 0 |
| Not recorded | 1 | 1 | 0 | 0 | 0 |
| **Total** | **27** | **23** | **1** | **3** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1573 | Low | retire | After a retire whose outcome is not known, another change of the digests in force could make the next takeover refuse | Fixed as text, with a test: the answer says to run a tenants reload first |
| SR-1574 | Low | tenants reload | It read the row of such a name without the lock of the retire | Fixed |
| SR-1575 | Low | policy reload | A reload of a tenant's own policies could write its warnings to the log each time | Fixed in the change after it ([#763](https://github.com/attenuo-dev/attenuo/pull/763)): only when the reload changes something |
| SR-1576 | Low | keys in Vault | Two kinds of failure were on the wrong side of those that may pass | Fixed |
| SR-1577 | Info | tenant import | An import whose lease row had changed gave a raw error | Fixed |
| SR-1578 | Info | tenant import | A dry run said that another process holds the store when a read was only slow | Fixed |
| SR-1579 | Info | docs | One sentence said more than is so on what is signed after a retire | Fixed |
| SR-1580 | Info | threat model | It named one of the two records of a retire | Fixed |
| SR-1581 | Info | tenant import | A standby's wait that is cancelled while the answer is lost cannot be seen | Accepted: the design says so |
| SR-1582 | Info | docs, comments | Small points in texts and comments | Fixed |
| SR-1583 | Info | tests | Some rules had no test | Fixed |
| SR-1584 | Low | tenants reload | A reload whose request was gone could clear the list of names with an unknown outcome without the lock | Fixed |
| SR-1585 | Low | tenant names | The entry of a name with no directory could let a directory that came later past the check of shared credentials | Fixed |
| SR-1586 | Info | retire | The text of a second retire was not exact | Fixed |
| SR-1587 | Info | tenants reload | The reload does not say what it found for a name with no directory | Fixed |
| SR-1588 | Info | docs | That the record and the row of a retire can be apart on SQLite was not said | Fixed |
| SR-1589 | Info | server log | The warning on an old entry can come more often than needed | Accepted |
| SR-1590 | Info | tenant import | A dry run that waits for the lock of a table ends in a plain error | Accepted: nothing is written, and the command can be run again |
| SR-1591 | Info | import commands | One answer of the store was not looked at | Fixed |
| SR-1592 | Low | retire | A second retire before a reload was often answered as if the name were retired for sure | Fixed |
| SR-1593 | Info | retire, SQLite | A retire could be recorded twice | Fixed: the last act of the name is asked for first |
| SR-1594 | Info | docs | Two texts on names that no reload has read since were not exact | Fixed |
| SR-1595 | Info | first keys | A read of the first keys can write a key file before the reload is recorded | Fixed as text |
| SR-1596 | Low | docs | The HTTP reference had the wrong status for three answers of Vault | Fixed |
| SR-1597 | Low | comments | A comment described a way on Postgres that is gone | Fixed |
| SR-1598 | Info | code, comments | Small points: a call that did nothing, comments out of date, a check in a test that could pass by chance | Fixed in part: the check that can pass by chance stays |
| SR-1599 | Not recorded | digests in force | The digests of the last keys of tenants could be written again by a change that gives no keys | Fixed: only a change that gives keys writes them, under the lock of the keyring, and a test build refuses a call without that lock |

## Earlier findings

Compared with the merged code. SR-401 to SR-403, and the rest of the other four:

| ID | Severity | Status now |
|---|---|---|
| SR-392 | Medium | Accepted: the key check shows that the key files under the name still verify the old chain, and the confirmation of the operator is the control for a name that is served again. The design says why no other proof is asked for |
| SR-396 | Info | Accepted: whoever can write the SQLite file is trusted for the names in it. The design lists what is still caught |
| SR-401 | Low | Fixed: the server finds out what became of the retire before it drops the tenant. Where it cannot, the answer says to run a tenants reload first |
| SR-402 | Info | Fixed: the digests in force are not recorded again when the tenant's chain refuses its record |
| SR-403 | Info | Fixed: the import asks for the last act of the name, with a test on both stores |
| SR-504 | Medium | Accepted in what was left: in the moment between the two steps of a keys reload only the tenant's own keys sign. A test holds it on Postgres, and the design has the reason |
| SR-507 | Low | Accepted in what was left: the records that are not checked against the import tell of something that happened, and nothing signs them while the tenant is held |

Two more were closed by changes that have no pass of their own. SR-1161 (Info) is fixed by the tests of [#760](https://github.com/attenuo-dev/attenuo/pull/760), so nothing is open any more before the tenant import is turned on. What was left of SR-972 (Info) is fixed by [#746](https://github.com/attenuo-dev/attenuo/pull/746): ADR-0037 and the table of exit statuses name the command.

## Checks

CI ran the tests on the merged code.
