# Security review, pass 116

- Date: 2026-12-24
- Pull requests: [#779](https://github.com/attenuo-dev/attenuo/pull/779) (merged as `78d25fef`)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md) (sections 1 to 4), [the plan](../design/byok-plan.md) (PR 7), [configuration](../reference/config.md), [pass 115](security-review-2026-12-24-pass115.md)

## Scope and method

A server that runs with customer-held keys: the start, the takeover, an outage of the key service, and the part of the store that turns encryption on. Every start of a released server still refuses `[encryption]`, and no command turns it on yet, so no operator can reach this.

Eight independent readings, by reading only but for two that ran trials of their own. The first read the running server and found SR-1869 to SR-1874, the second the step that turns encryption on (SR-1875 to SR-1879), and both asked for changes. The third read both again, found SR-1880 to SR-1890 and said to merge. Two more read the whole change side by side: one the store (SR-1891 and SR-1892), which asked for changes, the other the server (SR-1893 to SR-1898), which said to merge. The sixth found SR-1899 to SR-1905, the seventh, of the join with the change of [pass 115](security-review-2026-12-24-pass115.md), SR-1906 to SR-1913, and both said to merge. The eighth read the joins with the changes of [pass 112](security-review-2026-12-24-pass112.md) and [pass 113](security-review-2026-12-24-pass113.md), found SR-1914 to SR-1918 and asked for changes; the fixes of its last two points had no independent reading.

What the readers said on the rule of the verifiers is in [pass 97](security-review-2026-12-24-pass97.md). What they said on the command and the guides for operators goes with the change that adds those. The project's own review read all the source at the final commit; the tests rest on the independent readings.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 3 | 3 | 0 | 0 | 0 |
| Medium | 7 | 7 | 0 | 0 | 0 |
| Low | 22 | 22 | 0 | 0 | 0 |
| Info | 18 | 10 | 0 | 8 | 0 |
| **Total** | **50** | **42** | **0** | **8** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-1869 | High | key ring | The key was held to the store at a start and a takeover only, so a wrong key that came later would have been taken into use | Fixed before the merge: no key is made until the key service gave back one of the two newest keys of the store |
| SR-1870 | Medium | timer, Postgres | A node that lost its lease kept its keys in memory | Fixed |
| SR-1871 | Medium | key in Vault | A Vault that did not answer at the start was not held to the check of its key later | Fixed: the check is made before the first use |
| SR-1872 | Low | metrics | `encryption_kms_failing` stayed 1 on a node that no longer leads | Fixed |
| SR-1873 | Low | takeover | One rule was held by no test, and the refusal gave the wrong cause | Fixed |
| SR-1874 | Info | console accounts | That a store with accounts is refused was asked at a start and a takeover only | Fixed: the two sections refuse each other |
| SR-1875 | Low | enable step, SQLite | The write-ahead log was not always emptied, and nothing said so | Fixed: the step says whether it is empty |
| SR-1876 | Low | enable step | The first record of the step can name a key that was never used | Fixed as text: the key records are what counts |
| SR-1877 | Low | enable step, SQLite | The write checked less than the one on Postgres | Fixed |
| SR-1878 | Info | tests | That a server starts after each place where the step can stop had no test | Fixed |
| SR-1879 | Info | enable step | Clear keys of the run limits put over the sealed ones read as a step that did not end | Fixed: with a sealed entry in the log, or without the record of the step, it is an error |
| SR-1880 | Medium | key ring | One damaged newest row was told as a wrong key, and the server did not go on with the right one | Fixed: one of the two newest keys is enough |
| SR-1881 | Medium | enable step, Postgres | It read the whole log in one statement with a time limit | Fixed: it starts at the record of the step |
| SR-1882 | Low | key cache | A reader that joined another one's call could get a key that it could not use | Fixed |
| SR-1883 | Low | docs | A Vault key that was made again after a rotation is told as an outage | Fixed as text in ADR-0040, with a test |
| SR-1884 | Low | server log | A changed store that is found after the start was told as a key service that is away | Fixed: it has a line of its own |
| SR-1885 | Low | takeover | The timer could make a takeover fail once | Fixed: the keys are asked for once more |
| SR-1886 | Info | tests | One change made by hand failed no test | Fixed: a test counts the calls |
| SR-1887 | Info | key ring | A key row can be left that does not open, when the key service changes in the middle | Accepted: it is retired, and nothing is sealed under it |
| SR-1888 | Info | key ring | A refusal could be remembered though the store had not answered | Fixed |
| SR-1889 | Info | ADR-0040 | One sentence on the index key did not hold any more | Fixed |
| SR-1890 | Info | key in Vault | The properties of the key are asked for once | Accepted: the module says so |
| SR-1891 | Medium | run limits | When the key row that the keys of the run limits are sealed under is damaged, calls with a run limit fail, and nothing said so | Fixed: the start and each takeover open them, and the log and `/readyz` say when they do not open |
| SR-1892 | Info | changelog | A line named the wrong function | Fixed |
| SR-1893 | Medium | start, SQLite | Each start made a data key and a record, also when nothing was sealed | Fixed: a start makes none, and a node that makes many says so in the log |
| SR-1894 | Low | key ring | The search for an index key dropped the cached keys when the key service could not be asked | Fixed |
| SR-1895 | Low | key cache | Readers could push the ring's own keys out of memory | Fixed: they leave last |
| SR-1896 | Info | ADR-0040 | An answer that is no key for one of the two newest keys stops the store | Accepted: the ADR says so |
| SR-1897 | Info | every server | What is new without the section was not said in full: each start and each Postgres takeover looks into the three tables of the keys | Fixed as text |
| SR-1898 | Info | key ring | Five small points: calls more than needed, a line logged too often, and a race of a few milliseconds | Fixed |
| SR-1899 | Low | server log | The state `run_limit_keys` said that a row is damaged also when Vault only refuses an old version | Fixed: it gives both causes |
| SR-1900 | Low | run limits | Damaged rows of `budget_meta` were told as a damaged key row | Fixed: they have a line of their own |
| SR-1901 | Low | ADR-0040 | It called the key of the run limits the oldest of the store, which it need not be | Fixed |
| SR-1902 | Info | run limits | Every server with keys now holds the keys of the run limits from its start on | Accepted: a server that used run limits did so before |
| SR-1903 | Info | `/readyz` | `run_limit_keys` hides `degraded` | Accepted: the plan says so, and the metric shows both |
| SR-1904 | Info | timer | A quiet server that was restarted in an outage learns of its end after up to a minute | Accepted: a request ends it sooner |
| SR-1905 | Info | comments, docs | Small points in the same part | Fixed |
| SR-1906 | Low | tests | The wait of a test failed with a message that names another fault | Fixed |
| SR-1907 | Low | docs | The reference counted pages, though searches and views take the same four places | Fixed |
| SR-1908 | Low | docs | The table of routes did not name the new 503 | Fixed |
| SR-1909 | Low | messages | The text of that refusal gave a view advice that is about the list | Fixed |
| SR-1910 | Low | comments | The list of guarded fields described one for the audit list only | Fixed |
| SR-1911 | Low | plan | Two sentences on what else bounds a view and the lease tree were not exact | Fixed |
| SR-1912 | Info | views of one entry | One is refused without a place also when it would need no call | Accepted: it cannot know before |
| SR-1913 | Info | tests | No whole request tests a tenant's share of the places | Accepted: `[encryption]` beside tenancy is refused |
| SR-1914 | High | build | After a merge of the main branch one name was exported twice, so the code did not build | Fixed before the merge |
| SR-1915 | Medium | docs | The CLI reference said that `audit verify --open` takes a key file only, and it takes a key in Vault now | Fixed, with a test of the command |
| SR-1916 | Low | tests | Another new test waited half as long as the one beside it, and its name said more than it shows | Fixed |
| SR-1917 | High | tests | A test file of the CLI did not build without the change that comes after this one | Fixed before the merge |
| SR-1918 | Low | tests | That the token is never printed was looked at in two of five runs | Fixed |

## Earlier findings

Compared with the merged code:

| ID | Severity | Status now |
|---|---|---|
| SR-764 | Low | Fixed: a start and each takeover look at the key rows and at the store's own state, not at `min_reader_version` alone |
| SR-772 | Info | Fixed: that check comes before any checkpoint |
| SR-797 | Low | Fixed by the same check |
| SR-1072 | Info | Fixed: the log has its keys before a sink or another reader starts |
| SR-1316 | Low | Fixed in what was left: a test runs a whole server with sealed records on Postgres |
| SR-1416 | Info | Fixed: the sinks start after the log has its keys |
| SR-1419 | Low | Fixed in what was left: a process with no key of its own asks for the newest keys of the store before it speaks of a withdrawal |
| SR-1453 | Not recorded | Fixed for a server, which goes by the store's own state. For a verifier the archive and the log together show it, as the docs say |

Two more were closed by earlier changes, and their notes did not say so. SR-824 (Info) by that of [pass 89](security-review-2026-12-24-pass89.md): a revocation on Postgres goes on without the key of its record. SR-1080 (Info) by those of [pass 98](security-review-2026-12-24-pass98.md) and [pass 99](security-review-2026-12-24-pass99.md): the HTTP reference and the help text of the metric name the tools of the console.

## Checks

112 changes were made by hand, and a test caught each; the tables are in the plan. Tests on both stores run a whole server with keys and look for clear text in every table. CI ran the tests on the merged code.
