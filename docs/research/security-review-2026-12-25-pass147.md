# Security review, pass 147

- Date: 2026-12-25
- Pull requests: [#814](https://github.com/attenuo-dev/attenuo/pull/814) (merged as `41c66806`)
- Related: [ADR-0048](../decisions/0048-post-quantum-cryptography.md), [deploying](../guides/deploying.md), [config](../reference/config.md)

## Scope and method

`[outgoing_tls] key_exchange` can require a post-quantum key exchange for the connections the server makes, and a metric counts them. No release has this change yet.

Three independent readings, mostly by reading. The first found SR-2383 to SR-2392, the second SR-2393 to SR-2400 and the third SR-2401 to SR-2403. Each said to merge after fixes; the third asked for one, two lines in a lock file. Those lines and the later merges had no independent reading.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 7 | 7 | 0 | 0 | 0 |
| Low | 8 | 7 | 1 | 0 | 0 |
| Info | 5 | 2 | 1 | 2 | 0 |
| **Total** | **21** | **17** | **2** | **2** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2383 | High | outgoing TLS | One client that fetches keys took no notice of `require_post_quantum` and was not counted | Fixed before the merge |
| SR-2384 | Medium | Rust API | Two constructors of the server took no notice of the setting | Fixed |
| SR-2385 | Medium | guide, config reference | They still said that there is no such setting and no such metric | Fixed |
| SR-2386 | Medium | Rust API | A setting that was refused stayed half in force in the process | Fixed |
| SR-2387 | Medium | guide | Resumed TLS 1.2 connections are not counted, and the guide told operators to go by the growth of the counter | Fixed as text |
| SR-2388 | Medium | guide | The command to check a server passes for some that do not know the group | Fixed |
| SR-2389 | Low | ADR-0048 | A sentence on who signs the handshake was not right | Fixed |
| SR-2390 | Low | docs | Other sentences were not exact, among them on proxies | Fixed |
| SR-2391 | Low | tests | Some behaviour had no test | Fixed in part: that a connection used again counts once has none, nor do some kinds of peer under the setting |
| SR-2392 | Info | Rust API | Small points for programs that embed attenuo | Fixed |
| SR-2393 | Medium | CI | It never ran the test of the setting on Postgres | Fixed |
| SR-2394 | Low | ADR-0048 | It still called the setting proposed | Fixed |
| SR-2395 | Low | config reference | The list of sections that a tenant may not set lacked this one | Fixed |
| SR-2396 | Low | tests | A new test could fail by its timing | Fixed |
| SR-2397 | Low | README of the crate | What the setting does to the rest of a program was not said | Fixed |
| SR-2398 | Low | tests | The search for clients that go around the crate missed some forms | Fixed |
| SR-2399 | Info | tests | Some checks share their counts with other tests | Accepted: they show that the label is right, and other tests have exact counts |
| SR-2400 | Info | Rust API, docs | The order of the calls was not said everywhere | Fixed |
| SR-2401 | Medium | fuzz | The lock file of the fuzz crate was not updated, which CI refuses | Fixed before the merge |
| SR-2402 | Info | tests | A failure of one test would name another line than its cause | Accepted |
| SR-2403 | Info | changelog | It did not say all that an embedding program has to know | Fixed in part: it names the call. The README of the crate has the rest |

## Earlier findings

None is closed by this change.

## Checks

Of 24 changes made by hand the tests caught 23. The other needs two threads to meet in one moment, which no test makes happen. CI ran the tests on the merged code.
