# Security review, pass 39

- Date: 2026-12-14 to 2026-12-15
- Pull requests: [#559](https://github.com/attenuo-dev/attenuo/pull/559), [#564](https://github.com/attenuo-dev/attenuo/pull/564), [#566](https://github.com/attenuo-dev/attenuo/pull/566)
- Related: [ADR-0042](../decisions/0042-workload-authorization-grant-intake.md), [design](../design/wag-intake.md), [identity providers](../guides/identity-providers.md)

## Scope and method

The experimental intake of a Workload Authorization Grant at `POST /token`. It is off unless `[[wag_issuers]]` has an entry. The commits of #559 name two security readings: the first nine rows come from the commit after the first, the other six from the commit after the second. How many readings #564 and #566 had was not recorded.

The reports of these readings were not kept. This note was put together on 2026-12-22 from the pull requests, their commits and the design documents. A finding has a number here only when one of those names it. Where they give no severity, the table says "not recorded". The readings may have found more than is listed.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 15 | 15 | 0 | 0 | 0 |
| **Total** | **15** | **15** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-428 | Not recorded | scope | A grant with a `scope` claim was accepted though nothing read the scope | Fixed: refused, and since #564 mapped by the entry |
| SR-429 | Not recorded | audience | A grant whose `aud` is a list was accepted | Fixed |
| SR-430 | Not recorded | lifetime | A grant whose `exp` is not after its `iat` was accepted | Fixed |
| SR-431 | Not recorded | subject | A `sub` could hold invisible characters or white space at its edges, and the length of prefix and subject had no cap | Fixed |
| SR-432 | Not recorded | principals | An actor token could map to a name under an entry's `subject_prefix`, and a prefix could overlap a SPIFFE trust domain | Fixed |
| SR-433 | Not recorded | order of checks | The platform client was authenticated and counted after the grant was read | Fixed: before it |
| SR-434 | Not recorded | configuration | `client_auth = "platform"` could be combined with `actor_auth = "actor_token"` | Fixed: refused at start |
| SR-435 | Not recorded | keys | A failed fetch for an unknown `kid` dropped the platform's keys | Fixed |
| SR-436 | Not recorded | errors | A refused `resource` was not answered `invalid_target` | Fixed |
| SR-437 | Not recorded | availability | One platform could fill the rate table or the replay store for agents and other platforms | Fixed: each entry has its own share |
| SR-438 | Not recorded | order of checks | A used grant counted its workload before it was refused | Fixed |
| SR-439 | Not recorded | order of checks | Some refusals that need only the request came after the platform client's assertion was used up | Fixed |
| SR-440 | Not recorded | resource | More than a bare `resource` asked for the cut-down ceiling | Fixed |
| SR-441 | Not recorded | disclosure | A client that is no entry's platform could learn about the trusted issuers when every entry is in platform mode | Fixed |
| SR-442 | Not recorded | configuration | The check of reserved prefixes at start depended on letter case, and the SPIFFE check applied where it should not | Fixed |

Each row is one change that a commit names. The readings' own count was not recorded.

#566 then moved the counts and the refusals that read a grant's payload behind its signature, and refuses at start a `require_dpop` entry that no request could satisfy. The pull request does not tie these to a reading, so they have no number.

## Checks

28 mutations in #559, 26 in #564 and 11 in #566, each failed by a test. The design has the table for #564.

## Limits that stay

- The draft is an individual Internet-Draft and will change. An entry names the one revision it accepts.
- With `client_auth = "none"` a caller can learn which issuers are trusted, as the draft notes.
- An entry's rate and replay shares are counted per process.
- Nothing ran against a real workload identity platform.
