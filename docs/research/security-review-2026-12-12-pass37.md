# Security review, pass 37

- Date: 2026-12-12
- Pull requests: [#549](https://github.com/attenuo-dev/attenuo/pull/549), [#550](https://github.com/attenuo-dev/attenuo/pull/550)
- Related: [server design](../design/server.md), [threat model](../spec/threat-model.md), [HTTP API](../reference/http-api.md)

## Scope and method

Which upstream answers the MCP proxy passes to a client, and which request each one is recorded under. The first pull request had one independent reading, which found no new defect. The second had six. The last of them found no blocking defect.

The reports of these readings were not kept. This note was put together on 2026-12-22 from the pull requests, their commits and the design documents. A finding has a number here only when one of those names it. Where they give no severity, the table says "not recorded". The readings may have found more than is listed.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 0 | 0 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 2 | 2 | 0 | 0 | 0 |
| **Total** | **2** | **2** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-416 | Not recorded | proxy, output labelling | Whether an answer was recorded, labelled and list-filtered was decided once, when its headers arrived. A body that was still open could carry the answer to a later request without those | Fixed in #549: each message is checked when it is read |
| SR-417 | Not recorded | proxy, output labelling | The proxy relayed responses it could not tie to a request, or a second answer to one id, so one could reach a client without its record and label | Fixed in #550: a response is relayed only when it answers a request the proxy awaits, and is recorded as that request |

Both rows are the defects the pull requests set out to fix. What the six readings of #550 found on its branch was not recorded as separate findings. Its commits show what changed between them:

- An id is awaited once per upstream session and run, and per `POST` when there is no session.
- A request in flight is never dropped to make room. Past a bound the new request is refused.
- Each upstream and each agent has its own share of the awaited requests.
- An id that the proxy answered itself, or whose answer it withheld, stays spent for the keep time.
- An awaited call keeps no request arguments, only what its result record needs.

## Checks

Each behavioural test failed on the code before its fix. Every mutation in the hand tables was failed by a test. The `proxy_jsonrpc` fuzz target models the rules and ran five minutes with no stop.

## Limits that stay

The [server design](../design/server.md) and the [threat model](../spec/threat-model.md) state them: awaited requests are held in memory, the bounds are per run and per upstream, and answers to methods the proxy does not label are relayed unlabelled.
