# Security review, pass 36

- Date: 2026-12-12
- Pull requests: [#547](https://github.com/attenuo-dev/attenuo/pull/547)
- Related: [integrating MCP clients](../guides/integrating-mcp-clients.md), [HTTP API](../reference/http-api.md), [server design](../design/server.md)

## Scope and method

The MCP proxy's session bindings, what an upstream can make a client read, and how `attenuo connect` ends and starts sessions. Seven independent readings. Each of the first six found something. The seventh read the final commit.

The reports of these readings were not kept. This note was put together on 2026-12-22 from the pull requests, their commits and the design documents. A finding has a number here only when one of those names it. Where they give no severity, the table says "not recorded". The readings may have found more than is listed.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 | 0 |
| Low | 1 | 1 | 0 | 0 | 0 |
| Info | 0 | 0 | 0 | 0 | 0 |
| Not recorded | 7 | 7 | 0 | 0 | 0 |
| **Total** | **8** | **8** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-408 | Not recorded | proxy, session bindings | An upstream's unusable answers to `initialize` could use up a principal's session bindings | Fixed |
| SR-409 | Not recorded | proxy, session bindings | After a binding was forgotten, another principal could reuse its session id | Fixed: a binding is kept per upstream and ends only for its owner |
| SR-410 | Not recorded | proxy and clients | The proxy and a client could read one `Content-Type` as different media types | Fixed: one exact test of the media type everywhere |
| SR-411 | Not recorded | proxy and clients | The proxy and a client cut an event stream at different places when a line ended in a bare CR | Fixed: one shared framing, and every event is written again from the fields the proxy read |
| SR-412 | Not recorded | clients | A second leading byte order mark was handled differently by the proxy and a client | Fixed: exactly one is dropped |
| SR-413 | Not recorded | proxy | Two relay paths passed on event stream bytes that had not been read | Fixed: every path goes through one function |
| SR-414 | Not recorded | proxy | A `202` answer with a body of another media type was relayed while a call was pending | Fixed: it fails closed |
| SR-415 | Low | proxy | The last reading's one finding, on the final commit. The pull request does not describe it | Fixed as the reading proposed |

## Checks

Each new guard was broken by hand. All mutations were failed by a test, but for the ones the pull request names as not pinned. Tests ran for the core, proxy, CLI and server crates and both SDKs.

## Limits that stay

- The limit on bindings counts them at the proxy, not the sessions open at an upstream that refuses `DELETE`.
- A revoke by session can match one id at two upstreams. The preview shows it.
