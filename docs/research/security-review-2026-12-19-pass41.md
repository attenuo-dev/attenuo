# Security review, pass 41

- Date: 2026-12-18 to 2026-12-19
- Pull requests: [#573](https://github.com/attenuo-dev/attenuo/pull/573) to [#578](https://github.com/attenuo-dev/attenuo/pull/578), [#591](https://github.com/attenuo-dev/attenuo/pull/591) to [#603](https://github.com/attenuo-dev/attenuo/pull/603)
- Related: [threat model](../spec/threat-model.md), [upgrading](../guides/upgrading.md), [release 0.6.0](../release/0.6.0.md)

## Scope and method

The whole repository at 0.5.0, not one branch. One part read the code. The other ran about 700 checks in 25 areas against a server on loopback, with mock identity providers, a hostile MCP upstream, a TLS listener with client certificates and a two-node Postgres cluster. All 28 fuzz targets ran for ten minutes each, about 460 million executions, with no crash, hang or memory growth in the server. No Critical and no High finding. The fixes are in 0.6.0.

#592 to #603 were each read by someone who did not build them, and those that change the server were tested against a running build. A finding on a fix's own branch was fixed there and has no number.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 | 0 |
| Medium | 4 | 3 | 1 | 0 | 0 |
| Low | 14 | 8 | 2 | 4 | 0 |
| Info | 8 | 4 | 1 | 3 | 0 |
| **Total** | **26** | **15** | **4** | **7** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-459 | Medium | proxy, output labelling | What an untrusted upstream sends to the client on its own was relayed and did not taint the run | Fixed in #592 and #593: recorded, labelled and bounded; `sampling/*` and `elicitation/*` are refused unless the upstream's entry allows them |
| SR-460 | Medium | proxy, output labelling | A message the proxy could not classify, such as one with member names in another letter case, was relayed with no record and no label | Fixed in #592: only well-formed messages are relayed |
| SR-461 | Medium | policy input | Users with the same `sub` at two trusted issuers are one Cedar `User` | Fixed in part in #573 and #576: the lint warns and the guides show the check on the issuer; the issuer is not part of the id |
| SR-462 | Medium | repository settings | Secret scanning, push protection, dependency alerts, tag protection and a required CI check were off | Fixed in the settings |
| SR-463 | Low | `POST /token` | A first token could be asked to live as long as the ID token | Fixed in #594: `[issuer] max_ttl_seconds` |
| SR-464 | Low | console sign-in | A role mapped on `email` was given when the provider had not verified the address | Fixed in #595 |
| SR-465 | Low | sign-in | Failed sign-ins were not logged or counted, and the limits were off | Fixed in #596 |
| SR-466 | Low | arguments | Control characters in an argument passed, so a rule on the plain text did not match | Fixed in #597 |
| SR-467 | Low | proxy, gateway route | Some client messages that are not well-formed JSON-RPC were forwarded after the lease check only | Fixed in #597 |
| SR-468 | Low | TypeScript SDK | 14 known advisories in development tools; the published package has no runtime dependency | Fixed in #578 |
| SR-469 | Low | `POST /token/renew` | A renewal needs only the token, so a copied token that is not bound to a key works until its `exp` | Accepted: documented in #574; bind tokens to a key |
| SR-470 | Low | proxy | `notifications/*` from a client are forwarded after the lease check, with no policy decision | Accepted: documented in #574 |
| SR-471 | Low | proxy | A decision reads a call's name and arguments, not its other members | Accepted: documented in #574 |
| SR-472 | Low | policy input | An undeclared number is rounded to four decimals, and a large whole number written as a float was a string to a policy | Fixed in part: whole numbers in #577; the rounding is documented |
| SR-473 | Low | client secrets | Secrets are stored as plain SHA-256, and the published example secrets were accepted on a public listener | Fixed in part in #575 and #591: example secrets are refused; the docs ask for random secrets |
| SR-474 | Low | dependencies | Two crates are unmaintained; neither has a known vulnerability | Accepted: one reads only the operator's own policy tests, the other comes with Cedar |
| SR-475 | Low | logs | An upstream, or a caller with no credential, could set the pace of warning lines | Fixed in #599 and #602 |
| SR-476 | Low | proxy | An upstream not allowed to ask the user for input could do so inside an error answer | Fixed in #602 |
| SR-477 | Info | signed tokens | A `crit` header that names an unknown extension was accepted | Fixed in #598 |
| SR-478 | Info | AuthZEN | Members that name the server and the tool were not compared with each other | Fixed in #598 and #600 |
| SR-479 | Info | ID token intake | A `sub` could hold control characters or be very long | Fixed in #598 |
| SR-480 | Info | ID-JAG intake | The grant's own scope narrows nothing unless `[idps.id_jag_ceiling]` is set | Accepted: documented |
| SR-481 | Info | SDKs | `verify_token` checks the issuer and audience only when the caller passes them | Accepted: documented in #598 |
| SR-482 | Info | audit log | Entries after the last signed checkpoint are not covered by a signature | Fixed in part in #603: `audit verify` warns about a wide stretch between checkpoints; the limit is in the threat model |
| SR-483 | Info | output labelling | Tool descriptions and server instructions do not taint a run | Accepted: documented in the design |
| SR-484 | Info | fuzzing | Three of the 28 fuzz targets stopped on faults in their own checks | Fixed in #601, with a weekly fuzz run |

## Held

These attacks did not work: forging or widening a token, moving from one user's run into another, getting a tool call past a policy decision, changing the signed part of the audit log unseen, entering the console without a valid sign-in, using a revoked client certificate.

## Not covered

- Not every line was read. The request path was read closely, the rest by module.
- Tenancy was tested on SQLite only, on a local build with the project's test switch. Tenancy on Postgres, takeovers with tenants and tenant import were not attacked. Customer-held keys are not used by a running server, so there was nothing to attack.
- The identity providers and the upstream were mocks. Nothing ran against a real provider, Vault, SPIRE, S3 or Kubernetes.
- Ten minutes per fuzz target finds shallow faults only. There was no load test.
