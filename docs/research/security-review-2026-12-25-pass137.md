# Security review, pass 137

- Date: 2026-12-25
- Pull requests: [#754](https://github.com/attenuo-dev/attenuo/pull/754) (merged as `ad4d038a`)
- Related: [ADR-0048](../decisions/0048-post-quantum-cryptography.md), [ADR-0018](../decisions/0018-native-tls-listener.md), [deploying](../guides/deploying.md), [upgrading](../guides/upgrading.md)

## Scope and method

Every TLS connection that attenuo accepts or makes prefers a post-quantum key exchange. The cryptography of TLS comes from `aws-lc-rs`, through the new crate `attenuo-tls`. No release has this change yet.

Two independent readings, by reading and with trial programs. The first found SR-2181 to SR-2189 and asked for changes. The second found SR-2190 to SR-2193 and asked for two changes of texts. What changed after it had no independent reading. The project's own review read the whole change, and each later merge of the main branch.

## Summary

| Severity | Found | Fixed | Fixed in part | Accepted | Open |
|---|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 | 0 |
| High | 1 | 1 | 0 | 0 | 0 |
| Medium | 3 | 3 | 0 | 0 | 0 |
| Low | 8 | 8 | 0 | 0 | 0 |
| Info | 1 | 1 | 0 | 0 | 0 |
| **Total** | **13** | **13** | **0** | **0** | **0** |

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| SR-2181 | High | key exchange | Connections to a peer without the hybrid group took X25519 where the version before takes P-384 | Fixed before the merge: the order is that of the library, and a test compares the two |
| SR-2182 | Medium | cluster | The digest that a takeover compares left `key_exchange` out | Fixed |
| SR-2183 | Medium | docs | Several sentences on groups, certificates and tests were not true | Fixed |
| SR-2184 | Low | certificates | More encodings of a public key, and more kinds of private keys, were taken than before | Fixed: a public key counts in one encoding only. The docs name the private keys |
| SR-2185 | Low | tests | The search for code that goes around the new crate missed common forms | Fixed |
| SR-2186 | Low | release | Three of the four release targets had not been built with the new library | Fixed by [#765](https://github.com/attenuo-dev/attenuo/pull/765): a CI job builds them without a tag |
| SR-2187 | Low | release | A build could link a copy of the library that is installed on the machine | Fixed: the builds turn that off |
| SR-2188 | Low | docs | The example config, some READMEs and the upgrade guide were behind | Fixed |
| SR-2189 | Info | docs | Small points, among them that the metric adds up the listeners | Fixed |
| SR-2190 | Medium | guide | The steps to require the hybrid group did not say that a takeover on Postgres has to be accepted | Fixed: both guides have the steps |
| SR-2191 | Low | docs | That RSA keys of 2041 to 2047 bits are refused now was not said | Fixed |
| SR-2192 | Low | tests | Two more forms passed that search | Fixed |
| SR-2193 | Low | docs, tests | The list of private keys that load now was not complete, and no test held it | Fixed |

## Earlier findings

None is closed by this change.

## Checks

16 changes made by hand each fail a test, one of them after its test was made stricter. CI ran the tests on the merged code. The macOS job was started by hand.
