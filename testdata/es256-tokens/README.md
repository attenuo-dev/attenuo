# Tokens signed with Ed25519 and P-256

Test tokens for every verifier of attenuo's delegation and approval tokens: the Rust verifier, the CLI, the Python SDK and the TypeScript SDK read the same files and must give the same verdicts ([ADR-0047](../../docs/decisions/0047-tokens-signed-with-es256.md)).

## `tokens.json`

`now` is the time to verify at, in seconds since the epoch; `issuer` and `audience` are those of every token; `jwks` holds the JWK Sets by name. Each of `cases` has:

| Member | Meaning |
| --- | --- |
| `name` | What the token is |
| `kind` | `delegation` or `approval`: which check it is for |
| `jwks` | The name of the JWK Set to verify it with |
| `token` | The parts of the token; join them with dots |
| `refused` | `null` for a token to accept, else what is wrong: `key` (no key to check it with), `alg` (the algorithm is not the key's), `signature` (it does not verify) or `form` (not three parts, or a part is not in strict base64url) |

The keys were made when the file was written and thrown away. No private key is in it.

To write it again after a change of the cases, run this in the repository and commit the file. Every token in it is then new:

```sh
cargo test -p attenuo-token --lib write_token_vectors -- --ignored
```

The cases are in `crates/attenuo-token/src/token_vectors.rs`.

## `wycheproof/`

`ecdsa_secp256r1_sha256_p1363_test.json` is a copy, unchanged, of `testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json` of [Project Wycheproof](https://github.com/C2SP/wycheproof), fetched on 2026-12-23. It is under the Apache License 2.0, in `wycheproof/LICENSE`. attenuo refuses some signatures that it calls valid: those whose `S` is the higher of the two.
