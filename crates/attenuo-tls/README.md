# attenuo-tls

The TLS cryptography of attenuo's connections, in one place.

- **`provider(KeyExchange)`**: the `rustls` crypto provider of every listener, and with `outgoing_provider` below of every connection attenuo makes. It is `aws-lc-rs` with a list of key exchange groups of its own. `X25519MLKEM768` comes first: X25519 combined with ML-KEM-768 (FIPS 203), so traffic recorded today stays unreadable while either of the two holds. With `KeyExchange::PreferPostQuantum`, the default, a peer that does not know it gets P-384, X25519 or P-256, in the order of `rustls`. With `KeyExchange::RequirePostQuantum` such a peer is refused.
- **`set_outgoing(KeyExchange)`**: the key exchange of every connection the process makes itself, set once, before the first client. Without it, `PreferPostQuantum`.
- **`outgoing_provider()`**: the provider of those connections. It counts the key exchanges, and `outgoing_key_exchanges()` gives the counts by what the connection went to (`Peer`) and by group.
- **`http_client_builder(Peer)`** (feature `http`): a `reqwest` client builder that uses that provider. Every HTTP client of the workspace starts from it.
- **`key_exchange_label`**: a fixed name for the group of a connection, for metrics.

It accepts certificates with RSA, ECDSA (P-256 or P-384) and Ed25519 keys. Other types that `aws-lc-rs` knows, P-521 and ML-DSA, are refused, and so is a public key in a second encoding, such as a compressed curve point.

`reqwest` takes its provider from the process, so `http_client_builder` installs `outgoing_provider()` as the default of the process at its first call. A program that embeds attenuo and has installed a `rustls` provider of its own before that keeps it, and attenuo's HTTP clients then use the program's provider and its key exchange groups. They are not counted then, so the counts of 0 say nothing. In a program that has installed none, its own `reqwest` clients and `rustls` configurations made without a provider use this one from then on, without P-521 and ML-DSA certificates. After `set_outgoing(RequirePostQuantum)` they refuse older peers too, listeners among them.

## In the workspace

It depends on no other crate of the workspace. The server, the proxy, the CLI, `attenuo-kms`, `attenuo-bench` and, with its `postgres` feature, `attenuo-audit` depend on it. The workspace layout is in [ADR-0004](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0004-rust-workspace-layout.md); the design is [ADR-0048](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0048-post-quantum-cryptography.md).

The API is not stable before 1.0; see [API compatibility](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/api-compatibility.md).
