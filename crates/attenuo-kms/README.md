# attenuo-kms

Key wrapping for attenuo's customer-held encryption keys.

- **`KeyWrapper`**: wraps, unwraps and rewraps a 32-byte key under a key encryption key (KEK), bound to the key's tenant, id and purpose. Every failure is a `WrapError` of one of three classes: the key service could not be used, attenuo's own credential was refused, or this tenant's key was refused. Only the last withdraws keys.
- **`FileWrapper`**: the `file` backend. The KEK is 32 random bytes in base64 in a file only the server's account can read. The file is read again every `cache_seconds`; a file that is gone or holds another key is a key-class error.
- **`KeyCache`**: unwrapped keys per tenant, kept for `cache_seconds`, kept through an outage for at most `max_unavailable_seconds`, dropped at once on a key-class error, measured on a clock that counts while the host is suspended and checked against the wall clock.

Nothing in attenuo uses this crate yet, and `[encryption]` is still refused at start.

## In the workspace

It depends on `attenuo-core` only (canonical JSON and tenant names). The server and the CLI will depend on it. The workspace layout and the dependency rules between crates are in [ADR-0004](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0004-rust-workspace-layout.md); the design is [ADR-0040](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0040-customer-held-encryption-keys.md).

The API is not stable before 1.0; see [API compatibility](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/api-compatibility.md).
