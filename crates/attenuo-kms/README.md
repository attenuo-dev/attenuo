# attenuo-kms

Key wrapping for attenuo's customer-held encryption keys.

- **`KeyWrapper`**: wraps, unwraps and rewraps a 32-byte key under a key encryption key (KEK), bound to the key's tenant, id and purpose. Every failure is a `WrapError` of one of three classes: the key service could not be used, attenuo's own credential was refused, or this tenant's key was refused. Only the last withdraws keys.
- **`FileWrapper`**: the `file` backend. The KEK is 32 random bytes in base64 in a file owned by the server's account with no access for anyone else (mode `0600` or `0400`), or owned by root with read for its group only (`0640` or `0440`). The file is read at every call; a file that is gone or holds another key is a key-class error. Replace the key file atomically (write a new file, then rename it over the old one): a file rewritten in place can be read half written, and a read that is refused twice in a row withdraws keys. It is refused on a system without Unix owners and modes.
- **`KeyCache`**: unwrapped keys per tenant, kept for `cache_seconds`, kept through an outage for at most `max_unavailable_seconds`, dropped at once on a key-class error, at most `max_cached_keys` per tenant, measured on a clock that counts while the host is suspended and checked against the wall clock. It hands out a `KeyHandle`; a caller that keeps one, or a key object built from it, across requests uses the key through `KeyCache::with_key`, which runs only while the handle is current, or checks `KeyCache::is_current` before each use, since the bounds hold only for what the cache gives out. `KeyHandle::expose` is for immediate use in the same request. After a rewrap, `KeyCache::adopt` tells the cache the new wrapped key of a key it holds.
  Requests that find the same key due share one call. After a failure that is not about the key, the key service is left alone for 5 seconds (`RETRY_PAUSE`) for that tenant, then one call is let through; until then a kept key is used within its bound, and a key that is not kept fails at once.
- **`vault::VaultWrapper`**: the `vault` backend. The KEK is a Transit key of type `aes256-gcm96` in HashiCorp Vault 1.13 or later and never leaves it. The wrapped key is bound to its context through Transit's `associated_data`. A refusal withdraws keys only when Vault says so about the key: after a `403`, `auth/token/lookup-self` and the words of the refusal tell a dead token from a refused key. `VaultWrapper::check` is the check for a program's start. The token's policy needs `read` on `keys/<key>` and `update` on `encrypt/<key>` and `decrypt/<key>` under the mount, and `auth/token/lookup-self` (in Vault's `default` policy); do not give it `create` on `encrypt/<key>`, which lets a wrap make a missing key.
- **`vault::VaultClient`**: the HTTP client for Transit that the wrapper and the server's external signer share: no redirects, no plain `http` off loopback, a deadline for each call.
- **`process::mark_not_dumpable`**: on Linux, keeps the process out of core dumps; the program calls it once at start.

The server's external signer (`[issuer.vault]`) uses the Vault client. The server's key ring is built on the wrappers and the cache, but no running server makes one: `[encryption]` is still refused at start.

`scripts/live-vault-smoke.sh` runs the `vault` backend against a real Vault through the example `vault_wrap`.

## In the workspace

Of the workspace's crates it depends on `attenuo-core` only (canonical JSON and tenant names). The server depends on it, and the CLI will. The workspace layout and the dependency rules between crates are in [ADR-0004](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0004-rust-workspace-layout.md); the design is [ADR-0040](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0040-customer-held-encryption-keys.md).

The API is not stable before 1.0; see [API compatibility](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/api-compatibility.md).
