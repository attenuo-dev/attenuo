# attenuo-encryption

What a server and an offline command of attenuo have in common about customer-held encryption keys, before there is a store or a key ring.

- **`EncryptionSection`**: the `[encryption]` section of the config, with its checks and bounds.
- **`build_wrapper`**: the key encryption key (KEK) that the section names, opened now, for a command (Vault itself is not asked yet). `OpeningWrapper` opens it at its first use, for a server that starts while its key service is away.
- **`key_check`** and **`KekCheck`**: the check of a stored key with the KEK. An import holds each key row to it, and `attenuo audit verify --open` unwraps an auditor's keys with it.

There is one reader of the section and one way from it to a key, so no command reads a section in another way than a server does.

No server starts with `[encryption]` yet: `EncryptionSection::refuse_at_start` refuses it.

## In the workspace

Of the workspace's crates it depends on `attenuo-core`, `attenuo-audit` and `attenuo-kms`, and not on the server: the key ring, the sealers and the rules of a start stay in `attenuo-server`. The server and the CLI depend on it. The workspace layout and the dependency rules between crates are in [ADR-0004](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0004-rust-workspace-layout.md); the design is [ADR-0040](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0040-customer-held-encryption-keys.md).

The API is not stable before 1.0; see [API compatibility](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/api-compatibility.md).
