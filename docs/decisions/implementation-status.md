# Implementation status of the proposed ADRs

Some ADRs are built, in full or in part, while their status still says `proposed`. This page says, for each ADR that is `proposed`, how much of it the code does. It changes no status: the maintainer accepts an ADR by editing its front matter ([process](README.md#process)).

State of `main` on 2026-12-22, just after 0.6.0; the row of ADR-0039 is of 2026-12-25. The answers come from reading the code, the tests and the [changelog](https://github.com/attenuo-dev/attenuo/blob/main/CHANGELOG.md) against each ADR's decision and its amendments. No test was run for this page. "Since" is the first version whose changelog section lists the work.

| Group | ADRs | Count |
| --- | --- | --- |
| [Built, with a condition the ADR sets for itself](#built-with-a-condition-the-adr-sets-for-itself) | 0034, 0035, 0036 | 3 |
| [Built as an experimental feature](#built-as-an-experimental-feature) | 0042, 0045 | 2 |
| [Partly built](#partly-built) | 0037, 0039, 0040, 0046 | 4 |
| [Not built](#not-built) | 0041, 0043, 0044 | 3 |

The 20 ADRs that were built in full (0013, 0014, 0016 to 0033) were accepted on 2026-12-22 and are no longer listed. [ADR-0047](0047-tokens-signed-with-es256.md) was accepted on 2026-12-24 with only its first step built: the Rust verifier, the CLI and both SDKs accept ES256 tokens by a P-256 key they trust, and no server signs with one. The [KMS plan](../design/kms-signer-plan.md) says what follows (PR 13). [ADR-0048](0048-post-quantum-cryptography.md) was accepted on the same day with only its first step built, and in no release yet: TLS connections prefer a post-quantum key exchange. No signature attenuo makes or accepts is post-quantum. [ADR-0049](0049-loopback-hosts-without-a-proxy.md) was accepted on 2026-12-26 and is built, in no release yet: the CLI and the Python SDK, and of the server the key fetches, the sign-in to the console, the audit sink, the webhooks, the traces, the cloud key services and the upstreams without a credential reach a loopback host without a proxy, as upstreams with a credential, Vault and token brokers did before. [ADR-0050](0050-console-sign-in-without-a-stored-start.md) was accepted on the same day and is built, in no release yet: a sign-in in progress is kept in the browser's login cookie, and the server asks the identity provider for callbacks in turns, with places kept for browsers that signed in before, as the [guide](../guides/admin-console.md#sessions) says.

## Built, with a condition the ADR sets for itself

The code is complete, but each of these ADRs says that facts written from memory should be checked before it is accepted. There is no record in this repository that the checks were done.

| ADR | Subject | Since | What the ADR asks for first |
| --- | --- | --- | --- |
| [0034](0034-https-spiffe-bundle-endpoint.md) | The `https_spiffe` bundle endpoint | 0.3.0 | Check its SPIFFE and SPIRE facts against the published specifications. It has not run against a live SPIRE server. |
| [0035](0035-external-signer.md) | External signer, Vault Transit | 0.3.0 | Check its Vault API facts against the Vault documentation, or run `scripts/live-vault-smoke.sh` against a real Vault. The tests use a fake Vault. The amendment (sign after commit) is accepted already and is built. |
| [0036](0036-audit-export-to-siem.md) | Audit records to a SIEM | 0.3.0; blinded hashes 0.4.0 | Check its Splunk, Sentinel and Elastic facts against the vendors' documents. The tests use a fake collector. |

## Built as an experimental feature

| ADR | Subject | Since | What is left |
| --- | --- | --- | --- |
| [0042](0042-workload-authorization-grant-intake.md) | Workload Authorization Grant intake | 0.5.0 | The first version is complete for a server with one tenant. It is pinned to one draft revision and warns at start that it may change. `[[wag_issuers]]` per tenant waits for ADR-0039. It has not run against a real workload identity platform. |
| [0045](0045-saml-and-scim-for-console-operators.md) | SAML and SCIM for console operators | not in a release yet | A server with [`[admin_ui.scim]`](../reference/config.md#adminuiscim) lets the console's identity provider create, block and delete accounts, and sign people out when they leave a group. The [bridge guide](../guides/console-saml-bridge.md) for SAML is written, with a test script. So is the [guide for the endpoint](../guides/console-scim.md), with setup pages. It ran against one real identity provider, authentik 2026.11.1, with a [test script](https://github.com/attenuo-dev/attenuo/blob/main/scripts/live-authentik-scim-smoke.sh). The pages for Okta and Entra ID were tried with no real account. The section warns at start that it may change, and it does not run beside `[encryption]`. A test with a commercial provider is left ([plan](../design/saml-scim-plan.md)). |

## Partly built

| ADR | Subject | What works | What is left |
| --- | --- | --- | --- |
| [0037](0037-postgres-and-high-availability.md) | Postgres and high availability | `[store] backend = "postgres"` with one leader and hot standbys, since 0.3.0, marked experimental. | The fork acknowledgement (`audit.fork_ack`, step 4 of the rollback recovery) and part of the fault suite ([plan](../design/postgres-ha-plan.md)). The error code `store_conflict` does not exist: the retry it follows does. It has not run on a managed Postgres. |
| [0039](0039-multi-tenancy-and-console-sso.md) | Multi-tenancy and console SSO | Console sign-in through OIDC, since 0.3.0, marked experimental. Multi-tenancy, experimental, on main and not in a release yet: `attenuo store enable-tenancy`, a server with `[tenancy] enabled = true`, and `attenuo tenant import` ([guide](../guides/turning-tenancy-on.md)). | The places where the build differs from the ADR are in its [amendment of 2026-12-25](0039-multi-tenancy-and-console-sso.md#amendment-2026-12-25-as-built-at-the-step-that-turns-tenancy-on). The [plan](../design/multi-tenancy-plan.md) and its [part on enabling and importing](../design/tenancy-enable-and-import.md) say what is not built. For console sign-in, `client_key_path` is refused as not supported yet. |
| [0040](0040-customer-held-encryption-keys.md) | Customer-held encryption keys | Nothing an operator can use. | The server refuses a config with an `[encryption]` section, so it seals no stored data. Groundwork is merged; the [plan](../design/byok-plan.md) says which steps. The [guide](../guides/encrypting-stored-data.md) is written ahead of it. |
| [0046](0046-per-user-upstream-credentials.md) | Per-user upstream credentials | The first step, experimental and not in a release yet: a token exchanged at a broker the company runs, for each user ([guide](../guides/per-user-credentials.md)). Run with a local Keycloak. A tenant's file can have it too, with tenancy on. | The second step, a sign-in the user does once. Only its table is there, and nothing uses it. The [plan](../design/per-user-credentials-plan.md) says which steps are done. |

## Not built

| ADR | Subject | State |
| --- | --- | --- |
| [0041](0041-cloud-kms-and-hsm-signers.md) | Cloud KMS and HSM signers | Two sections on main, in no release yet, both with direct signing only and not with tenancy. `[issuer.gcp_kms]` signs with a key in Google Cloud KMS; it never ran against Google. `[issuer.pkcs11]`, a key in an HSM, is built behind the feature `pkcs11`; it has been run with SoftHSM only. Delegated token keys are built for the `default` tenant, and no setting turns them on. There is no `[issuer.aws_kms]` section. The [plan](../design/kms-signer-plan.md) says which steps are merged. The ADR asks for a probe and a measurement before it is accepted. |
| [0043](0043-removing-a-tenants-data.md) | Removing a tenant's data | Design only. The owner's answers were recorded on 2026-12-22. It waited for tenancy to be on, which main has now as experimental. The [plan](../design/tenant-removal-plan.md) has the steps. |
| [0044](0044-usage-counts-per-tenant.md) | Usage counts per tenant | Design only. The owner's answers were recorded on 2026-12-22. It waits until a hosted version or a user needs the counts. The [plan](../design/usage-counts-plan.md) has the steps. |

## Keeping this page

When a proposed ADR is accepted, delete its row and lower the count. If its text is out of date by then, say so in its More Information. A pull request changes a row when it changes what an operator can use: a setting the server now accepts, or a feature it no longer refuses. Steps that change neither are recorded in the plan only.
