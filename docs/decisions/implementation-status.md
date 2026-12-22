# Implementation status of the proposed ADRs

Many ADRs were built while their status still said `proposed`. This page says, for each ADR that is `proposed`, how much of it the code does. It changes no status: the maintainer accepts an ADR by editing its front matter ([process](README.md#process)).

State of `main` on 2026-12-22, just after 0.6.0. The answers come from reading the code, the tests and the [changelog](https://github.com/attenuo-dev/attenuo/blob/main/CHANGELOG.md) against each ADR's decision and its amendments. No test was run for this page. "Since" is the first version whose changelog section lists the work.

| Group | ADRs | Count |
| --- | --- | --- |
| [Built](#built) | 0013, 0014, 0016 to 0033 | 20 |
| [Built, with a condition the ADR sets for itself](#built-with-a-condition-the-adr-sets-for-itself) | 0034, 0035, 0036 | 3 |
| [Built as an experimental feature](#built-as-an-experimental-feature) | 0042 | 1 |
| [Partly built](#partly-built) | 0037, 0039, 0040 | 3 |
| [Not built](#not-built) | 0041, 0043 to 0045 | 4 |

## Built

Everything the decision asks for is in the code. The last column names text that later work made out of date, or that differs from the code. Once an ADR is accepted, only its `status`, `date` and More Information may change, so a correction goes there.

| ADR | Subject | Since | Text that is out of date or differs |
| --- | --- | --- | --- |
| [0013](0013-admin-api-listener.md) | Admin API listener | 0.1.0 | The CLI option for a separate admin URL, listed as later, exists too (`--admin-server`). |
| [0014](0014-request-limits.md) | Request limits | 0.1.0; limits on failed sign-ins 0.6.0 | The two limits on failed sign-ins are on by default, as the ADR's last update says. The title still says rate limits are off by default. |
| [0016](0016-admin-operators.md) | Admin operators | 0.1.0 | "No OIDC login for operators" is out of date: ADR-0039 added console sign-in. |
| [0017](0017-private-key-jwt.md) | `private_key_jwt` | 0.1.0; `jwks_url` 0.2.0 | The first text has no `jwks_uri` and needs a restart to change keys. The ADR's own updates replace both. |
| [0018](0018-native-tls-listener.md) | Native TLS listener | 0.3.0 | The console listener can serve TLS now. The admin and metrics listeners are still plain HTTP. |
| [0019](0019-self-signed-tls-client-auth.md) | Self-signed TLS client certificates | 0.3.0 | The ADR says no authorization server metadata is published. ADR-0031 added it. |
| [0020](0020-pki-tls-client-auth.md) | TLS client certificates from a CA | 0.3.0 | `token_unauthenticated_requests_per_minute` is described as off by default. It is 1200 since 0.6.0. |
| [0021](0021-forwarded-client-certificates.md) | Forwarded client certificates | 0.3.0 | The forwarding listener serves more routes than the ADR lists: OAuth metadata, `/leaderz` and the tenant routes. |
| [0022](0022-certificate-bound-tokens.md) | Certificate-bound access tokens | 0.3.0 | The lines on approval tokens and on ID-JAG are replaced by ADR-0027 and ADR-0025, as the ADR says. |
| [0023](0023-server-certificate-reload.md) | Server certificate reload | 0.3.0 | A reload whose audit record cannot be written answers `500`, as the ADR says, but `503` when the store or the signer is unavailable. The route also reloads `[admin_ui.tls]`. |
| [0024](0024-client-certificate-crls.md) | CRL files for client certificates | 0.3.0 | None. The amendment of 2026-11-29 is built. |
| [0025](0025-id-jag-certificate-binding.md) | ID-JAG bound to a client certificate | 0.3.0 | None. |
| [0026](0026-x5c-in-client-jwks.md) | `x5c` in a client's JWK Set | 0.3.0 | The budget of two lookups per request is shared with the SPIFFE bundles of ADR-0028. |
| [0027](0027-approval-holder-binding.md) | Approval bound to its holder | 0.3.0 | "Refusing the twin", listed as not done, is ADR-0033. |
| [0028](0028-spiffe-x509-bundles.md) | SPIFFE X.509 bundles | 0.3.0 | `https_spiffe`, listed as not done, is ADR-0034. |
| [0029](0029-declined-approvals.md) | Declined approvals | 0.3.0 | None. |
| [0030](0030-upstream-credentials.md) | Upstream credentials | 0.3.0 | None. |
| [0031](0031-mcp-oauth-discovery.md) | MCP OAuth discovery | 0.3.0 | With a `[[wag_issuers]]` entry the metadata also lists the grant of ADR-0042. |
| [0032](0032-resource-indicators.md) | Resource indicators | 0.3.0 | None. |
| [0033](0033-refusing-twin-approvals.md) | Refusing twin approvals | 0.3.0 | None. |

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

## Partly built

| ADR | Subject | What works | What is left |
| --- | --- | --- | --- |
| [0037](0037-postgres-and-high-availability.md) | Postgres and high availability | `[store] backend = "postgres"` with one leader and hot standbys, since 0.3.0, marked experimental. | The fork acknowledgement (`audit.fork_ack`, step 4 of the rollback recovery) and part of the fault suite ([plan](../design/postgres-ha-plan.md)). The error code `store_conflict` does not exist: the retry it follows does. It has not run on a managed Postgres. |
| [0039](0039-multi-tenancy-and-console-sso.md) | Multi-tenancy and console SSO | Console sign-in through OIDC, since 0.3.0, marked experimental. | Tenancy cannot be turned on: the server refuses `[tenancy] enabled = true`. So no running server can have tenants, and `attenuo tenant import` is refused too. The [plan](../design/multi-tenancy-plan.md) and its [part on enabling and importing](../design/tenancy-enable-and-import.md) say which steps are merged. For console sign-in, `client_key_path` is refused as not supported yet. |
| [0040](0040-customer-held-encryption-keys.md) | Customer-held encryption keys | Nothing an operator can use. | The server refuses a config with an `[encryption]` section, so it seals no stored data. Groundwork is merged; the [plan](../design/byok-plan.md) says which steps. |

## Not built

| ADR | Subject | State |
| --- | --- | --- |
| [0041](0041-cloud-kms-and-hsm-signers.md) | Cloud KMS and HSM signers | An operator cannot use a cloud KMS or an HSM: there is no `[issuer.aws_kms]` or `[issuer.gcp_kms]` section. The [plan](../design/kms-signer-plan.md) says which steps are merged. The ADR asks for a probe and a measurement before it is accepted. |
| [0043](0043-removing-a-tenants-data.md) | Removing a tenant's data | Design only. It waits for the owner decisions in the ADR. The [plan](../design/tenant-removal-plan.md) has the steps. |
| [0044](0044-usage-counts-per-tenant.md) | Usage counts per tenant | Design only. The ADR recommends building nothing until tenancy is on and someone needs the counts. The [plan](../design/usage-counts-plan.md) has the steps. |
| [0045](0045-saml-and-scim-for-console-operators.md) | SAML and SCIM for console operators | Design only. It waits for the owner decisions in the ADR. The [plan](../design/saml-scim-plan.md) has the steps. |

## Keeping this page

When a proposed ADR is accepted, delete its row and lower the count. A pull request changes a row when it changes what an operator can use: a setting the server now accepts, or a feature it no longer refuses. Steps that change neither are recorded in the plan only.
