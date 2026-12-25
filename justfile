# Task runner. `just` lists targets; each one is a thin wrapper over cargo or scripts/.
# Install: https://github.com/casey/just

default:
    @just --list

# fmt + clippy + test + demo (what to run before pushing)
dev:
    scripts/dev.sh

fmt:
    cargo fmt --all -- --check

# apply formatting
fmt-fix:
    cargo fmt --all

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo test --workspace

# the store conformance suite with the Postgres cases required, and the Postgres store's own
# tests and unit tests; needs ATTENUO_TEST_POSTGRES_URL (no password in it; PGPASSWORD gives
# one), a database the tests may use. ATTENUO_TEST_POSTGRES_THROWAWAY=1 also runs the role
# script test, which changes the cluster's attenuo_* roles: only on a cluster made for tests
test-postgres:
    ATTENUO_REQUIRE_POSTGRES=1 cargo test -p attenuo-audit --features postgres --test conformance --locked
    ATTENUO_REQUIRE_POSTGRES=1 cargo test -p attenuo-audit --features postgres --test postgres --locked
    cargo test -p attenuo-audit --features postgres --lib --locked

# `[issuer.pkcs11]` with its feature on: the unit tests, and the server against SoftHSM (Debian
# and Ubuntu: apt-get install softhsm2 opensc); then what a default build has of it
test-pkcs11:
    ATTENUO_REQUIRE_SOFTHSM=1 cargo test -p attenuo-server --features pkcs11,postgres --lib external_signer --locked
    ATTENUO_REQUIRE_SOFTHSM=1 cargo test -p attenuo-server --features pkcs11,postgres --test pkcs11_signer --locked
    scripts/check-pkcs11-build.sh

# the fault suite's tests that need a real streaming standby (docs/design/postgres-fault-suite.md):
# makes a throwaway primary and standby in DIR, runs them, and removes DIR
test-postgres-standby dir="/tmp/attenuo-pg-test-cluster":
    scripts/pg-test-cluster.sh up {{dir}} >/dev/null
    . {{dir}}/env && cargo test -p attenuo-audit --features postgres --test postgres_standby --locked; status=$?; scripts/pg-test-cluster.sh down {{dir}}; exit $status

# the GitHub MCP leak demo, the multi-hop delegation demo, the spend limit demo and the IdP exchange demo, end to end
demo:
    bash examples/github-leak-demo/run.sh
    bash examples/multi-hop-demo/run.sh
    bash examples/spend-limit-demo/run.sh
    bash examples/idp-exchange-demo/run.sh

# the latest published release against this checkout: its database, its Python and TypeScript SDKs
upgrade:
    bash scripts/upgrade-smoke.sh
    bash scripts/old-sdk-smoke.sh python
    bash scripts/old-sdk-smoke.sh typescript

# run docs/guides/getting-started.md as written and check its outputs
guide:
    bash scripts/check-getting-started.sh

# run the walkthrough's server, curl and CLI commands as written and check their outputs
walkthrough:
    bash scripts/check-doc-commands.sh docs/guides/walkthrough.md

# compile and type-check the SDK READMEs' Python and TypeScript snippets
snippets:
    bash scripts/dev.sh snippets

# the Cedar policy tests (the three demos' and config/policies/), offline
policy:
    cargo run -q -p attenuo-cli -- policy test examples/github-leak-demo/policy_test.yaml examples/multi-hop-demo/policy_test.yaml examples/spend-limit-demo/policy_test.yaml
    cargo run -q -p attenuo-cli -- policy test --fail-on-unexercised config/policies/*_test.yaml

# rustdoc with warnings as errors
docs:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# relative links in Markdown
links:
    python3 scripts/check-links.py

# nothing private, stale or machine-specific in the tracked tree
hygiene:
    python3 scripts/check-public-hygiene.py

# the fuzz targets compile on stable against fuzz/Cargo.lock (no fuzzing; see fuzz/README.md)
fuzz-check:
    RUSTFLAGS="--cfg fuzzing -D warnings" cargo check --manifest-path fuzz/Cargo.toml --bins --examples --locked

# the Lean proof of the covering rule: build, no sorry, standard axioms only; then the model
# against the Rust code on generated cases (proofs/lean/README.md)
lean:
    bash scripts/check-lean.sh
    bash scripts/check-lean-differential.sh

# cargo-deny (cargo install cargo-deny)
deny:
    cargo deny check

# everything CI runs that can run locally
ci: fmt clippy test demo guide walkthrough snippets policy docs links hygiene deny fuzz-check lean

# print a random admin token
admin-token:
    scripts/gen-admin-token.sh
