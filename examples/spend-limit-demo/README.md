# Spend limit demo

> The payments server in this demo is fake. It moves no money, talks to no bank or card network, and makes up its order numbers. The demo config also sets `[dev] allow_root_mint = true`, so step 1 can mint alice's token without an identity provider. Real deployments leave that off.

An agent that can buy things needs limits that do not depend on the agent behaving. This demo gives a shopping agent a budget of 100.00 EUR for one run and lets it buy through attenuo's MCP proxy:

1. Small purchases inside the budget go through.
2. A purchase above 25.00 EUR is held until a person approves it. The demo approves one and declines another. Asking again for the declined one is refused without asking the person again.
3. Once the run has spent its 100.00 EUR, further purchases are refused, small or large.
4. Every step is in the audit log, and the demo checks the log's hash chain at the end.

No model and no paid API are involved. A short Python script plays the agent, and the `attenuo` CLI plays the person who approves.

Attenuo stops a call, limits it, holds it for a person, and records it. It does not undo or refund anything the upstream server has done. A purchase that went through stays done.

## Run it

```sh
examples/spend-limit-demo/run.sh
```

It needs a Rust toolchain, `curl` and `python3` (standard library only). The first run compiles the server and the CLI. Ports are picked at random, everything lives in a temp directory, and an exit trap stops both servers and removes the directory (`KEEP=1` keeps it for the logs). `ATTENUO_BIN_DIR=target/debug` uses binaries you already built. The script exits non-zero if any step comes out differently from the table below, so it also runs in CI. A real run is in [transcript.md](transcript.md).

The policy has its own tests, which need no server (`run.sh` runs them first):

```sh
cargo run -q -p attenuo-cli -- policy test examples/spend-limit-demo/policy_test.yaml
```

The fake server and the agent script have tests too, `pytest examples/spend-limit-demo`. With `ATTENUO_INTEGRATION=1` that also runs `run.sh`.

## What happens

Amounts are in cents, so 1200 is 12.00 EUR.

| Step | What the agent does | Result | What decides it |
| --- | --- | --- | --- |
| 1 | gets a token for the run | token with `payments:purchase {currency == "EUR"} [sum(amount) <= 10000]` | The operator's `[[root_grants]]` entry in `config.toml`. The budget is a `sum` run limit over the `amount` argument, signed into the token. `lease tree` shows `0/10000`. |
| 2 | buys for 1200, then for 800 | both go through | Under 25.00 EUR, so `permit_purchase` in `policy.cedar` allows them. Each is charged to the budget. |
| 3 | buys for 800 in USD | refused, `capability_denied` | The token only covers `currency` `EUR`. One budget counts one currency. |
| 4 | buys for 4000 | held, `APPROVAL REQUIRED` | `ask_above_25_eur`, a `forbid` with `@obligation("approval")`, holds any purchase above 2500. The person looks at the exact call (`approval show`) and grants it. The agent's identical retry then goes through, once. |
| 5 | buys for 3000, then again after the decline; `audit show` of the refusal | held; the person declines; the second ask is refused, `approval_declined` | `config.toml` sets `[approvals] decline_blocks_retry_seconds = 600`. For 10 minutes after a decline, the same purchase from the same agent is refused at once, with the declined approval's id and `blocked_until`, and no new approval is opened, so the person is not asked again ([ADR-0029](../../docs/decisions/0029-declined-approvals.md)). A purchase with other arguments would be held as usual. The refusal's audit record names the declined approval and the end of the block. A held, declined or refused purchase is not charged. |
| 6 | buys for 2500, then for 1500 | both go through | 2500 is not above the threshold. The run has now spent 10000 of 10000. |
| 7 | buys for 100, then for 3000; `audit show` of the 3000 refusal | both refused, `budget_exhausted` | The run limit is checked before the policy, so the 3000 purchase is refused without asking anyone. An approval lets one call past the policy, never past the budget. The refusal's audit record names the limit that refused it and what was asked: `refused by  hop 0 cap 0  sum amount: 10000 of 10000 used, the call asked for 3000`. |
| 8 | `audit tail`, `audit verify`, `audit show` | 22 records, chain OK | Every decision is recorded: allowed, refused and held calls, the approval requests, the grant and the decline. Each receipt is recorded as `label=untrusted`, the default for a tool's output; this policy does not read labels. The record of the approved purchase names the approval it used and the budget it drew on (`used_after: 6000`). |

At the end the script prints what the fake payments server received: five purchases, 10000 cents in all. Nothing that was refused or held reached it.

## How it works

- **The budget is in the token.** `config.toml` gives alice's `shopper` agent one capability, `payments:purchase`, with the constraint `currency = EUR` and the limit `sum = { arg = "amount", max = 10000 }`. The server keeps the count per run, on the run's first lease. If the agent hands work to a sub-agent with a token exchange, the sub-agent gets no more than what the run has left, and its purchases are charged to the run's budget too ([ADR-0010](../../docs/decisions/0010-run-limits.md)).
- **The threshold is in the policy.** `policy.cedar` permits a purchase with a merchant and an amount of at least one cent, and holds any purchase above 2500 cents until a person approves it ([writing policies](../../docs/guides/writing-policies.md#asking-for-approval-after-untrusted-output)). Change the number there and reload the policy; no token has to change.
- **Who approves.** Here an operator approves with the admin token (`attenuo approval grant` and `decline`). In a deployment the user can approve with their own ID token at `POST /approvals/{id}`, and a policy can insist on that with `context.approval.by == "user"`. An approval expires after two minutes by default (`[approvals] ttl_seconds`).
- **The agent knows nothing.** `agent.py` does not know the budget or the threshold. It sends `initialize` and `tools/call` to `/mcp/payments` with its token, and prints what came back. The fake server checks nothing either. All the limits are attenuo's.

## Files

- `config.toml`: server config with the catalog (`amount` is a `long`, in cents), the upstream, the admin token, the `[approvals]` client id and decline block, and alice's root grant with the budget. `run.sh` rewrites the ports and the policy path in a copy.
- `policy.cedar`: the permit, the approval rule above 25.00 EUR, and a guard against delegation chains deeper than three.
- `policy_test.yaml`: ten cases for that policy, run by `attenuo policy test`. The budget itself is not tested there: offline, the test harness keeps no counters.
- `fake_payments_mcp.py`: the fake payments MCP server, one tool, `purchase`.
- `agent.py`: the scripted agent.
- `test_example.py`: pytest for the fake server and the agent, and for `run.sh` with `ATTENUO_INTEGRATION=1`.
- `run.sh`, `transcript.md`.

## What this does not show

- **No refunds upstream.** An operator can give a charge back to attenuo's own counter with `attenuo budget refund <decision>`, for a call whose effect did not happen. That changes attenuo's count only. It does not reverse a payment.
- **Whole numbers only.** The budget sums a whole-number argument, so the amount is sent in cents. A fraction such as `12.5` is refused with `limit_arg_invalid`. A whole-valued number written another way, such as `12.0` or `1e3`, is accepted, charged as 12 or 1000, and forwarded to the upstream as written.
- **Only `amount` is counted.** The budget sums the `amount` argument and nothing else. Any other argument that changes the price (a tip, a quantity, shipping) is neither counted nor checked unless a token constraint or the policy covers it, and arguments the catalog does not declare are not type-checked either. A call with `amount: 100` and `tip: 99999` would be allowed and charged 100. Model the real tool's input schema in the catalog, the token and the policy: declare every argument that moves money, and constrain or refuse the ones the budget cannot count.
- **One currency per budget.** The token pins `currency` to EUR. A budget across currencies would need the conversion done before the call, by something attenuo trusts.
- **The block after a decline is narrow and short.** It covers the identical purchase from the same agent for 10 minutes. A purchase with another amount or item, or one made through a sub-agent, is a new request and is held as usual. When the block ends, the same purchase is held again. To stop the agent for good, revoke the run (`attenuo lease revoke`). The demo does not wait for the block to end.
- **Only the budgeted figure is in clear.** The audit record of a `budget_exhausted` refusal names the limit and the amount the purchase asked for (`budget.refused.requested`), because that amount is what the budget counts. The other arguments (merchant, item) are kept as a digest, so the record does not say what was being bought; `approval show` does, for a held purchase, while the approval is kept.
- **The token comes from a dev endpoint.** Real deployments mint the root token from an OIDC ID token or ID-JAG. See [identity providers](../../docs/guides/identity-providers.md).
