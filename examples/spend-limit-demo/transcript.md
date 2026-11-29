# Transcript

Output of `examples/spend-limit-demo/run.sh` from one real run. Ports, lease, approval and decision ids, hashes and timestamps differ on every run, and tokens are shortened for display. The payments server is fake: no money moved. The script exits non-zero if any step comes out differently, so it doubles as a smoke test.

```text

== Setup
# attenuo at http://127.0.0.1:53599 proxies a fake payments MCP server at port 44641 as 'payments'.
# Amounts are in cents. The fake server moves no money and checks nothing; attenuo decides.
# Budget: the whole run may spend 10000 cents (100.00 EUR), in EUR only (config.toml).
# Policy: any purchase above 2500 cents (25.00 EUR) waits for a person (policy.cedar).
# The policy's tests run offline first (policy_test.yaml).
$ attenuo policy test examples/spend-limit-demo/policy_test.yaml
examples/spend-limit-demo/policy_test.yaml
  ✓ a small purchase goes through  (allow: policy_allow [permit_purchase])
  ✓ a purchase of exactly 25.00 EUR needs no approval  (allow: policy_allow [permit_purchase])
  ✓ a purchase above 25.00 EUR waits for an approval  (deny: approval_required [ask_above_25_eur])
  ✓ once an operator approves it, the identical purchase goes through  (allow: policy_allow [permit_purchase])
  ✓ the user's own approval works too  (allow: policy_allow [permit_purchase])
  ✓ a purchase without an amount is denied  (deny: policy_deny)
  ✓ a purchase of zero cents is denied  (deny: policy_deny)
  ✓ an amount sent as text is refused before policy  (deny: input_type_mismatch)
  ✓ a purchase in another currency is outside the token  (deny: capability_denied)
  ✓ a four-agent chain is forbidden even for a small purchase  (deny: policy_deny [forbid_deep_chains])

10 passed, 0 failed (10 cases in 1 file)
all 3 policies exercised

== 1. alice's shopping agent gets a token for this run, with the budget in it
# The budget comes from the operator's [[root_grants]] entry; it is signed into the token.
# (The dev mint stands in for alice's login, an OIDC ID token at POST /token.)
$ attenuo token root --subject alice --agent shopper
lease       41e5d5c9-3aa4-425c-af03-549d43e8287b
expires_in  900s
token       eyJ0eXAiOiJhdHRlbnVvK2p3...
$ attenuo token inspect "$SHOPPER" --verify
user alice  (issuer https://idp.example)
  authenticated 2026-11-29T09:03:41Z
└─ agent shopper  <- holds this token
     can   payments:purchase {currency == "EUR"} [sum(amount) <= 10000]
     until 2026-11-29T09:18:41Z (in 14m 59s)
     lease 41e5d5c9-3aa4-425c-af03-549d43e8287b

iss http://127.0.0.1:53599   aud attenuo   jti 5f9893a6-1e6d-40e0-bdf1-e0442681f8a2
kid JVzfQ7XydDrkJFn1CnSUHA   ou_kid JVzfQ7XydDrkJFn1CnSUHA
exp 2026-11-29T09:18:41Z (in 14m 59s)
may_act (absent): any authenticated agent may exchange this token
verified: signature, type, issuer, audience, expiry, chain
# The run's lease is its budget account. Nothing spent yet:
$ attenuo lease tree "$RUN"
root lease (no ancestors)
41e5d5c9-3aa4-425c-af03-549d43e8287b  shopper  active, expires 2026-11-29T09:08:41.953007188Z  issued #1
     limit payments/purchase sum amount 0/10000 (10000 left)
would revoke 1 lease(s) if revoked now

== 2. Small purchases inside the budget go through
$ agent buy --merchant coffee-roaster --item "beans 1kg" --amount 1200
agent: buy 'beans 1kg' from coffee-roaster for 12.00 EUR
ALLOWED
decision f09a4729-98a1-43a1-9910-51a08a637dc6
upstream {"amount": 1200, "currency": "EUR", "item": "beans 1kg", "merchant": "coffee-roaster", "order": "fake-order-0001", "status": "fake: nothing was charged"}
$ agent buy --merchant bookshop --item "paperback" --amount 800
agent: buy 'paperback' from bookshop for 8.00 EUR
ALLOWED
decision d3080a7d-c89c-4b74-a318-9bcc667a9962
upstream {"amount": 800, "currency": "EUR", "item": "paperback", "merchant": "bookshop", "order": "fake-order-0002", "status": "fake: nothing was charged"}

== 3. A purchase in dollars is refused: the token only covers EUR
# One budget counts one currency. Adding dollars to euros would make the total meaningless.
$ agent buy --merchant bookshop --item "paperback" --amount 800 --currency USD
agent: buy 'paperback' from bookshop for 8.00 USD
DENIED  capability_denied
decision b78c2b16-45f4-40ca-9c6d-b4be4d64914b

== 4. A purchase above 25.00 EUR is held until a person approves it
$ agent buy --merchant audio-shop --item "headphones" --amount 4000
agent: buy 'headphones' from audio-shop for 40.00 EUR
APPROVAL REQUIRED
approval edcfcf21-a769-45a3-9a9e-5c3b5dc189db
expires  2026-11-29T09:05:42.518866573Z
decision 72a00e16-fda3-4936-99a5-62a7f8c11a51
agent: waiting for a person; run the identical purchase again once it is granted
# Nothing reached the payments server. The person sees the exact call, then approves it.
# (labels: receipts are untrusted output by default, output labelling; this policy ignores it.)
$ attenuo approval show "$APPROVAL"
approval   edcfcf21-a769-45a3-9a9e-5c3b5dc189db
state      pending
call       payments/purchase
arguments  {"amount":4000,"currency":"EUR","item":"headphones","merchant":"audio-shop"}
call hash  faa63afd34ccfa97ba3157dd2d4a0b739fe4c0f1f2d2318f28e6ef6e7e9eb23d
user       alice (https://idp.example)
agents     shopper
run        41e5d5c9-3aa4-425c-af03-549d43e8287b
lease      41e5d5c9-3aa4-425c-af03-549d43e8287b
labels     payments/purchase (audit seq 4)
created    2026-11-29T09:03:42.518866573Z
expires    2026-11-29T09:05:42.518866573Z
$ attenuo approval grant "$APPROVAL"
approval   edcfcf21-a769-45a3-9a9e-5c3b5dc189db
state      granted
call       payments/purchase
arguments  {"amount":4000,"currency":"EUR","item":"headphones","merchant":"audio-shop"}
call hash  faa63afd34ccfa97ba3157dd2d4a0b739fe4c0f1f2d2318f28e6ef6e7e9eb23d
user       alice (https://idp.example)
agents     shopper
run        41e5d5c9-3aa4-425c-af03-549d43e8287b
lease      41e5d5c9-3aa4-425c-af03-549d43e8287b
labels     payments/purchase (audit seq 4)
created    2026-11-29T09:03:42.518866573Z
expires    2026-11-29T09:05:42.518866573Z
decided    2026-11-29T09:03:42.562872815Z by urn:attenuo:admin (operator, admin_token)
# The agent sends the identical purchase again: it goes through, once.
$ agent buy --merchant audio-shop --item "headphones" --amount 4000
agent: buy 'headphones' from audio-shop for 40.00 EUR
ALLOWED
decision bedd767f-b215-484e-9bd6-0ae9ac6f5c55
upstream {"amount": 4000, "currency": "EUR", "item": "headphones", "merchant": "audio-shop", "order": "fake-order-0003", "status": "fake: nothing was charged"}

== 5. Another large purchase is held, and this time the person declines it
$ agent buy --merchant ticket-office --item "concert ticket" --amount 3000
agent: buy 'concert ticket' from ticket-office for 30.00 EUR
APPROVAL REQUIRED
approval d7ddca79-3eb1-4fa0-af68-86129bfb915f
expires  2026-11-29T09:05:42.813244601Z
decision be2eac30-c8bb-4cf7-9e41-2dfb67f3fbf9
agent: waiting for a person; run the identical purchase again once it is granted
$ attenuo approval decline "$APPROVAL2"
approval   d7ddca79-3eb1-4fa0-af68-86129bfb915f
state      declined
call       payments/purchase
arguments  {"amount":3000,"currency":"EUR","item":"concert ticket","merchant":"ticket-office"}
call hash  ef278db0666f4a9a585771e28584be069e75c27c57e235ee13f2bdf117d13476
user       alice (https://idp.example)
agents     shopper
run        41e5d5c9-3aa4-425c-af03-549d43e8287b
lease      41e5d5c9-3aa4-425c-af03-549d43e8287b
labels     payments/purchase (audit seq 4)
created    2026-11-29T09:03:42.813244601Z
expires    2026-11-29T09:05:42.813244601Z
decided    2026-11-29T09:03:42.847988645Z by urn:attenuo:admin (operator, admin_token)
# The agent sends the same purchase again. It does not go through: it is held again, as a
# new request that a person would have to approve. A held or declined purchase costs no budget.
$ agent buy --merchant ticket-office --item "concert ticket" --amount 3000
agent: buy 'concert ticket' from ticket-office for 30.00 EUR
APPROVAL REQUIRED
approval 8cff0291-ffab-48ff-8b74-78e6ddd1d264
expires  2026-11-29T09:05:42.934942818Z
decision 2f02f039-d6e6-40ff-9fcb-f8d061fda1d0
agent: waiting for a person; run the identical purchase again once it is granted
# The declined request stays declined. Nothing reached the payments server.
$ attenuo approval list --chain-id "$RUN"
8cff0291-ffab-48ff-8b74-78e6ddd1d264  pending            payments/purchase  run 41e5d5c9-3aa4-425c-af03-549d43e8287b  expires 2026-11-29T09:05:42.934942818Z
d7ddca79-3eb1-4fa0-af68-86129bfb915f  declined           payments/purchase  run 41e5d5c9-3aa4-425c-af03-549d43e8287b  expires 2026-11-29T09:05:42.813244601Z
edcfcf21-a769-45a3-9a9e-5c3b5dc189db  consumed           payments/purchase  run 41e5d5c9-3aa4-425c-af03-549d43e8287b  expires 2026-11-29T09:05:42.518866573Z

== 6. The agent spends the rest of the budget in purchases that need no approval
$ agent buy --merchant bookshop --item "atlas" --amount 2500
agent: buy 'atlas' from bookshop for 25.00 EUR
ALLOWED
decision de5f093a-3475-4092-b9cb-2ff5d8951cda
upstream {"amount": 2500, "currency": "EUR", "item": "atlas", "merchant": "bookshop", "order": "fake-order-0004", "status": "fake: nothing was charged"}
$ agent buy --merchant coffee-roaster --item "filter papers" --amount 1500
agent: buy 'filter papers' from coffee-roaster for 15.00 EUR
ALLOWED
decision 12168e6c-1791-46a5-aa1a-ffbb0796468e
upstream {"amount": 1500, "currency": "EUR", "item": "filter papers", "merchant": "coffee-roaster", "order": "fake-order-0005", "status": "fake: nothing was charged"}
# 1200 + 800 + 4000 + 2500 + 1500 = 10000 cents. The budget is used up:
$ attenuo lease tree "$RUN"
root lease (no ancestors)
41e5d5c9-3aa4-425c-af03-549d43e8287b  shopper  active, expires 2026-11-29T09:08:41.953007188Z  issued #1
     limit payments/purchase sum amount 10000/10000 (0 left)
would revoke 1 lease(s) if revoked now

== 7. Once the budget is used up, further purchases are refused
$ agent buy --merchant coffee-roaster --item "one espresso" --amount 100
agent: buy 'one espresso' from coffee-roaster for 1.00 EUR
DENIED  budget_exhausted
decision 45ceddbe-ca8a-4bb8-a54f-8a2cee1b5baf
limit    sum amount: used 10000 of 10000
# A large purchase is refused the same way, before any approval is asked for:
# an approval lets one call past the policy, never past the budget.
$ agent buy --merchant audio-shop --item "speaker" --amount 3000
agent: buy 'speaker' from audio-shop for 30.00 EUR
DENIED  budget_exhausted
decision cd3d6ffc-f3d4-4cfc-8b95-d43a9039aa5e
limit    sum amount: used 10000 of 10000

== 8. The audit log has every step, and its hash chain checks out
$ attenuo audit tail -n 50
#1    2026-11-29T09:03:41.953007188Z  ALLOW attenuo/token.root  shopper for alice  reason=token_issued  id=98a95a01-60fa-4dbf-b26f-43068984d130
#2    2026-11-29T09:03:41.953007188Z  ALLOW attenuo/admin.root_token  by urn:attenuo:admin  reason=admin_action  id=00e025e8-ac42-42f9-a601-b674acb25953
#3    2026-11-29T09:03:42.127565353Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=f09a4729-98a1-43a1-9910-51a08a637dc6
#4    2026-11-29T09:03:42.179940859Z  tool_result  payments/purchase  shopper for alice  decision=f09a4729-98a1-43a1-9910-51a08a637dc6  label=untrusted size=230  id=37a937e6-9201-420a-b341-0d8518cc5844
#5    2026-11-29T09:03:42.300307132Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=d3080a7d-c89c-4b74-a318-9bcc667a9962
#6    2026-11-29T09:03:42.35214082Z  tool_result  payments/purchase  shopper for alice  decision=d3080a7d-c89c-4b74-a318-9bcc667a9962  label=untrusted size=223  id=9625adab-b530-4325-ba2b-a2f0cf78a51e
#7    2026-11-29T09:03:42.435226045Z  DENY  payments/purchase  shopper for alice  reason=capability_denied  id=b78c2b16-45f4-40ca-9c6d-b4be4d64914b
#8    2026-11-29T09:03:42.518866573Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=72a00e16-fda3-4936-99a5-62a7f8c11a51
#9    2026-11-29T09:03:42.518866573Z  approval_request  payments/purchase  shopper for alice  decision=72a00e16-fda3-4936-99a5-62a7f8c11a51  approval=edcfcf21-a769-45a3-9a9e-5c3b5dc189db expires=2026-11-29T09:05:42.518866573Z  id=696975df-a386-4d9c-b49d-988c046a49de
#10   2026-11-29T09:03:42.562872815Z  approval_grant  payments/purchase  shopper for alice  decision=72a00e16-fda3-4936-99a5-62a7f8c11a51  approval=edcfcf21-a769-45a3-9a9e-5c3b5dc189db outcome=grant by=operator  id=efbf81b9-1f8f-4c47-a482-a1cd10ca9bda
#11   2026-11-29T09:03:42.641037168Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=bedd767f-b215-484e-9bd6-0ae9ac6f5c55
#12   2026-11-29T09:03:42.68800485Z  tool_result  payments/purchase  shopper for alice  decision=bedd767f-b215-484e-9bd6-0ae9ac6f5c55  label=untrusted size=227  id=0c5f97a7-a5fe-4a20-8991-2644b7aa44fb
#13   2026-11-29T09:03:42.813244601Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=be2eac30-c8bb-4cf7-9e41-2dfb67f3fbf9
#14   2026-11-29T09:03:42.813244601Z  approval_request  payments/purchase  shopper for alice  decision=be2eac30-c8bb-4cf7-9e41-2dfb67f3fbf9  approval=d7ddca79-3eb1-4fa0-af68-86129bfb915f expires=2026-11-29T09:05:42.813244601Z  id=5565d35d-d728-4971-9ba1-119368e16634
#15   2026-11-29T09:03:42.847988645Z  approval_grant  payments/purchase  shopper for alice  decision=be2eac30-c8bb-4cf7-9e41-2dfb67f3fbf9  approval=d7ddca79-3eb1-4fa0-af68-86129bfb915f outcome=decline by=operator  id=1ae50633-f289-4dbe-9460-c7c0d3d541a4
#16   2026-11-29T09:03:42.934942818Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=2f02f039-d6e6-40ff-9fcb-f8d061fda1d0
#17   2026-11-29T09:03:42.934942818Z  approval_request  payments/purchase  shopper for alice  decision=2f02f039-d6e6-40ff-9fcb-f8d061fda1d0  approval=8cff0291-ffab-48ff-8b74-78e6ddd1d264 expires=2026-11-29T09:05:42.934942818Z  id=22c6a3d9-b20c-49e7-90e7-bc3b9f9d219c
#18   2026-11-29T09:03:43.045193075Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=de5f093a-3475-4092-b9cb-2ff5d8951cda
#19   2026-11-29T09:03:43.092153821Z  tool_result  payments/purchase  shopper for alice  decision=de5f093a-3475-4092-b9cb-2ff5d8951cda  label=untrusted size=220  id=01debf45-a6f2-4416-8a3c-ba559a4be959
#20   2026-11-29T09:03:43.209425773Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=12168e6c-1791-46a5-aa1a-ffbb0796468e
#21   2026-11-29T09:03:43.256196767Z  tool_result  payments/purchase  shopper for alice  decision=12168e6c-1791-46a5-aa1a-ffbb0796468e  label=untrusted size=234  id=bba7ee2c-be46-48e3-b2a5-304fb858fa77
#22   2026-11-29T09:03:43.398321225Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=45ceddbe-ca8a-4bb8-a54f-8a2cee1b5baf
#23   2026-11-29T09:03:43.489833351Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=cd3d6ffc-f3d4-4cfc-8b95-d43a9039aa5e
$ attenuo audit verify
audit chain OK: 23 entries verified
checkpoints: none signed yet
# One record in full: the approved purchase, with the approval it used and the budget it drew on.
# Arguments are kept as a digest, not in clear; used_after is what the run had spent after it.
$ attenuo audit show --id "$APPROVED" --json
{
  "entry": {
    "seq": 11,
    "prev_hash": "31e14693ec7fe9e24bc96ea2f018a3d5c997ed895e0c3c0a4f8f69b4757cc1cf",
    "record": {
      "id": "bedd767f-b215-484e-9bd6-0ae9ac6f5c55",
      "at": "2026-11-29T09:03:42.641037168Z",
      "kind": "decision",
      "chain_id": "41e5d5c9-3aa4-425c-af03-549d43e8287b",
      "decision": "allow",
      "reason": "policy_allow",
      "originating_subject": "alice",
      "agents": [
        "shopper"
      ],
      "chain_depth": 1,
      "chain_digest": "13313e0e56a5bb54ad6256394d6b42988b146d21f1262dd61fd6ab68f46ee1fb",
      "leases": [
        "41e5d5c9-3aa4-425c-af03-549d43e8287b"
      ],
      "server": "payments",
      "tool": "purchase",
      "arguments_digest": "ba15ce9e2a13075cb83ae541cf749cc8741a23cf6f7ec299e42ff7db7357c57f",
      "policy_ids": [
        "permit_purchase"
      ],
      "labels": {
        "tainted_by": [
          4
        ]
      },
      "approval": {
        "id": "edcfcf21-a769-45a3-9a9e-5c3b5dc189db",
        "by": "operator"
      },
      "budget": {
        "charged": [
          {
            "hop": 0,
            "cap": 0,
            "kind": "sum",
            "arg": "amount",
            "used_after": 6000,
            "max": 10000
          }
        ]
      }
    },
    "entry_hash": "2222c85290329795f819a8881d3675e14821c76dbbf6ddf992167a9c7f5e49a9"
  },
  "lease_states": [
    {
      "lease_id": "41e5d5c9-3aa4-425c-af03-549d43e8287b",
      "known": true,
      "active": true,
      "parent": null,
      "expires_at": "2026-11-29T09:08:41.953007188Z",
      "revoked_at": null,
      "revoke_reason": null
    }
  ],
  "covered_by_checkpoint": null,
  "policy_reloaded_after": null
}

== What reached the payments server
  fake-payments-mcp: tools/call purchase {"amount": 1200, "currency": "EUR", "item": "beans 1kg", "merchant": "coffee-roaster"}
  fake-payments-mcp: tools/call purchase {"amount": 800, "currency": "EUR", "item": "paperback", "merchant": "bookshop"}
  fake-payments-mcp: tools/call purchase {"amount": 4000, "currency": "EUR", "item": "headphones", "merchant": "audio-shop"}
  fake-payments-mcp: tools/call purchase {"amount": 2500, "currency": "EUR", "item": "atlas", "merchant": "bookshop"}
  fake-payments-mcp: tools/call purchase {"amount": 1500, "currency": "EUR", "item": "filter papers", "merchant": "coffee-roaster"}
  -> 5 purchases reached the payments server, 10000 cents in all.
     The refused and the held purchases never left attenuo.
```
