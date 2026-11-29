# Transcript

Output of `examples/spend-limit-demo/run.sh` from one real run. Ports, lease, approval and decision ids, hashes and timestamps differ on every run, and tokens are shortened for display. The payments server is fake: no money moved. The script exits non-zero if any step comes out differently, so it doubles as a smoke test.

```text

== Setup
# attenuo at http://127.0.0.1:52465 proxies a fake payments MCP server at port 43527 as 'payments'.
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
lease       f235a8a7-54be-4c65-ae71-624a90c779a5
expires_in  900s
token       eyJ0eXAiOiJhdHRlbnVvK2p3...
$ attenuo token inspect "$SHOPPER" --verify
user alice  (issuer https://idp.example)
  authenticated 2026-11-29T11:56:59Z
└─ agent shopper  <- holds this token
     can   payments:purchase {currency == "EUR"} [sum(amount) <= 10000]
     until 2026-11-29T12:11:59Z (in 14m 59s)
     lease f235a8a7-54be-4c65-ae71-624a90c779a5

iss http://127.0.0.1:52465   aud attenuo   jti f2ee6bc4-5d4f-413a-9384-39d711202e13
kid 8gNYJndG7PfppkOIwI8tsA   ou_kid 8gNYJndG7PfppkOIwI8tsA
exp 2026-11-29T12:11:59Z (in 14m 59s)
may_act (absent): any authenticated agent may exchange this token
verified: signature, type, issuer, audience, expiry, chain
# The run's lease is its budget account. Nothing spent yet:
$ attenuo lease tree "$RUN"
root lease (no ancestors)
f235a8a7-54be-4c65-ae71-624a90c779a5  shopper  active, expires 2026-11-29T12:01:59.079350506Z  issued #1
     limit payments/purchase sum amount 0/10000 (10000 left)
would revoke 1 lease(s) if revoked now

== 2. Small purchases inside the budget go through
$ agent buy --merchant coffee-roaster --item "beans 1kg" --amount 1200
agent: buy 'beans 1kg' from coffee-roaster for 12.00 EUR
ALLOWED
decision d914a11d-90e4-4b87-89e5-38dfdaab8b45
upstream {"amount": 1200, "currency": "EUR", "item": "beans 1kg", "merchant": "coffee-roaster", "order": "fake-order-0001", "status": "fake: nothing was charged"}
$ agent buy --merchant bookshop --item "paperback" --amount 800
agent: buy 'paperback' from bookshop for 8.00 EUR
ALLOWED
decision ca30f46a-eaf0-4397-a743-b7a88fcbe79d
upstream {"amount": 800, "currency": "EUR", "item": "paperback", "merchant": "bookshop", "order": "fake-order-0002", "status": "fake: nothing was charged"}

== 3. A purchase in dollars is refused: the token only covers EUR
# One budget counts one currency. Adding dollars to euros would make the total meaningless.
$ agent buy --merchant bookshop --item "paperback" --amount 800 --currency USD
agent: buy 'paperback' from bookshop for 8.00 USD
DENIED  capability_denied
decision a4576e6a-7f61-45fb-b241-77b28655fb90

== 4. A purchase above 25.00 EUR is held until a person approves it
$ agent buy --merchant audio-shop --item "headphones" --amount 4000
agent: buy 'headphones' from audio-shop for 40.00 EUR
APPROVAL REQUIRED
approval 7711878a-7bd4-4322-ae19-5b82f0bff0d2
expires  2026-11-29T11:58:59.711494425Z
decision 52f14131-b9cb-478e-9753-7394d92cca14
agent: waiting for a person; run the identical purchase again once it is granted
# Nothing reached the payments server. The person sees the exact call, then approves it.
# (labels: receipts are untrusted output by default, output labelling; this policy ignores it.)
$ attenuo approval show "$APPROVAL"
approval   7711878a-7bd4-4322-ae19-5b82f0bff0d2
state      pending
call       payments/purchase
arguments  {"amount":4000,"currency":"EUR","item":"headphones","merchant":"audio-shop"}
call hash  faa63afd34ccfa97ba3157dd2d4a0b739fe4c0f1f2d2318f28e6ef6e7e9eb23d
user       alice (https://idp.example)
agents     shopper
run        f235a8a7-54be-4c65-ae71-624a90c779a5
lease      f235a8a7-54be-4c65-ae71-624a90c779a5
holder     any request of the hop (asked for without a DPoP key or certificate)
labels     payments/purchase (audit seq 4)
created    2026-11-29T11:56:59.711494425Z
expires    2026-11-29T11:58:59.711494425Z
$ attenuo approval grant "$APPROVAL"
approval   7711878a-7bd4-4322-ae19-5b82f0bff0d2
state      granted
call       payments/purchase
arguments  {"amount":4000,"currency":"EUR","item":"headphones","merchant":"audio-shop"}
call hash  faa63afd34ccfa97ba3157dd2d4a0b739fe4c0f1f2d2318f28e6ef6e7e9eb23d
user       alice (https://idp.example)
agents     shopper
run        f235a8a7-54be-4c65-ae71-624a90c779a5
lease      f235a8a7-54be-4c65-ae71-624a90c779a5
holder     any request of the hop (asked for without a DPoP key or certificate)
labels     payments/purchase (audit seq 4)
created    2026-11-29T11:56:59.711494425Z
expires    2026-11-29T11:58:59.711494425Z
decided    2026-11-29T11:56:59.777821333Z by urn:attenuo:admin (operator, admin_token)
# The agent sends the identical purchase again: it goes through, once.
$ agent buy --merchant audio-shop --item "headphones" --amount 4000
agent: buy 'headphones' from audio-shop for 40.00 EUR
ALLOWED
decision f2ae94e1-cb66-4b1f-a087-01bd007e5836
upstream {"amount": 4000, "currency": "EUR", "item": "headphones", "merchant": "audio-shop", "order": "fake-order-0003", "status": "fake: nothing was charged"}

== 5. Another large purchase is held, and this time the person declines it
$ agent buy --merchant ticket-office --item "concert ticket" --amount 3000
agent: buy 'concert ticket' from ticket-office for 30.00 EUR
APPROVAL REQUIRED
approval fd2e8ea9-afe9-4ced-bb96-d1d8c6951264
expires  2026-11-29T11:59:00.063760703Z
decision 0436a279-2308-4bc2-935a-1c3b84f19f20
agent: waiting for a person; run the identical purchase again once it is granted
$ attenuo approval decline "$APPROVAL2"
approval   fd2e8ea9-afe9-4ced-bb96-d1d8c6951264
state      declined
call       payments/purchase
arguments  {"amount":3000,"currency":"EUR","item":"concert ticket","merchant":"ticket-office"}
call hash  ef278db0666f4a9a585771e28584be069e75c27c57e235ee13f2bdf117d13476
user       alice (https://idp.example)
agents     shopper
run        f235a8a7-54be-4c65-ae71-624a90c779a5
lease      f235a8a7-54be-4c65-ae71-624a90c779a5
holder     any request of the hop (asked for without a DPoP key or certificate)
labels     payments/purchase (audit seq 4)
created    2026-11-29T11:57:00.063760703Z
expires    2026-11-29T11:59:00.063760703Z
decided    2026-11-29T11:57:00.105969333Z by urn:attenuo:admin (operator, admin_token)
# The agent sends the same purchase again. It does not go through: it is held again, as a
# new request that a person would have to approve. A held or declined purchase costs no budget.
$ agent buy --merchant ticket-office --item "concert ticket" --amount 3000
agent: buy 'concert ticket' from ticket-office for 30.00 EUR
APPROVAL REQUIRED
approval 055fbc1c-cd2f-4e66-88a4-a86edfa2f8e5
expires  2026-11-29T11:59:00.212452487Z
decision 459f59da-9763-4809-9374-8ec466363573
agent: waiting for a person; run the identical purchase again once it is granted
# The declined request stays declined. Nothing reached the payments server.
$ attenuo approval list --chain-id "$RUN"
055fbc1c-cd2f-4e66-88a4-a86edfa2f8e5  pending            payments/purchase  run f235a8a7-54be-4c65-ae71-624a90c779a5  expires 2026-11-29T11:59:00.212452487Z  holder none
fd2e8ea9-afe9-4ced-bb96-d1d8c6951264  declined           payments/purchase  run f235a8a7-54be-4c65-ae71-624a90c779a5  expires 2026-11-29T11:59:00.063760703Z  holder none
7711878a-7bd4-4322-ae19-5b82f0bff0d2  consumed           payments/purchase  run f235a8a7-54be-4c65-ae71-624a90c779a5  expires 2026-11-29T11:58:59.711494425Z  holder none

== 6. The agent spends the rest of the budget in purchases that need no approval
$ agent buy --merchant bookshop --item "atlas" --amount 2500
agent: buy 'atlas' from bookshop for 25.00 EUR
ALLOWED
decision 05982860-123c-4a66-90e5-fbc80161c320
upstream {"amount": 2500, "currency": "EUR", "item": "atlas", "merchant": "bookshop", "order": "fake-order-0004", "status": "fake: nothing was charged"}
$ agent buy --merchant coffee-roaster --item "filter papers" --amount 1500
agent: buy 'filter papers' from coffee-roaster for 15.00 EUR
ALLOWED
decision b7b8807a-9db8-4d3c-bec5-5595d6a34a80
upstream {"amount": 1500, "currency": "EUR", "item": "filter papers", "merchant": "coffee-roaster", "order": "fake-order-0005", "status": "fake: nothing was charged"}
# 1200 + 800 + 4000 + 2500 + 1500 = 10000 cents. The budget is used up:
$ attenuo lease tree "$RUN"
root lease (no ancestors)
f235a8a7-54be-4c65-ae71-624a90c779a5  shopper  active, expires 2026-11-29T12:01:59.079350506Z  issued #1
     limit payments/purchase sum amount 10000/10000 (0 left)
would revoke 1 lease(s) if revoked now

== 7. Once the budget is used up, further purchases are refused
$ agent buy --merchant coffee-roaster --item "one espresso" --amount 100
agent: buy 'one espresso' from coffee-roaster for 1.00 EUR
DENIED  budget_exhausted
decision 1b2aca5d-b52b-4d23-852a-aa20019b3977
limit    sum amount: used 10000 of 10000
# A large purchase is refused the same way, before any approval is asked for:
# an approval lets one call past the policy, never past the budget.
$ agent buy --merchant audio-shop --item "speaker" --amount 3000
agent: buy 'speaker' from audio-shop for 30.00 EUR
DENIED  budget_exhausted
decision d5426812-302e-4012-92f8-556a5e66abd2
limit    sum amount: used 10000 of 10000
# The refusal's audit record names the limit that refused it and what the purchase asked for:
# the run's own budget (hop 0), capability 0 of the token, the sum over amount.
$ attenuo audit show --id "$REFUSED"
#23   2026-11-29T11:57:00.790769375Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=d5426812-302e-4012-92f8-556a5e66abd2
kind        decision
chain       f235a8a7-54be-4c65-ae71-624a90c779a5
refused by  hop 0 cap 0  sum amount: 10000 of 10000 used, the call asked for 3000
hash        7c8734b96ab74d79ddccfad41a1d6d7a84a27ead660ff75f73219fe6f9cd8572
prev hash   5672b0c86a92cf46ea5c174eaaf1974f126378d31021db0b23fbb0d022ad537d
leases      (root first, as the registry sees them now)
  f235a8a7-54be-4c65-ae71-624a90c779a5  active, expires 2026-11-29T12:01:59.079350506Z
checkpoint  none yet: the entry is newer than every checkpoint, only the hash chain covers it
policy      not reloaded since this entry

== 8. The audit log has every step, and its hash chain checks out
$ attenuo audit tail -n 50
#1    2026-11-29T11:56:59.079350506Z  ALLOW attenuo/token.root  shopper for alice  reason=token_issued  id=55317555-4264-4278-9b87-790791842981
#2    2026-11-29T11:56:59.079350506Z  ALLOW attenuo/admin.root_token  by urn:attenuo:admin  reason=admin_action  id=c326c975-cb23-4f20-84ea-cbf21af8e308
#3    2026-11-29T11:56:59.262570974Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=d914a11d-90e4-4b87-89e5-38dfdaab8b45
#4    2026-11-29T11:56:59.311739412Z  tool_result  payments/purchase  shopper for alice  decision=d914a11d-90e4-4b87-89e5-38dfdaab8b45  label=untrusted size=230  id=4060a1a4-256f-4f5c-97ba-750438e5923d
#5    2026-11-29T11:56:59.434695544Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=ca30f46a-eaf0-4397-a743-b7a88fcbe79d
#6    2026-11-29T11:56:59.479817287Z  tool_result  payments/purchase  shopper for alice  decision=ca30f46a-eaf0-4397-a743-b7a88fcbe79d  label=untrusted size=223  id=9b081e45-13ac-419b-b463-d812c16ce77f
#7    2026-11-29T11:56:59.596103854Z  DENY  payments/purchase  shopper for alice  reason=capability_denied  id=a4576e6a-7f61-45fb-b241-77b28655fb90
#8    2026-11-29T11:56:59.711494425Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=52f14131-b9cb-478e-9753-7394d92cca14
#9    2026-11-29T11:56:59.711494425Z  approval_request  payments/purchase  shopper for alice  decision=52f14131-b9cb-478e-9753-7394d92cca14  approval=7711878a-7bd4-4322-ae19-5b82f0bff0d2 expires=2026-11-29T11:58:59.711494425Z  id=8e167ab2-de7d-45ce-905f-82f72dde3b72
#10   2026-11-29T11:56:59.777821333Z  approval_grant  payments/purchase  shopper for alice  decision=52f14131-b9cb-478e-9753-7394d92cca14  approval=7711878a-7bd4-4322-ae19-5b82f0bff0d2 outcome=grant by=operator  id=7f015a56-401b-467b-ab5f-fa413301b2d5
#11   2026-11-29T11:56:59.876448734Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=f2ae94e1-cb66-4b1f-a087-01bd007e5836
#12   2026-11-29T11:56:59.927691245Z  tool_result  payments/purchase  shopper for alice  decision=f2ae94e1-cb66-4b1f-a087-01bd007e5836  label=untrusted size=227  id=0b9ea4b1-3298-4a10-9eb3-1319d78aef43
#13   2026-11-29T11:57:00.063760703Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=0436a279-2308-4bc2-935a-1c3b84f19f20
#14   2026-11-29T11:57:00.063760703Z  approval_request  payments/purchase  shopper for alice  decision=0436a279-2308-4bc2-935a-1c3b84f19f20  approval=fd2e8ea9-afe9-4ced-bb96-d1d8c6951264 expires=2026-11-29T11:59:00.063760703Z  id=63b32bb4-0269-4891-8849-792b2f565550
#15   2026-11-29T11:57:00.105969333Z  approval_grant  payments/purchase  shopper for alice  decision=0436a279-2308-4bc2-935a-1c3b84f19f20  approval=fd2e8ea9-afe9-4ced-bb96-d1d8c6951264 outcome=decline by=operator  id=cd76f23d-49b4-4604-9bf5-9d6d452541e0
#16   2026-11-29T11:57:00.212452487Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=459f59da-9763-4809-9374-8ec466363573
#17   2026-11-29T11:57:00.212452487Z  approval_request  payments/purchase  shopper for alice  decision=459f59da-9763-4809-9374-8ec466363573  approval=055fbc1c-cd2f-4e66-88a4-a86edfa2f8e5 expires=2026-11-29T11:59:00.212452487Z  id=c2f7418a-e574-4165-a711-3137d62700b0
#18   2026-11-29T11:57:00.33055541Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=05982860-123c-4a66-90e5-fbc80161c320
#19   2026-11-29T11:57:00.375793389Z  tool_result  payments/purchase  shopper for alice  decision=05982860-123c-4a66-90e5-fbc80161c320  label=untrusted size=220  id=afcb68eb-fd63-4ffc-9676-254a0e608e01
#20   2026-11-29T11:57:00.508367596Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=b7b8807a-9db8-4d3c-bec5-5595d6a34a80
#21   2026-11-29T11:57:00.559691512Z  tool_result  payments/purchase  shopper for alice  decision=b7b8807a-9db8-4d3c-bec5-5595d6a34a80  label=untrusted size=234  id=1f70b45f-b21d-434c-8252-dea98ac52ab3
#22   2026-11-29T11:57:00.686327827Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=1b2aca5d-b52b-4d23-852a-aa20019b3977
#23   2026-11-29T11:57:00.790769375Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=d5426812-302e-4012-92f8-556a5e66abd2
$ attenuo audit verify
audit chain OK: 23 entries verified
checkpoints: none signed yet
# One record in full: the approved purchase, with the approval it used and the budget it drew on.
# Arguments are kept as a digest, not in clear; used_after is what the run had spent after it.
$ attenuo audit show --id "$APPROVED" --json
{
  "entry": {
    "seq": 11,
    "prev_hash": "a908a3d9368e7abf5f907b99d767145028d40f712986b8c32533a89b7051e770",
    "record": {
      "id": "f2ae94e1-cb66-4b1f-a087-01bd007e5836",
      "at": "2026-11-29T11:56:59.876448734Z",
      "kind": "decision",
      "chain_id": "f235a8a7-54be-4c65-ae71-624a90c779a5",
      "decision": "allow",
      "reason": "policy_allow",
      "originating_subject": "alice",
      "agents": [
        "shopper"
      ],
      "chain_depth": 1,
      "chain_digest": "36e59319896bad05c53fca56c1cbb9e015e0aef307f4437d1337db2ff7ee7653",
      "leases": [
        "f235a8a7-54be-4c65-ae71-624a90c779a5"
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
        "id": "7711878a-7bd4-4322-ae19-5b82f0bff0d2",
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
    "entry_hash": "be75f8079ea674a4073919a2c9e1a0a743ad4dce28f1ed3007c8f84e48c2d295"
  },
  "lease_states": [
    {
      "lease_id": "f235a8a7-54be-4c65-ae71-624a90c779a5",
      "known": true,
      "active": true,
      "parent": null,
      "expires_at": "2026-11-29T12:01:59.079350506Z",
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
