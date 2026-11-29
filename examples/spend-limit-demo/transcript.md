# Transcript

Output of `examples/spend-limit-demo/run.sh` from one real run. Ports, lease, approval and decision ids, hashes and timestamps differ on every run, and tokens are shortened for display. The payments server is fake: no money moved. The script exits non-zero if any step comes out differently, so it doubles as a smoke test.

```text

== Setup
# attenuo at http://127.0.0.1:48077 proxies a fake payments MCP server at port 58973 as 'payments'.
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
lease       a0ea2814-e335-40cf-a532-2142bb490e59
expires_in  900s
token       eyJ0eXAiOiJhdHRlbnVvK2p3...
$ attenuo token inspect "$SHOPPER" --verify
user alice  (issuer https://idp.example)
  authenticated 2026-11-29T08:56:10Z
└─ agent shopper  <- holds this token
     can   payments:purchase {currency == "EUR"} [sum(amount) <= 10000]
     until 2026-11-29T09:11:10Z (in 14m 59s)
     lease a0ea2814-e335-40cf-a532-2142bb490e59

iss http://127.0.0.1:48077   aud attenuo   jti 7eca7dfb-4782-404c-8dae-7c54d9c08c18
kid NuRegLYfui0FhjVCgzwMIw   ou_kid NuRegLYfui0FhjVCgzwMIw
exp 2026-11-29T09:11:10Z (in 14m 59s)
may_act (absent): any authenticated agent may exchange this token
verified: signature, type, issuer, audience, expiry, chain
# The run's lease is its budget account. Nothing spent yet:
$ attenuo lease tree "$RUN"
root lease (no ancestors)
a0ea2814-e335-40cf-a532-2142bb490e59  shopper  active, expires 2026-11-29T09:01:10.42136674Z  issued #1
     limit payments/purchase sum amount 0/10000 (10000 left)
would revoke 1 lease(s) if revoked now

== 2. Small purchases inside the budget go through
$ agent buy --merchant coffee-roaster --item "beans 1kg" --amount 1200
agent: buy 'beans 1kg' from coffee-roaster for 12.00 EUR
ALLOWED
decision bc1d4b3a-156a-4690-b246-6c0f593f951e
upstream {"amount": 1200, "currency": "EUR", "item": "beans 1kg", "merchant": "coffee-roaster", "order": "fake-order-0001", "status": "fake: nothing was charged"}
$ agent buy --merchant bookshop --item "paperback" --amount 800
agent: buy 'paperback' from bookshop for 8.00 EUR
ALLOWED
decision 50dfed7f-f6c9-4549-8f93-9dc7962f6767
upstream {"amount": 800, "currency": "EUR", "item": "paperback", "merchant": "bookshop", "order": "fake-order-0002", "status": "fake: nothing was charged"}

== 3. A purchase in dollars is refused: the token only covers EUR
# One budget counts one currency. Adding dollars to euros would make the total meaningless.
$ agent buy --merchant bookshop --item "paperback" --amount 800 --currency USD
agent: buy 'paperback' from bookshop for 8.00 USD
DENIED  capability_denied
decision 87c2d500-03d1-4b1d-96cc-672823bf2a5a

== 4. A purchase above 25.00 EUR is held until a person approves it
$ agent buy --merchant audio-shop --item "headphones" --amount 4000
agent: buy 'headphones' from audio-shop for 40.00 EUR
APPROVAL REQUIRED
approval b122ec71-a446-4213-9556-c87be0708bfd
expires  2026-11-29T08:58:10.914079012Z
decision 2445526c-cec3-45de-a579-c1d87a157793
agent: waiting for a person; run the identical purchase again once it is granted
# Nothing reached the payments server. The person sees the exact call, then approves it.
$ attenuo approval show "$APPROVAL"
approval   b122ec71-a446-4213-9556-c87be0708bfd
state      pending
call       payments/purchase
arguments  {"amount":4000,"currency":"EUR","item":"headphones","merchant":"audio-shop"}
call hash  faa63afd34ccfa97ba3157dd2d4a0b739fe4c0f1f2d2318f28e6ef6e7e9eb23d
user       alice (https://idp.example)
agents     shopper
run        a0ea2814-e335-40cf-a532-2142bb490e59
lease      a0ea2814-e335-40cf-a532-2142bb490e59
labels     none
created    2026-11-29T08:56:10.914079012Z
expires    2026-11-29T08:58:10.914079012Z
$ attenuo approval grant "$APPROVAL"
approval   b122ec71-a446-4213-9556-c87be0708bfd
state      granted
call       payments/purchase
arguments  {"amount":4000,"currency":"EUR","item":"headphones","merchant":"audio-shop"}
call hash  faa63afd34ccfa97ba3157dd2d4a0b739fe4c0f1f2d2318f28e6ef6e7e9eb23d
user       alice (https://idp.example)
agents     shopper
run        a0ea2814-e335-40cf-a532-2142bb490e59
lease      a0ea2814-e335-40cf-a532-2142bb490e59
labels     none
created    2026-11-29T08:56:10.914079012Z
expires    2026-11-29T08:58:10.914079012Z
decided    2026-11-29T08:56:10.953195095Z by urn:attenuo:admin (operator, admin_token)
# The agent sends the identical purchase again: it goes through, once.
$ agent buy --merchant audio-shop --item "headphones" --amount 4000
agent: buy 'headphones' from audio-shop for 40.00 EUR
ALLOWED
decision c6f93a57-b78f-4b99-a19a-bb4d1f6dab1a
upstream {"amount": 4000, "currency": "EUR", "item": "headphones", "merchant": "audio-shop", "order": "fake-order-0003", "status": "fake: nothing was charged"}

== 5. Another large purchase is held, and this time the person declines it
$ agent buy --merchant ticket-office --item "concert ticket" --amount 3000
agent: buy 'concert ticket' from ticket-office for 30.00 EUR
APPROVAL REQUIRED
approval 1929fccc-3916-4376-b0c0-dfdc3d89056d
expires  2026-11-29T08:58:11.146933053Z
decision 487e2eae-4074-4cd5-b887-544592f27b06
agent: waiting for a person; run the identical purchase again once it is granted
$ attenuo approval decline "$APPROVAL2"
approval   1929fccc-3916-4376-b0c0-dfdc3d89056d
state      declined
call       payments/purchase
arguments  {"amount":3000,"currency":"EUR","item":"concert ticket","merchant":"ticket-office"}
call hash  ef278db0666f4a9a585771e28584be069e75c27c57e235ee13f2bdf117d13476
user       alice (https://idp.example)
agents     shopper
run        a0ea2814-e335-40cf-a532-2142bb490e59
lease      a0ea2814-e335-40cf-a532-2142bb490e59
labels     none
created    2026-11-29T08:56:11.146933053Z
expires    2026-11-29T08:58:11.146933053Z
decided    2026-11-29T08:56:11.174790535Z by urn:attenuo:admin (operator, admin_token)
# The agent sends the same purchase again. It does not go through: it is held again, as a
# new request that a person would have to approve. A held or declined purchase costs no budget.
$ agent buy --merchant ticket-office --item "concert ticket" --amount 3000
agent: buy 'concert ticket' from ticket-office for 30.00 EUR
APPROVAL REQUIRED
approval 512fecdd-a5a5-4851-9f12-bb8359c6910b
expires  2026-11-29T08:58:11.24431894Z
decision 16ed9817-7c3c-4103-8041-e41abb2961c7
agent: waiting for a person; run the identical purchase again once it is granted
# The declined request stays declined. Nothing reached the payments server.
$ attenuo approval list --chain-id "$RUN"
512fecdd-a5a5-4851-9f12-bb8359c6910b  pending            payments/purchase  run a0ea2814-e335-40cf-a532-2142bb490e59  expires 2026-11-29T08:58:11.24431894Z
1929fccc-3916-4376-b0c0-dfdc3d89056d  declined           payments/purchase  run a0ea2814-e335-40cf-a532-2142bb490e59  expires 2026-11-29T08:58:11.146933053Z
b122ec71-a446-4213-9556-c87be0708bfd  consumed           payments/purchase  run a0ea2814-e335-40cf-a532-2142bb490e59  expires 2026-11-29T08:58:10.914079012Z

== 6. The agent spends the rest of the budget in purchases that need no approval
$ agent buy --merchant bookshop --item "atlas" --amount 2500
agent: buy 'atlas' from bookshop for 25.00 EUR
ALLOWED
decision 01f3f104-8f03-4a38-8828-6b5d08993278
upstream {"amount": 2500, "currency": "EUR", "item": "atlas", "merchant": "bookshop", "order": "fake-order-0004", "status": "fake: nothing was charged"}
$ agent buy --merchant coffee-roaster --item "filter papers" --amount 1500
agent: buy 'filter papers' from coffee-roaster for 15.00 EUR
ALLOWED
decision 1a0a45ea-dd3a-4ed5-ae6f-1c4f858925ba
upstream {"amount": 1500, "currency": "EUR", "item": "filter papers", "merchant": "coffee-roaster", "order": "fake-order-0005", "status": "fake: nothing was charged"}
# 1200 + 800 + 4000 + 2500 + 1500 = 10000 cents. The budget is used up:
$ attenuo lease tree "$RUN"
root lease (no ancestors)
a0ea2814-e335-40cf-a532-2142bb490e59  shopper  active, expires 2026-11-29T09:01:10.42136674Z  issued #1
     limit payments/purchase sum amount 10000/10000 (0 left)
would revoke 1 lease(s) if revoked now

== 7. Once the budget is used up, further purchases are refused
$ agent buy --merchant coffee-roaster --item "one espresso" --amount 100
agent: buy 'one espresso' from coffee-roaster for 1.00 EUR
DENIED  budget_exhausted
decision a93c4f03-8a99-493f-ab23-01c72d6c76c8
limit    sum amount: used 10000 of 10000
# A large purchase is refused the same way, before any approval is asked for:
# an approval lets one call past the policy, never past the budget.
$ agent buy --merchant audio-shop --item "speaker" --amount 3000
agent: buy 'speaker' from audio-shop for 30.00 EUR
DENIED  budget_exhausted
decision b100df6a-526b-4218-8b23-d0c1268f1db8
limit    sum amount: used 10000 of 10000

== 8. The audit log has every step, and its hash chain checks out
$ attenuo audit tail -n 50
#1    2026-11-29T08:56:10.42136674Z  ALLOW attenuo/token.root  shopper for alice  reason=token_issued  id=66528cd9-4993-4455-920b-095715d4f9ca
#2    2026-11-29T08:56:10.42136674Z  ALLOW attenuo/admin.root_token  by urn:attenuo:admin  reason=admin_action  id=92d2074a-9b7d-4088-a7f1-b8b5be8a3155
#3    2026-11-29T08:56:10.533424614Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=bc1d4b3a-156a-4690-b246-6c0f593f951e
#4    2026-11-29T08:56:10.583847621Z  tool_result  payments/purchase  shopper for alice  decision=bc1d4b3a-156a-4690-b246-6c0f593f951e  label=trusted size=230  id=e417a138-9ae2-4e4d-acd7-0a3548c7a95a
#5    2026-11-29T08:56:10.685904358Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=50dfed7f-f6c9-4549-8f93-9dc7962f6767
#6    2026-11-29T08:56:10.731755699Z  tool_result  payments/purchase  shopper for alice  decision=50dfed7f-f6c9-4549-8f93-9dc7962f6767  label=trusted size=223  id=c260254e-2db4-4fd5-9bb7-750a0f554982
#7    2026-11-29T08:56:10.81459156Z  DENY  payments/purchase  shopper for alice  reason=capability_denied  id=87c2d500-03d1-4b1d-96cc-672823bf2a5a
#8    2026-11-29T08:56:10.914079012Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=2445526c-cec3-45de-a579-c1d87a157793
#9    2026-11-29T08:56:10.914079012Z  approval_request  payments/purchase  shopper for alice  decision=2445526c-cec3-45de-a579-c1d87a157793  approval=b122ec71-a446-4213-9556-c87be0708bfd expires=2026-11-29T08:58:10.914079012Z  id=ebc8ef67-cd58-4619-b71b-7d0899d519a2
#10   2026-11-29T08:56:10.953195095Z  approval_grant  payments/purchase  shopper for alice  decision=2445526c-cec3-45de-a579-c1d87a157793  approval=b122ec71-a446-4213-9556-c87be0708bfd outcome=grant by=operator  id=a388c7be-f5eb-4d03-9590-00d70b66a559
#11   2026-11-29T08:56:11.019818365Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=c6f93a57-b78f-4b99-a19a-bb4d1f6dab1a
#12   2026-11-29T08:56:11.067801441Z  tool_result  payments/purchase  shopper for alice  decision=c6f93a57-b78f-4b99-a19a-bb4d1f6dab1a  label=trusted size=227  id=34193578-6ebc-4743-82a4-6f0334400297
#13   2026-11-29T08:56:11.146933053Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=487e2eae-4074-4cd5-b887-544592f27b06
#14   2026-11-29T08:56:11.146933053Z  approval_request  payments/purchase  shopper for alice  decision=487e2eae-4074-4cd5-b887-544592f27b06  approval=1929fccc-3916-4376-b0c0-dfdc3d89056d expires=2026-11-29T08:58:11.146933053Z  id=38d99765-34cc-4d1f-914d-eb1d1a8fa438
#15   2026-11-29T08:56:11.174790535Z  approval_grant  payments/purchase  shopper for alice  decision=487e2eae-4074-4cd5-b887-544592f27b06  approval=1929fccc-3916-4376-b0c0-dfdc3d89056d outcome=decline by=operator  id=27e23105-e311-424b-bf45-ec6d50b33c4a
#16   2026-11-29T08:56:11.24431894Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=16ed9817-7c3c-4103-8041-e41abb2961c7
#17   2026-11-29T08:56:11.24431894Z  approval_request  payments/purchase  shopper for alice  decision=16ed9817-7c3c-4103-8041-e41abb2961c7  approval=512fecdd-a5a5-4851-9f12-bb8359c6910b expires=2026-11-29T08:58:11.24431894Z  id=354089cc-4a30-4701-a0b7-e8bea30d9af8
#18   2026-11-29T08:56:11.343099671Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=01f3f104-8f03-4a38-8828-6b5d08993278
#19   2026-11-29T08:56:11.387807945Z  tool_result  payments/purchase  shopper for alice  decision=01f3f104-8f03-4a38-8828-6b5d08993278  label=trusted size=220  id=c2f88900-6b1d-40c1-bbcb-02c4010f8166
#20   2026-11-29T08:56:11.492106408Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=1a0a45ea-dd3a-4ed5-ae6f-1c4f858925ba
#21   2026-11-29T08:56:11.539769004Z  tool_result  payments/purchase  shopper for alice  decision=1a0a45ea-dd3a-4ed5-ae6f-1c4f858925ba  label=trusted size=234  id=8e35b3c9-bbac-4384-b352-dae4e961fed4
#22   2026-11-29T08:56:11.643327134Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=a93c4f03-8a99-493f-ab23-01c72d6c76c8
#23   2026-11-29T08:56:11.719648656Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=b100df6a-526b-4218-8b23-d0c1268f1db8
$ attenuo audit verify
audit chain OK: 23 entries verified
checkpoints: none signed yet
# One record in full: the approved purchase, with the approval it used and the budget it drew on.
# Arguments are kept as a digest, not in clear; used_after is what the run had spent after it.
$ attenuo audit show --id "$APPROVED" --json
{
  "entry": {
    "seq": 11,
    "prev_hash": "3aec709d2f4e9389319f9ebd62634e8b2ecc4718bff78bac680a3cc577c5dcbf",
    "record": {
      "id": "c6f93a57-b78f-4b99-a19a-bb4d1f6dab1a",
      "at": "2026-11-29T08:56:11.019818365Z",
      "kind": "decision",
      "chain_id": "a0ea2814-e335-40cf-a532-2142bb490e59",
      "decision": "allow",
      "reason": "policy_allow",
      "originating_subject": "alice",
      "agents": [
        "shopper"
      ],
      "chain_depth": 1,
      "chain_digest": "f1bb44b7e6412249d0f9cfb96acf2e2f526c7631a5a3051891bf7ef19597370f",
      "leases": [
        "a0ea2814-e335-40cf-a532-2142bb490e59"
      ],
      "server": "payments",
      "tool": "purchase",
      "arguments_digest": "ba15ce9e2a13075cb83ae541cf749cc8741a23cf6f7ec299e42ff7db7357c57f",
      "policy_ids": [
        "permit_purchase"
      ],
      "approval": {
        "id": "b122ec71-a446-4213-9556-c87be0708bfd",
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
    "entry_hash": "256395193551d1008f1435cc33e4fd56126212169dbb857a60ca6d28c537f6d2"
  },
  "lease_states": [
    {
      "lease_id": "a0ea2814-e335-40cf-a532-2142bb490e59",
      "known": true,
      "active": true,
      "parent": null,
      "expires_at": "2026-11-29T09:01:10.42136674Z",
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
