# Transcript

Output of `examples/spend-limit-demo/run.sh` from one real run. Ports, lease, approval and decision ids, hashes and timestamps differ on every run, and tokens are shortened for display. The payments server is fake: no money moved. The script exits non-zero if any step comes out differently, so it doubles as a smoke test.

```text

== Setup
# attenuo at http://127.0.0.1:46313 proxies a fake payments MCP server at port 46213 as 'payments'.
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
lease       a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
expires_in  900s
token       eyJ0eXAiOiJhdHRlbnVvK2p3...
$ printf "%s\n" "$SHOPPER" | attenuo token inspect - --verify
user alice  (issuer https://idp.example)
  authenticated 2026-11-29T13:31:50Z
└─ agent shopper  <- holds this token
     can   payments:purchase {currency == "EUR"} [sum(amount) <= 10000]
     until 2026-11-29T13:46:50Z (in 14m 59s)
     lease a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a

iss http://127.0.0.1:46313   aud attenuo   jti 2f4111f3-f5ee-49ed-86e6-57738fe28d35
kid 5V1C6WxII5k8i64s5Ywm1A   ou_kid 5V1C6WxII5k8i64s5Ywm1A
exp 2026-11-29T13:46:50Z (in 14m 59s)
may_act (absent): any authenticated agent may exchange this token
verified: signature, type, issuer, audience, expiry, chain
# The run's lease is its budget account. Nothing spent yet:
$ attenuo lease tree "$RUN"
root lease (no ancestors)
a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a  shopper  active, expires 2026-11-29T13:36:50.401136949Z  issued #1
     limit payments/purchase sum amount 0/10000 (10000 left)
would revoke 1 lease(s) if revoked now

== 2. Small purchases inside the budget go through
$ agent buy --merchant coffee-roaster --item "beans 1kg" --amount 1200
agent: buy 'beans 1kg' from coffee-roaster for 12.00 EUR
ALLOWED
decision 6e91e9bc-10e6-471f-abe2-7b19d0c2708e
upstream {"amount": 1200, "currency": "EUR", "item": "beans 1kg", "merchant": "coffee-roaster", "order": "fake-order-0001", "status": "fake: nothing was charged"}
$ agent buy --merchant bookshop --item "paperback" --amount 800
agent: buy 'paperback' from bookshop for 8.00 EUR
ALLOWED
decision bf321df8-f222-4d7f-85d9-a85843e85e46
upstream {"amount": 800, "currency": "EUR", "item": "paperback", "merchant": "bookshop", "order": "fake-order-0002", "status": "fake: nothing was charged"}

== 3. A purchase in dollars is refused: the token only covers EUR
# One budget counts one currency. Adding dollars to euros would make the total meaningless.
$ agent buy --merchant bookshop --item "paperback" --amount 800 --currency USD
agent: buy 'paperback' from bookshop for 8.00 USD
DENIED  capability_denied
decision 6b7e8773-da47-4f6e-ac07-1a6086bb51b5

== 4. A purchase above 25.00 EUR is held until a person approves it
$ agent buy --merchant audio-shop --item "headphones" --amount 4000
agent: buy 'headphones' from audio-shop for 40.00 EUR
APPROVAL REQUIRED
approval 1b47a91f-0a61-423c-b45e-447ebe0ee5fd
expires  2026-11-29T13:33:50.910138319Z
decision 3b21610a-e64b-45f6-84cd-f5014cb2a7d3
agent: waiting for a person; run the identical purchase again once it is granted
# Nothing reached the payments server. The person sees the exact call, then approves it.
# (labels: receipts are untrusted output by default, output labelling; this policy ignores it.)
$ attenuo approval show "$APPROVAL"
approval   1b47a91f-0a61-423c-b45e-447ebe0ee5fd
state      pending
call       payments/purchase
arguments  {"amount":4000,"currency":"EUR","item":"headphones","merchant":"audio-shop"}
call hash  faa63afd34ccfa97ba3157dd2d4a0b739fe4c0f1f2d2318f28e6ef6e7e9eb23d
user       alice (https://idp.example)
agents     shopper
run        a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
lease      a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
holder     any request of the hop (asked for without a DPoP key or certificate)
labels     payments/purchase (audit seq 4)
created    2026-11-29T13:31:50.910138319Z
expires    2026-11-29T13:33:50.910138319Z
$ attenuo approval grant "$APPROVAL"
approval   1b47a91f-0a61-423c-b45e-447ebe0ee5fd
state      granted
call       payments/purchase
arguments  {"amount":4000,"currency":"EUR","item":"headphones","merchant":"audio-shop"}
call hash  faa63afd34ccfa97ba3157dd2d4a0b739fe4c0f1f2d2318f28e6ef6e7e9eb23d
user       alice (https://idp.example)
agents     shopper
run        a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
lease      a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
holder     any request of the hop (asked for without a DPoP key or certificate)
labels     payments/purchase (audit seq 4)
created    2026-11-29T13:31:50.910138319Z
expires    2026-11-29T13:33:50.910138319Z
decided    2026-11-29T13:31:50.961461068Z by urn:attenuo:admin (operator, admin_token)
# The agent sends the identical purchase again: it goes through, once.
$ agent buy --merchant audio-shop --item "headphones" --amount 4000
agent: buy 'headphones' from audio-shop for 40.00 EUR
ALLOWED
decision ee0feafe-a0fc-4a88-a08e-f331aff4f070
upstream {"amount": 4000, "currency": "EUR", "item": "headphones", "merchant": "audio-shop", "order": "fake-order-0003", "status": "fake: nothing was charged"}

== 5. Another large purchase is held, and this time the person declines it
$ agent buy --merchant ticket-office --item "concert ticket" --amount 3000
agent: buy 'concert ticket' from ticket-office for 30.00 EUR
APPROVAL REQUIRED
approval 90a1cb3c-85f0-4806-adf2-3aa0834a622e
expires  2026-11-29T13:33:51.187974158Z
decision 8894fbac-8dc4-4da0-a44a-31aee95bb814
agent: waiting for a person; run the identical purchase again once it is granted
$ attenuo approval decline "$APPROVAL2"
approval   90a1cb3c-85f0-4806-adf2-3aa0834a622e
state      declined
call       payments/purchase
arguments  {"amount":3000,"currency":"EUR","item":"concert ticket","merchant":"ticket-office"}
call hash  ef278db0666f4a9a585771e28584be069e75c27c57e235ee13f2bdf117d13476
user       alice (https://idp.example)
agents     shopper
run        a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
lease      a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
holder     any request of the hop (asked for without a DPoP key or certificate)
labels     payments/purchase (audit seq 4)
created    2026-11-29T13:31:51.187974158Z
expires    2026-11-29T13:33:51.187974158Z
decided    2026-11-29T13:31:51.220960911Z by urn:attenuo:admin (operator, admin_token)
# The agent sends the same purchase again. It is refused at once, without asking the person
# again: config.toml sets [approvals] decline_blocks_retry_seconds = 600, so for 10 minutes
# after a decline the same purchase from the same agent is refused (approval_declined).
# A held, declined or refused purchase costs no budget.
$ agent buy --merchant ticket-office --item "concert ticket" --amount 3000
agent: buy 'concert ticket' from ticket-office for 30.00 EUR
DENIED  approval_declined
decision b765af1c-3e20-44ea-b0a2-df2e2a9a93d9
approval 90a1cb3c-85f0-4806-adf2-3aa0834a622e
blocked  until 2026-11-29T13:41:51.220960911Z
agent: a person declined this purchase; not asking again before then
# The refusal's audit record names the declined approval and when the block ends.
$ attenuo audit show --id "$BLOCKED"
#16   2026-11-29T13:31:51.292380061Z  DENY  payments/purchase  shopper for alice  reason=approval_declined  id=b765af1c-3e20-44ea-b0a2-df2e2a9a93d9
kind        decision
chain       a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
policies    ask_above_25_eur
declined    approval 90a1cb3c-85f0-4806-adf2-3aa0834a622e: asking again for this call is blocked until 2026-11-29T13:41:51.220960911Z
hash        9f2327c0f5d9c81ddeae0bd10090b7262a2adb7a9314eed02b8c9d7d146cf9ba
prev hash   6b21a237141e36a9baf2b54cff2cb308a09418d746bd2cd2232f405cba5adae9
leases      (root first, as the registry sees them now)
  a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a  active, expires 2026-11-29T13:36:50.401136949Z
checkpoint  none yet: the entry is newer than every checkpoint, only the hash chain covers it
policy      not reloaded since this entry
# No new approval was opened: the run has the used one and the declined one, nothing pending.
$ attenuo approval list --chain-id "$RUN"
90a1cb3c-85f0-4806-adf2-3aa0834a622e  declined           payments/purchase  run a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a  expires 2026-11-29T13:33:51.187974158Z  holder none
1b47a91f-0a61-423c-b45e-447ebe0ee5fd  consumed           payments/purchase  run a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a  expires 2026-11-29T13:33:50.910138319Z  holder none

== 6. The agent spends the rest of the budget in purchases that need no approval
$ agent buy --merchant bookshop --item "atlas" --amount 2500
agent: buy 'atlas' from bookshop for 25.00 EUR
ALLOWED
decision ca37245a-f61f-4440-86c0-7ea2ddaa29d8
upstream {"amount": 2500, "currency": "EUR", "item": "atlas", "merchant": "bookshop", "order": "fake-order-0004", "status": "fake: nothing was charged"}
$ agent buy --merchant coffee-roaster --item "filter papers" --amount 1500
agent: buy 'filter papers' from coffee-roaster for 15.00 EUR
ALLOWED
decision f0a7689e-c498-44b3-b4af-e7900ffb1103
upstream {"amount": 1500, "currency": "EUR", "item": "filter papers", "merchant": "coffee-roaster", "order": "fake-order-0005", "status": "fake: nothing was charged"}
# 1200 + 800 + 4000 + 2500 + 1500 = 10000 cents. The budget is used up:
$ attenuo lease tree "$RUN"
root lease (no ancestors)
a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a  shopper  active, expires 2026-11-29T13:36:50.401136949Z  issued #1
     limit payments/purchase sum amount 10000/10000 (0 left)
would revoke 1 lease(s) if revoked now

== 7. Once the budget is used up, further purchases are refused
$ agent buy --merchant coffee-roaster --item "one espresso" --amount 100
agent: buy 'one espresso' from coffee-roaster for 1.00 EUR
DENIED  budget_exhausted
decision aba00c71-f611-43d4-b4c8-6a8833ca2615
limit    sum amount: used 10000 of 10000
# A large purchase is refused the same way, before any approval is asked for:
# an approval lets one call past the policy, never past the budget.
$ agent buy --merchant audio-shop --item "speaker" --amount 3000
agent: buy 'speaker' from audio-shop for 30.00 EUR
DENIED  budget_exhausted
decision 657edec4-ba89-4f79-b26e-09e8933f8b2e
limit    sum amount: used 10000 of 10000
# The refusal's audit record names the limit that refused it and what the purchase asked for:
# the run's own budget (hop 0), capability 0 of the token, the sum over amount.
$ attenuo audit show --id "$REFUSED"
#22   2026-11-29T13:31:51.76173813Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=657edec4-ba89-4f79-b26e-09e8933f8b2e
kind        decision
chain       a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a
refused by  hop 0 cap 0  sum amount: 10000 of 10000 used, the call asked for 3000
hash        8c17a350247b4abb2d8d0da01d24b1cecc6fcf70406a85f0732e48c59f2337eb
prev hash   aee2324b11d559607ac046c40c16b64b4d6f3480b8320f092dce294768e35d6f
leases      (root first, as the registry sees them now)
  a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a  active, expires 2026-11-29T13:36:50.401136949Z
checkpoint  none yet: the entry is newer than every checkpoint, only the hash chain covers it
policy      not reloaded since this entry

== 8. The audit log has every step, and its hash chain checks out
$ attenuo audit tail -n 50
#1    2026-11-29T13:31:50.401136949Z  ALLOW attenuo/token.root  shopper for alice  reason=token_issued  id=49431ef2-bfcd-46d1-b3b6-372aacd37a5e
#2    2026-11-29T13:31:50.401136949Z  ALLOW attenuo/admin.root_token  by urn:attenuo:admin  reason=admin_action  id=3adb52aa-0713-4528-b3be-ab3f7c233ec6
#3    2026-11-29T13:31:50.535233779Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=6e91e9bc-10e6-471f-abe2-7b19d0c2708e
#4    2026-11-29T13:31:50.583839292Z  tool_result  payments/purchase  shopper for alice  decision=6e91e9bc-10e6-471f-abe2-7b19d0c2708e  label=untrusted size=230  id=f02f1edc-4f49-422d-8fcf-be80764c6bd0
#5    2026-11-29T13:31:50.673696485Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=bf321df8-f222-4d7f-85d9-a85843e85e46
#6    2026-11-29T13:31:50.719956403Z  tool_result  payments/purchase  shopper for alice  decision=bf321df8-f222-4d7f-85d9-a85843e85e46  label=untrusted size=223  id=4ea41700-c960-4637-be40-03298edfe4de
#7    2026-11-29T13:31:50.822371563Z  DENY  payments/purchase  shopper for alice  reason=capability_denied  id=6b7e8773-da47-4f6e-ac07-1a6086bb51b5
#8    2026-11-29T13:31:50.910138319Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=3b21610a-e64b-45f6-84cd-f5014cb2a7d3
#9    2026-11-29T13:31:50.910138319Z  approval_request  payments/purchase  shopper for alice  decision=3b21610a-e64b-45f6-84cd-f5014cb2a7d3  approval=1b47a91f-0a61-423c-b45e-447ebe0ee5fd expires=2026-11-29T13:33:50.910138319Z  id=ccdfe68f-4fb3-408d-917f-3cef9c16ed06
#10   2026-11-29T13:31:50.961461068Z  approval_grant  payments/purchase  shopper for alice  decision=3b21610a-e64b-45f6-84cd-f5014cb2a7d3  approval=1b47a91f-0a61-423c-b45e-447ebe0ee5fd outcome=grant by=operator  id=e77bca88-ce11-409a-8519-a097c6d9a652
#11   2026-11-29T13:31:51.055711274Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=ee0feafe-a0fc-4a88-a08e-f331aff4f070
#12   2026-11-29T13:31:51.103774462Z  tool_result  payments/purchase  shopper for alice  decision=ee0feafe-a0fc-4a88-a08e-f331aff4f070  label=untrusted size=227  id=788a33c2-1cd8-4d33-9a12-afa9fce894e2
#13   2026-11-29T13:31:51.187974158Z  DENY  payments/purchase  shopper for alice  reason=approval_required  id=8894fbac-8dc4-4da0-a44a-31aee95bb814
#14   2026-11-29T13:31:51.187974158Z  approval_request  payments/purchase  shopper for alice  decision=8894fbac-8dc4-4da0-a44a-31aee95bb814  approval=90a1cb3c-85f0-4806-adf2-3aa0834a622e expires=2026-11-29T13:33:51.187974158Z  id=15ced6a0-a42d-4a92-8c08-66b90a219722
#15   2026-11-29T13:31:51.220960911Z  approval_grant  payments/purchase  shopper for alice  decision=8894fbac-8dc4-4da0-a44a-31aee95bb814  approval=90a1cb3c-85f0-4806-adf2-3aa0834a622e outcome=decline by=operator  id=4110f19a-7d5a-4361-829c-668897154bac
#16   2026-11-29T13:31:51.292380061Z  DENY  payments/purchase  shopper for alice  reason=approval_declined  id=b765af1c-3e20-44ea-b0a2-df2e2a9a93d9
#17   2026-11-29T13:31:51.406821036Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=ca37245a-f61f-4440-86c0-7ea2ddaa29d8
#18   2026-11-29T13:31:51.451833786Z  tool_result  payments/purchase  shopper for alice  decision=ca37245a-f61f-4440-86c0-7ea2ddaa29d8  label=untrusted size=220  id=d4153037-ac69-4c94-a50d-eb9cde3a686b
#19   2026-11-29T13:31:51.531087272Z  ALLOW payments/purchase  shopper for alice  reason=policy_allow  id=f0a7689e-c498-44b3-b4af-e7900ffb1103
#20   2026-11-29T13:31:51.575712875Z  tool_result  payments/purchase  shopper for alice  decision=f0a7689e-c498-44b3-b4af-e7900ffb1103  label=untrusted size=234  id=0886e1f8-3655-494a-80ec-f624d4935607
#21   2026-11-29T13:31:51.671131999Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=aba00c71-f611-43d4-b4c8-6a8833ca2615
#22   2026-11-29T13:31:51.76173813Z  DENY  payments/purchase  shopper for alice  reason=budget_exhausted  id=657edec4-ba89-4f79-b26e-09e8933f8b2e
$ attenuo audit verify
audit chain OK: 22 entries verified
checkpoints: none signed yet
# One record in full: the approved purchase, with the approval it used and the budget it drew on.
# Arguments are kept as a digest, not in clear; used_after is what the run had spent after it.
$ attenuo audit show --id "$APPROVED" --json
{
  "entry": {
    "seq": 11,
    "prev_hash": "187881a13905965c0965562e196eb241478ff9a30b67eeed934f40a36c22defe",
    "record": {
      "id": "ee0feafe-a0fc-4a88-a08e-f331aff4f070",
      "at": "2026-11-29T13:31:51.055711274Z",
      "kind": "decision",
      "chain_id": "a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a",
      "decision": "allow",
      "reason": "policy_allow",
      "originating_subject": "alice",
      "agents": [
        "shopper"
      ],
      "chain_depth": 1,
      "chain_digest": "c177fdd57bc57706d829b23c06061d96f765f064b133b2902c10e997e11f2b2f",
      "leases": [
        "a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a"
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
        "id": "1b47a91f-0a61-423c-b45e-447ebe0ee5fd",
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
    "entry_hash": "a3468fbc17e1d6bcdc06bfdcc2db9e7272e6ffe8d953c1f4aa401a1c092cfc87"
  },
  "lease_states": [
    {
      "lease_id": "a98277b4-a558-4ff7-a6bb-7f1cf5dbcf4a",
      "known": true,
      "active": true,
      "parent": null,
      "expires_at": "2026-11-29T13:36:50.401136949Z",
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
