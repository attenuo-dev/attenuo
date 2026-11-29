// Policy for the spend limit demo.
//
// The run's total budget is not here: it is a `sum` limit in the agent's token (config.toml,
// [[root_grants]]), which the server enforces before this policy is evaluated. This file decides
// each single purchase.
//
// Cedar denies by default. A purchase is permitted when it names a merchant and an amount.
// The amount is in cents and must be at least one cent. The currency is pinned to EUR by the
// token's own constraint, so the policy does not repeat it.
@id("permit_purchase")
permit(principal, action == Action::"payments/purchase", resource)
when {
    context.input has merchant &&
    context.input.merchant != "" &&
    context.input has amount &&
    context.input.amount >= 1
};

// A purchase above 25.00 EUR waits until a person approves that exact call: the forbid below
// turns the permit into a request for approval (JSON-RPC -32008), and a granted approval lets
// the identical retry through once. A declined approval lets nothing through. An approval never
// raises the run's budget: a purchase that does not fit what is left is refused first.
@id("ask_above_25_eur")
@obligation("approval")
forbid(principal, action == Action::"payments/purchase", resource)
when {
    context.input has amount &&
    context.input.amount > 2500 &&
    !context.approval.present
};

// Delegation chains deeper than three agents are almost always a bug or an attack.
@id("forbid_deep_chains")
forbid(principal, action, resource)
when { context.chain.depth > 3 };

// Tests for this file: policy_test.yaml, run with `attenuo policy test`.
