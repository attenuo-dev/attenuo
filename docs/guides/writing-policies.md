# Writing and testing policies

attenuo decides every tool call in two stages. First the **capability stage**: the call must be covered by the capabilities of the agent making it (the last hop of the delegation chain). Then the **Cedar stage**: your policies get a vote. Cedar denies by default, so a call is allowed only if at least one `permit` matches and no `forbid` does.

Policies can only narrow what the chain already grants. A `permit` never adds a capability the token lacks. That is the point: the token says what the user delegated, the policy says what the operator will tolerate on top of that.

This guide covers the request shape, the tool catalog, common patterns, and how to test policies offline and in CI. The reference for the request is the [`attenuo-policy` crate docs](https://github.com/attenuo-dev/attenuo/blob/main/crates/attenuo-policy/src/lib.rs); the design is in [RFC-0001](../spec/rfc-0001-attenuo.md).

## The request

Every call becomes one Cedar request.

| Part | Value |
| --- | --- |
| `principal` | `Agent::"<id>"`, the last hop of the chain |
| `action` | `Action::"<server>/<tool>"`, a member of `Action::"invoke"` |
| `resource` | `Tool::"<server>/<tool>"`, which is `in Server::"<server>"` |
| `context.input` | the call's arguments, verbatim |
| `context.originating_user` | `subject`, `issuer`, `authenticated_at_unix`, `attributes` (`mfa`, `roles`, `tenant`, `email`, plus whatever `[policy] user_attributes` declares) |
| `context.chain` | `depth`, `agents` (root first), `root_agent`, `leases` |
| `context.session_id` | present only if the call carries one |
| `context.now_unix` | evaluation time, unix seconds |
| `context.session` | output labels of the delegation run: `tainted` (bool) and `tainted_by` (set of `"<server>/<tool>"`), see [Asking for approval after untrusted output](#asking-for-approval-after-untrusted-output); and `index_incomplete` (bool), see [When a run has read more than the server indexed](#when-a-run-has-read-more-than-the-server-indexed) |
| `context.args_contain_untrusted`, `context.untrusted_args` | on a tainted run, for every call if some loaded policy reads either attribute and otherwise for a destructive call: whether an argument copies a value or span of an untrusted result of the run, and the names of those arguments (an argument pinned by an `equals` or `one_of` constraint never counts); `false` and an empty set otherwise. See [Asking only when an argument copies untrusted output](#asking-only-when-an-argument-copies-untrusted-output) |
| `context.untrusted_outbound` | `true` when one of the arguments in `context.untrusted_args` is one the catalog marks `outbound`; see [Outbound arguments](#outbound-arguments) |
| `context.approval` | `present` (bool) and `by` (`"user"`, `"operator"`, or `""` without an approval): whether this call carries a granted approval for its exact hash; see [Asking for approval after untrusted output](#asking-for-approval-after-untrusted-output) |
| `context.budget` | what the token's run limits matching this call have left: `limited` (bool), `calls_remaining`, `amount_remaining` (Long; the largest Long when no such limit applies) and `destination_new` (bool); see [Run limits](#run-limits) |
| `context.usage` | the delegation run's usage of this tool so far, for a destructive tool or one with an `outbound` input: `calls` (allowed calls by any hop), `amount` (the catalog's `amount` input summed over them) and `destination_seen` (bool); zero and false for other tools. `user_window.hour` and `user_window.day` (each `{calls, amount}`) are the same tool's usage by every run of the originating user in the current UTC hour and day. See [Limits over run usage](#limits-over-run-usage) and [Limits per user across runs](#limits-per-user-across-runs) |

The action names the server as well as the tool. `action == Action::"github/read_file"` matches `read_file` on the upstream mounted as `github` and nothing else: a second upstream that also has a `read_file` tool (a malicious one, say) is not covered by that permit. To write a rule for every tool of one server, use the resource: `resource in Server::"github"`. To write one for every tool everywhere, leave `action` unconstrained or use `action in Action::"invoke"`.

The principal is an `Agent`, and an agent is `in` the originating `User` and in every earlier agent of the chain. So `principal in User::"alice"` and `principal in Agent::"planner"` both work, the latter matching `planner` and anything it delegated to. The `User` id is the user's `sub` alone, without the issuer: when the server trusts more than one issuer, read [Users with the same `sub` at two issuers](#users-with-the-same-sub-at-two-issuers).

`resource` carries `readonly`, `sensitive`, `destructive` and `outbound`, taken from the catalog (below). `principal.chain_depth` is the 1-based position of the agent in the chain.

Five things trip people up:

- **Null and missing values.** Cedar has no `null`. Null arguments are dropped, and optional attributes must be guarded: `context.input has repo && context.input.repo like "acme/*"`. A policy that reads a missing attribute raises an evaluation error, and attenuo then denies the call with `policy_error` rather than trusting a half-evaluated set.
- **Action names are exact.** `Action::"github/read_*"` is not valid. To say "every read-only tool", tag tools in the catalog and test `resource.readonly`.
- **Nesting has a bound.** A policy may be nested at most 256 levels deep. Brackets inside brackets, a `!`, an `if` and an attribute access each add a level, and so does each term of a chain of `&&`, `||` or `+`. A deeper policy is refused at load, at a reload and by `attenuo policy lint`, with its depth in the message. To compare with many values, write `["a", "b"].contains(x)` and not `x == "a" || x == "b"`: a set may have any number of members.
- **`is .. in` repeats its left side.** `x is T in y` means `x is T && x in y`, so what is in `x` is worked out twice, and four times when `x` has such a test itself, as in `(if principal is Agent in User::"a" then .. else ..) is Agent in User::"b"`. A policy with more than four inside each other is refused at load, at a reload and by `attenuo policy lint`. Any number may stand beside each other.
- **Actions name their server.** `Action::"read_file"` on its own (a *bare* action, the form before 2026-10-23) is rejected: it fails validation, and `attenuo policy lint` reports it as `error[actions]` with the line to fix. See [Migrating from bare actions](#migrating-from-bare-actions).
- **Give every policy an `@id`.** That id is what appears in audit records and in test reports. Without it Cedar names policies `policy0`, `policy1`, ... by position, which changes when you reorder the file.

### Users with the same `sub` at two issuers

`User::"alice"` is the user whose `sub` is `alice`. The issuer is not part of the id. With one trusted issuer that is one person. When the server trusts more than one issuer (two `[[idps]]` entries, or an `[[idps]]` entry and a `[[wag_issuers]]` entry, with different `issuer` values), two different people with the same `sub` at two issuers are the same `User` to a policy, and `principal in User::"alice"` matches both.

To mean one issuer's user, check the issuer as well. It is in `context.originating_user.issuer` (and in the `User` entity's `issuer` attribute):

```cedar
@id("alice_reads")
permit(principal in User::"alice", action == Action::"github/read_file", resource)
when { context.originating_user.issuer == "https://idp.example.com" };
```

`attenuo policy lint --config server.toml` warns on every `User::"<sub>"` (stage `users`) when the config trusts more than one issuer, and `attenuo policy check` does the same against the running server. It does not warn in a policy statement that reads the issuer: `context.originating_user.issuer`, also written `context["originating_user"]["issuer"]`, or the `issuer` of a `User` entity (`User::"alice".issuer`), as in the example above. This is checked per statement, so another policy in the same file without the check is still warned. The lint only looks for the read, not for what the policy does with it: a statement that reads the issuer in a way that does not pin it, such as `context.originating_user.issuer != ""`, is not warned either. `principal.issuer` does not count: the principal is an `Agent`, which has no `issuer`. The warning does not change the exit code. [Per-user windows](#limits-per-user-across-runs) are not affected: they key on the issuer and the `sub` together.

## The catalog

The catalog declares the tools your upstream servers expose and what is true of them. It lives in the server config:

```toml
[policy.catalog.github.read_file]
readonly = true
inputs = { repo = "string", path = "string" }

[policy.catalog.github.create_issue]
inputs = { repo = "string", title = "string" }

[policy.catalog.github.delete_repo]
sensitive = true
inputs = { repo = "string" }

[policy.catalog.bank.get_balance]
readonly = true
output = "trusted"
```

It does three jobs:

1. **Tool attributes** (`readonly`, `sensitive`, `destructive`) become `resource.readonly`, `resource.sensitive` and `resource.destructive`. `destructive` defaults to the opposite of `readonly`. `outbound` names the arguments whose value is delivered to a party it names, and `resource.outbound` is true when it names any (see [Outbound arguments](#outbound-arguments)). `output` (`untrusted` by default, or `trusted`) says whether the tool's results taint the run; it is not a Cedar attribute. A tool that is not in the catalog is denied before Cedar runs, with reason `tool_not_in_catalog`, unless `[policy] unknown_tools` is `sensitive` (evaluated as `sensitive = true`) or `allow` (evaluated as neither, so a `forbid` keyed on `sensitive` silently skips it). Register every tool the server exposes (MCP `tools/list` is the natural source).
2. **Schema generation.** Each catalog entry becomes a declared action, `Action::"<server>/<tool>"`, and each `inputs` entry a typed, optional attribute of `context.input`. Policies are validated against this schema at load time, so a typo in an argument name or a comparison of a string to a number fails the load instead of misbehaving on a call. A policy that names `Action::"github/x"` validates only if the catalog has a tool `x` under `github`. Argument types are `string`, `long`, `bool`, `decimal`, or `{ set = "string" }`. A `decimal` argument is Cedar's `decimal` type, for amounts with a fraction: `inputs = { amount = "decimal" }` and `context.input.amount.lessThan(decimal("100.0"))`. Cedar has no `<` on decimals, so use `lessThan`, `lessThanOrEqual`, `greaterThan` and `greaterThanOrEqual`.
3. **Argument types on every call.** Evaluation itself is schema-free, so the types are also checked on each call, before Cedar: a present, non-null argument of another type than declared (a number where `repo` is a `string`, a single string where a set is declared, `2.5` for a `long`) is denied with reason `input_type_mismatch`, whether or not a policy reads it. Integral numbers, `5.0` included, count as `long`, as Cedar sees them. For a `decimal`, any number with at most 4 fractional digits counts, whole or not (`100` is `decimal("100.0")`); `12.34567`, a number beyond Cedar's range and a numeric string are refused. Nothing is coerced or rounded, except by the JSON parse itself: a number with more digits than a double holds (more than 15 significant digits) is the nearest double, which is also what the upstream is sent. Arguments the catalog declares no type for are not checked, and so are all arguments of a tool evaluated under `unknown_tools = "sensitive"` or `"allow"`. They reach Cedar as sent, except numbers. A whole number in the range of a Cedar `long` (-2^63 to 2^63 - 1) is a `long` however it is written: `5`, `5.0` and `5e0` are the same value to a policy, and so are `1000000000000000` and `1e15`. A number with a fraction is a Cedar `decimal` rounded (not truncated) to 4 fractional digits: `12.34567` is `decimal("12.3457")`, and `0.00001` is `decimal("0.0000")`. A number with a fraction whose magnitude is above 922337203685477 (the `decimal` range), and a number outside the `long` range, is a string, and its text depends on how it was written: `10000000000000000000` is `"10000000000000000000"` but `1e19` is `"1e+19"`, and `1e300` is `"1e+300"`. A number written with a fraction or an exponent, or an integer beyond 64 bits, is read as the nearest double first, so above 2^53 (9007199254740992) its value can change: `9007199254740993` is that `long`, but `9007199254740993.0` is the `long` 9007199254740992. The upstream is still sent the number as it was parsed, so a policy can compare a value other than the one the tool gets, and one argument can be a `long` in one call and a `decimal` in the next, where comparing a `decimal` with `>` is an evaluation error (`policy_error`). Declare a type for every input a policy compares: a declared `decimal` is never rounded, and a declared `long` refuses a fraction. Before this check a mistyped argument that a policy read ended as `policy_error`, and one that no policy read went to the upstream.

Write argument names exactly as the tool declares them, in the catalog, in capability constraints and limits, and in policies. Every check reads an argument by its exact name, while an MCP server written in Go with `encoding/json` matches names without regard to case: it reads `Path` as its `path`. So a call whose argument name differs only in case from a name the decision reads for that tool (in its catalog entry, in a constraint or limit of a capability that covers it, or under `context.input` or in a `context.untrusted_args` test of any loaded policy) is denied before the capability stage with reason `argument_case_mismatch`; the exact name passes. A name nothing reads is not checked, since attenuo has no schema of the tool, so declare in `inputs` the arguments your policies and limits are about. An argument name, or a member name inside an argument, of more than 1,024 bytes is denied before every other check of its arguments, with reason `argument_name_too_long`; a catalog entry cannot declare one that long either.

Argument values are compared as they are, too: `"prod"` with a NUL character (U+0000) after it is not `"prod"` to a capability constraint or to `context.input.env == "prod"`, but a program that reads it as a C string, a terminal or a log viewer may treat it as `prod`. So a call is denied before the capability stage with reason `argument_control_character` when a string anywhere in its arguments, or a member name anywhere in them, holds a control character: U+0000 to U+001F except tab, line feed and carriage return, U+007F, and U+0080 to U+009F. This holds for every tool, declared inputs and undeclared ones alike, on the proxy, the gateway route and AuthZEN. A tool that takes raw text (keystrokes for a terminal, say) names the inputs that may carry them in its catalog entry, `allow_control_characters = ["keys"]`; the string values under such an input are then not looked at, at any depth, while member names still are. Characters that format text (bidi controls such as U+202E, zero-width characters, the line and paragraph separators U+2028 and U+2029) are not refused: text in many languages holds them, and a policy still sees them, so `"prod\u202e"` does not equal `"prod"`.

Server names (the `[[upstreams]]` names and the catalog's server keys) and tool names may not contain `/`, so `"<server>/<tool>"` always splits one way. The one exception is on the tool side: the proxy authorizes MCP methods other than `tools/call` under their method name (`resources/read`, `prompts/get`), so those catalog entries are `[policy.catalog.github."resources/read"]` and their action is `Action::"github/resources/read"`. A `tools/call` can never carry a `/` in its tool name, so a tool cannot pose as one of these methods. The server refuses to start with a catalog entry that breaks these rules.

### User attributes

The schema declares four optional attributes of `context.originating_user.attributes`: `mfa` (bool), `roles` (set of strings), `tenant` (string) and `email` (string). A policy that tests any other attribute, `groups` for example, is reported as impossible when it loads (a validation warning in the server log and in `attenuo policy lint`), because the validator has no such attribute to type-check. Declare the extra attributes in the config:

```toml
[policy]
user_attributes = { groups = "set<string>", department = "string" }
```

Types are `string`, `long`, `bool` and `set<T>` (for example `set<string>`); `decimal` is for catalog inputs only. The declarations are merged over the built-in four, so you can also re-type one of them. Then guard every use, since attributes are optional (this example also needs a `[policy.catalog.github.create_deployment]` entry):

```cedar
@id("platform_engineers_may_deploy")
permit(principal, action == Action::"github/create_deployment", resource)
when {
    context.originating_user.attributes has groups &&
    context.originating_user.attributes.groups.contains("platform") &&
    context.originating_user.attributes has department &&
    context.originating_user.attributes.department == "eng"
};
```

Declaring an attribute does not make it appear. The value comes from the verified IdP token: add the claim to `attribute_claims` in the `[[idps]]` entry (`groups` is there by default). If a token carries a value of a different type than declared, for example a string where you declared `set<string>`, attenuo denies the call before any policy runs, with reason `attribute_type_mismatch` (audited, and shown by `attenuo policy test`). Nothing is coerced. This matters because Cedar's `!=` across types is `true` without an error: `attributes.status != "suspended"` would otherwise permit `["suspended"]`. Still guard each use with `has` and prefer `.contains` and `like` over `!=` for exclusions. `attenuo policy lint --config server.toml` and `attenuo policy test` (when the test file's `catalog:` points at the server config) read `user_attributes` too, so tests and lint see the same schema as the server.

### A custom base schema

The schema has two parts: a base that declares the entity types (`User`, `Agent`, `Server`, `Tool` and their attributes; `attenuo_policy::DEFAULT_SCHEMA`, printed at the top of `attenuo policy lint --schema`), and the actions and context types generated from the catalog. You can replace the base with your own Cedar schema file, to declare an extra entity type your policies name or an optional attribute:

```toml
[policy]
schema_path = "config/base.cedarschema"
```

`attenuo policy test --schema-file F` and `attenuo policy lint --schema-file F` take the same file (and both read `schema_path` from the config they are given). The file must keep what attenuo builds every request from: the four entity types with every attribute of the default, each required and of the same type, `Agent in [User, Agent]` and `Tool in [Server]`. Start from the default and add to it. A type may have at most 64 levels: a record or a `Set` inside another is a level, and a type used by its name has the levels of its declaration. A type with a name may have at most 1,000 attributes. A file that drops or changes any of that is refused, by the server at start and by the CLI before any case runs, with the missing part named, for example `custom base schema: it does not declare the entity type(s) Server`. Leave actions out: they are generated, and a declared one with a generated name (`invoke`, `<server>/<tool>`) fails to parse.

The request data does not change: attenuo fills only the default attributes. Declare anything you add as optional (`owner?: String`) and guard it with `has`; a required attribute that is never filled makes every policy that reads it fail at evaluation, and the call is denied with `policy_error`.

### How large a schema may be

The schema is the base with the actions and context types that are generated from the catalog. What the engine keeps of it can be far larger than its text, so it has a size limit:

| What | At most |
|---|---|
| Entity types | 1,000 |
| Actions (each tool of the catalog is one) | 10,000 |
| Parts | 100,000 |
| Attributes, values and names in lists of one declaration | 10,000 |
| Words in the name of a namespace (`A::B` has two) | 20, with 1,000 bytes |
| Bytes of any other name (an input, an attribute, a type, an action, a value of an enumeration), with its quotes. The server and the name of a tool have at most 128 each | 1,000 |
| Pairs of an entity type or an action and a group it is in (`in [..]`), through other groups too | 100,000 |

Attributes, records, sets, annotations, values of an enumeration and names in a list are parts. They count once for each name that their declaration declares, so `entity A, B = { x: Long, y: Long };` has twice the parts of `entity A = { x: Long, y: Long };`. Each pair of a principal and a resource that an action applies to is a part, and so are each `::` and every 100 bytes of a long name or of the text of an annotation. The groups are counted after the text is parsed, all else before.

A tool of the catalog has about 20 parts, and one more for each input. A list or a decimal is two, a list of decimals three. So a catalog can have about 5,000 tools with no inputs, 4,200 with 5 each, or 3,500 with 10 each. The generated action `invoke` has every input name of the catalog once more, so all tools together can have about 9,900 different input names. 1,000 tools with 50 inputs each are within the limit when the inputs are strings, integers or booleans with no more names than that. A larger schema is refused at start, and `attenuo policy lint` says which number it is over.

## Patterns

All of these assume the catalog above. The banking examples use the `send_money` entry shown with them, and `merge_only_release_bot` below needs a `github.merge_pull_request` entry; without them `attenuo policy lint --config` reports the action as unrecognized.

### Read-only agents

Permit anything tagged read-only, for any agent and user. Everything else stays denied by default.

```cedar
@id("permit_readonly_tools")
permit(principal, action, resource)
when { resource.readonly };
```

To limit this to one agent or one server, add it to the head: `permit(principal in Agent::"researcher", action, resource in Server::"github") when { resource.readonly };`.

### Argument constraints

Constrain what a permitted tool may touch. Always guard with `has`:

```cedar
@id("read_file_public_repos_only")
permit(principal, action == Action::"github/read_file", resource)
when { context.input has repo && context.input.repo like "alice/public-*" };
```

This is the rule that stops the prompt-injected "read my private repo" in the [GitHub leak demo](https://github.com/attenuo-dev/attenuo/blob/main/examples/github-leak-demo/README.md), even though the token allows `read_file`. Prefer an allow-list (`permit ... when repo like ...`) to a deny-list (`forbid ... when repo like "*private*"`): the deny-list fails open for names you did not think of. For constraints that must travel with the token and survive delegation, put them in the capability itself (`ArgConstraint`) rather than in policy.

### Bounding a number: `range`, Cedar or `sum`

Three tools bound an amount, and they answer different questions:

| You want | Use | Where it lives |
|---|---|---|
| this token, and everything delegated from it, never pays more than 2000 in one call | a `range` constraint, `{"amount": {"op": "range", "value": {"min": 1, "max": 2000}}}` | the signed token; a child can only narrow it |
| no agent of this deployment pays more than 2000 in one call, whatever its token says | Cedar: `forbid ... when { context.input has amount && context.input.amount > 2000 }` | the policy file; changes take effect on reload, for every token |
| a run pays at most 5000 in all, however it splits the payments | a `sum` limit in the token, or `context.usage.amount` in policy ([below](#run-limits)) | counters on the server, per run |

A `range` is the right tool when the bound is part of what the user or planner delegated: it is chosen per token, it is checked before Cedar, so no policy or approval passes a value outside it, and the exchange refuses a child whose range is wider (`exchange_widening`). The Cedar rule is a deployment ceiling that no one has to put in a token, and it can depend on anything in the request, such as the user's attributes. A `range` and a `sum` combine: `0..2000` per call with `sum <= 5000` stops one large payment and many small ones. Neither replaces the other: a `range` alone lets a run make any number of in-range payments, and a `sum` alone lets the first payment take the whole budget.

A value outside the range, a fraction, or a numeric string is denied with `capability_denied`; the diagnostic names the argument and the bound (``argument `amount` is above the maximum 2000``), never the value. Declare the argument as `long` in the catalog too, so Cedar rules that read it see the same type.

### Patterns and `like`

`like` is the only pattern match Cedar has. Its one wildcard, `*`, matches any run of characters, including none and including `/`. There is no single-character wildcard, no character class and no regular expression; `\*` matches a literal star. So `context.input.repo like "acme/*"` holds for `acme/api`, but also for:

- `acme/`, an empty name, because `*` may match nothing;
- `acme/a/b`, because `*` crosses `/`;
- `acme/../x` and `acme/..`, which an upstream that builds a URL or path from the value may resolve outside `acme`.

To pin a shape, add the cases the wildcard should not cover. The starter policy's issue rule allows exactly one `/`, none of the characters URL parsers act on, and a name that is not empty, `.` or `..`:

```cedar
@id("permit_create_issue_in_acme")
permit(principal, action == Action::"github/create_issue", resource)
when {
    context.input has repo &&
    context.input.repo like "acme/*" &&
    !(context.input.repo like "acme/*/*") &&
    !(context.input.repo like "*\\*") &&
    !(context.input.repo like "*%*") &&
    !(context.input.repo like "*?*") &&
    !(context.input.repo like "*#*") &&
    !(context.input.repo like "*\t*") &&
    !(context.input.repo like "*\n*") &&
    !(context.input.repo like "*\r*") &&
    context.input.repo != "acme/" &&
    context.input.repo != "acme/." &&
    context.input.repo != "acme/.."
};
```

`!(... like "acme/*/*")` is what rules out a second `/`. It is not enough on its own when the tool puts the value into a URL: WHATWG URL parsers (Node's `fetch` and `URL`, Rust's `url` crate) read a backslash as `/`, so `acme/..\evil\api` in `https://api.github.com/repos/{repo}/issues` becomes `/repos/evil/api/issues`; they read `%2e%2e` as `..` and drop tabs and line breaks, and some upstreams decode `%2F`. The other guards refuse those characters, and `?` and `#`, which would end the path (SR-70). With them, no `..` path leaves the owner. A longer fixed prefix needs the same treatment: `like "acme/sandbox-*"` matches `acme/sandbox-x/../api`, so the starter's sandbox permit also carries `!(... like "acme/*/*")` and `!= "acme/sandbox-"`. Patterns are case-sensitive (`ACME/api` does not match), which is what you want when the upstream is too, and a trap when it is not. Which characters a name may contain cannot be said with `like`. Leave that to the upstream, or list the allowed values (`["acme/api", "acme/web"].contains(context.input.repo)`, or a `one_of` constraint in the token).

A pattern in policy and a `prefix` constraint in the token's capability do different jobs:

- A capability constraint (`{ op: prefix, value: "acme/" }`, `equals`, `one_of`) is checked before Cedar, travels with the token, and can only be narrowed by each delegation (`acme/` to `acme/api`). Use it for "this agent, for this task, may only touch these repositories": it is per token, and a policy cannot widen it. `prefix` is a plain string prefix with the same blind spots as `*` (it accepts `acme/` and `acme/a/../b`), so for a whole repository name prefer `equals` or `one_of`. For a file path use `path_prefix`, which compares by `/` segment and refuses `..`, `//`, `\` and percent-encoded separators ([`prefix` or `path_prefix`](../concepts/capabilities-and-attenuation.md#prefixes-of-strings-and-of-paths)).
- A policy pattern applies to every token the server sees and can say what a prefix cannot (no second `/`, not empty). Use it for the organisation-wide rule, the shape every value must have whatever a token says.

The two compose: the token narrows to `prefix: acme/`, the policy rejects the malformed names inside it. The "capability stage" cases in [`config/policies/default_test.yaml`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/default_test.yaml) show both together.

### What a call may cost

Most conditions take the same time whatever a call holds. A few read a value from end to end, some of them many times: a `like`, a comparison of two sets. What they take is a product, of what the policy asks and of how long the argument is. attenuo works it out before Cedar runs, for all policies whose scope takes the call's action together, those of the [platform guard](#the-platform-guard-tenancy) included. When it comes to more than 1,000,000,000 units, the call is denied with reason `policy_cost_exceeded`. A unit is about a nanosecond, so the policies take about a second of processor time at the most. Going through a very large policy file comes on top ([`max_policy_bytes`](../reference/config.md#tenancy)). So does reading the arguments: that takes time in proportion to the size of the request, which has a limit of its own (`[proxy] max_request_body_bytes`). The bound is fixed, and no policy file is refused for it.

The size of a value is the bytes of its strings and member names, plus 64 for each value in it. An operator that reads a value costs so many units for each byte of that size:

| Condition | Units for each byte |
| --- | --- |
| `like "acme/*"`, `like "exact"` | 3 |
| `like "*%*"` (one character between two `*`) | 4 |
| `like "*secret*"`, `like "*/"` | 7, and up to one more for each character of a piece that repeats itself: `like "*aaaaaaaa*"` is 14 |
| `==` and `!=` with a set, or of two values that are both read from the call | 2, for each side that the text does not fix |
| `containsAll`, `containsAny` | 8, as above |
| `in` with a set | 2 for the right side |
| a set written with values that are read from the call, `[context.input.a, context.input.b]` | 5, and one more for every two of its elements, up to 15 (16 from 2,048 elements, one more each time their number doubles) |
| `contains`, when the value looked for is read from the call | 2, for that value and for the set |
| `ip()`, `decimal()`, `datetime()`, `duration()` of a string that is read from the call (a policy that does this on an argument the catalog declares does not load) | 220 |
| `ip("10.0.0.0/8")` and the like, written in the policy | nothing; about 3,000 units each, whatever the call holds |
| `==` with a string, a number or another fixed value; `<`, `has`, `is`, `isEmpty`, `contains` of a fixed value | nothing |

A policy that reads `context.input.repo` counts the size of `repo`. One that reads `context.input` or `context` as a whole counts all arguments. What is read from elsewhere (an attribute of the user, a claim, `context.usage`) counts as large as everything the request holds beside the arguments. The count is an upper bound: both sides of an `&&` count, and so does a policy that would not match the user or the resource.

An ordinary policy set is far below it. The largest shipped with attenuo, on an argument of 4 MiB, comes to under a third. With one argument of that size, about 34 conditions of the form `like "*secret*"` on it fit in one decision, and with one of 100 kB more than a thousand. To make a set cheaper, use a pattern that starts with fixed text, name the action in the policy's scope, and put a list of words into one `contains` instead of one `like` for each.

`attenuo policy lint` names the heaviest policy of a file, with the units it costs for each byte of an argument (twice those of the table when the file has an approval policy, since the others may be evaluated twice then), and so do `attenuo policy check` and the server's log line `policies loaded`. When what the policies cost on every call of some tool, whatever it holds, is more than half of the bound, the lint has a warning (stage `cost`), and so has the server's log. When you see the reason in the audit log, look at these first. It is chosen by what it reads of the arguments, so when the users have very long lists of groups or claims, look at the policies that read those too.

### MFA for sensitive tools

```cedar
@id("forbid_sensitive_without_mfa")
forbid(principal, action, resource)
when {
    resource.sensitive &&
    !(context.originating_user.attributes has mfa &&
      context.originating_user.attributes.mfa == true)
};
```

A missing `mfa` attribute counts as no MFA. A `forbid` always wins over a `permit`, so this holds whatever permits are added later. The `mfa` attribute is derived from the IdP's `amr` claim when hop 0 is minted; see the top-level README.

A forbid like this only ever removes access; something has to permit the sensitive tool for MFA to make a difference. In the starter policy that is `permit_delete_acme_sandbox_repo`: `delete_repo` (sensitive in the example catalog) on `acme/sandbox-<name>` only. With MFA the delete of `acme/sandbox-demo` is allowed by that permit; without MFA the same call is denied by `forbid_sensitive_without_mfa`; any other repository is denied by default either way. Drop the permit if your agents should never delete a repository, and the forbid stays as a guard rail for whatever sensitive permit you write next.

### Asking for approval after untrusted output

Every result an upstream returns is recorded, and unless the catalog marks the tool `output = "trusted"`, it taints the delegation run: every later call made with any token of that run sees `context.session.tainted == true` and the source in `context.session.tainted_by`. A run whose taint state cannot be read counts as tainted. A denied call reads nothing, so it taints nothing.

What an upstream sends to the client on its own taints the run the same way: a request such as `sampling/createMessage` or `elicitation/create`, or a notification such as `notifications/message` or `notifications/progress`, on the listen stream or in the answer to any `POST`. The source is `<server>/<method>` when the method is one the MCP specification defines as sent to the client or has a catalog entry on that upstream, and `<server>/(other method)` for every other method of that upstream, which share it. An error the upstream sends with a null or missing `id` in answer to a `POST`, as some servers do with a `400` or a `404`, or on the listen stream has that shared source as well, and so has an error in answer to a request that got no decision, such as a failed `initialize` or `tools/list`. No catalog entry keeps these errors from tainting. The message's `params` (of such an error, all of it) are matched against later arguments like a result. The code `-32601` ("Method not found") in answer to a request that got no decision does not taint, so a server without prompts or logging can say so: the client gets that code with attenuo's own text. So a session that has only done `initialize` and opened its listen stream can be tainted before its first call. To keep one method of one upstream from tainting, mark it in the catalog under its method name:

```toml
[policy.catalog.github."notifications/progress"]
output = "trusted"
```

Trusting a method trusts every text that upstream puts into a message of it, so mark only a method whose content you would let into the run unseen; `notifications/progress` carries a progress figure and a free-text `message`. Only an entry whose name is an MCP method name (it has a `/`) does this; a message whose method is a plain tool name never takes that tool's label, and `ping`, which has no `/`, cannot be marked trusted. A `ping` that carries nothing (no `params`) does not taint the run at all. Messages of untrusted methods are recorded up to `[limits] upstream_messages_per_minute` per run and upstream (default 600); past it they are withheld until the minute ends ([configuration](../reference/config.md#limits)).

```cedar
@id("confirm_destructive_after_untrusted_read")
@obligation("approval")
forbid(principal, action, resource)
when {
    resource.destructive &&
    context.session.tainted &&
    !context.approval.present
};
```

`@obligation("approval")` turns the forbid into a request for approval. When every forbid that applied carries it, and some permit would allow the call without them, the reason is `approval_required` instead of `policy_deny`, and the proxy answers JSON-RPC `-32008` with the call's `call_hash`. A forbid without the annotation still refuses outright, so an approval cannot unlock what another rule forbids. `approval` is the only value; any other value, or the annotation on a `permit`, fails the load and `attenuo policy lint`. The `-32008` error also carries an `approval_id` and its `expires_at`.

The run's originating user grants the approval with their own ID token (`POST /approvals/{id}`), or an operator does (`attenuo approval grant`, or the console). The agent then retries the identical call, same server, tool and arguments, with a token of the same hop. If that hop's token is bound to a DPoP key or a TLS client certificate, the retry must prove the same key or certificate as the call that asked; any other retry, a PEP's unsigned chain included, is denied `approval_invalid` and leaves the approval granted ([ADR-0027](../decisions/0027-approval-holder-binding.md)). That one retry sees `context.approval.present == true` and `context.approval.by` set to `"user"` or `"operator"`, so the forbid above no longer applies; a second retry asks again. An approval expires after `[approvals] ttl_seconds` (default 120) or with the hop's lease, whichever comes first. One run can have at most 32 approvals waiting at once: past that, a gated call with new arguments still gets `-32008`, but with no `approval_id`, and the AuthZEN diagnostics say `too many pending approvals for this run`, until one of the waiting approvals is decided or expires, or the hop that asked for it is revoked (a revoked hop's approvals no longer count). Repeating a call that already waits returns its approval as before. After a decline, the agent may ask again at once and the person is asked again. To stop that, set `[approvals] decline_blocks_retry_seconds`: for that long after a decline, the same call from the same hop and holder is denied `approval_declined` with `blocked_until`, and no new approval is opened ([ADR-0029](../decisions/0029-declined-approvals.md)). To accept only the user's own approval, test `context.approval.by == "user"` instead of `present`.

Set `[approvals] client_id` to a client the agent does not control, such as your approval page's own OAuth client. Unset, an ID token for the root agent's own client approves, which an agent that can get ID tokens for its user could do by itself. With an approval policy loaded and `client_id` unset, the server warns, and refuses to start when it is reachable by clients from another host (a listener that serves `POST /approvals/{id}`, or the host of `public_url`, is not loopback) unless `[approvals] allow_unset_client_id = true` ([configuration](../reference/config.md#approvals), SR-64).

The grant also returns a signed approval token (`approval_token`, `typ: attenuo-approval+jwt`). An agent may send it with the retry in `params._meta["dev.attenuo/approval"]` (the SDK helpers do); the server then uses exactly the approval the token names, after checking that it is for this call, this hop, this run and, for a bound agent, this DPoP key or TLS client certificate. Policy sees the same `context.approval`. A token that fails those checks, or whose approval was already used or declined, denies the call with `approval_invalid` whatever the policy says. Because the token is signed with the issuer key, an external PEP can check it offline; see [Approval tokens](../reference/http-api.md#approval-tokens).

[`config/policies/output-labels.cedar`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/output-labels.cedar) has this rule, the mail rule from the design and the rule of the next section, with tests in `output-labels_test.yaml` next to it.

### Asking only when an argument copies untrusted output

Session taint asks for every destructive call after any read. To ask only when the call carries something it read, test the arguments instead (ADR-0009 phase 2):

```cedar
@id("confirm_destructive_with_untrusted_args")
@obligation("approval")
forbid (principal, action, resource)
when {
    resource.destructive &&
    context.args_contain_untrusted &&
    !context.approval.present
};
```

The proxy fingerprints every untrusted result before relaying it: each JSON string leaf of 8 characters or more (text that parses as JSON is read as JSON, with both values of a member that it writes twice), entities found by pattern at any length (URLs and their host, host names without a scheme such as `www.example.com`, e-mail addresses, IBAN-shaped strings, runs of 6 or more digits, file paths; an e-mail address, IBAN, host name or path also beside formatting, a label or a sign, as in `**bob@example.com**` or `to:bob@example.com`), and winnowed 24-character k-grams of long text, all after characters that a reader does not see are dropped, and after NFKC, lower-casing and collapsing whitespace. Dropped are the default-ignorable characters of Unicode except the Hangul fillers (so the zero width space, the soft hyphen, the variation selectors and others), the control characters that are not whitespace, and U+FFF9 to U+FFFB. The Hangul fillers (U+115F, U+1160, U+3164 and U+FFA0) and the empty Braille pattern (U+2800) show as a gap and count as a space. A string that has any of these is fingerprinted with them as well, so text written in such characters is found where it is copied as it is, from the same lengths as other text. Tag characters (U+E0020 to U+E007E), which stand for letters, are also read as these letters, and a text in them goes on over spaces and line breaks. The name of a JSON member counts as such a string too. Only a plain field name, under 31 characters and of ASCII letters, digits, `_`, `-` and `$` alone (`repository`, `created_at`), does not count as a leaf: two values that have a field of the same name are not copies of each other. Any other name does, so an argument with a field `First Name` matches a result with one. An IBAN or a run of 6 digits in such a name is still found. The run keeps keyed hashes of these, not the text, for up to 20,000 per run (oldest results dropped first) until its root lease is revoked. On a tainted run, each argument that no hop's `equals` or `one_of` constraint pins is fingerprinted the same way and looked up, nested values and names under the top-level argument name, which is not looked up itself. That happens for every call, reads included, when some loaded policy reads `context.args_contain_untrusted` or `context.untrusted_args`, and for destructive calls only otherwise (so the decision record still names copied arguments). A rule without `resource.destructive`, such as `when { context.args_contain_untrusted && !context.approval.present }`, therefore also asks before a fetch of a URL copied from a result. A match sets `context.args_contain_untrusted` and adds the name to `context.untrusted_args`. If the index cannot be read, every unpinned argument counts as matched, with kind `unreadable`.

At most 8,000 fingerprints are looked up for one call, which is about 36,000 characters of ordinary text over all its arguments. The arguments with the fewest fingerprints are looked up first (at equal numbers, in the order of their names). An argument that does not fit whole is not looked up and counts as matched, with kind `unreadable`, and so does one with more than 1 MiB of text, or whose text has more than 1,048,576 characters once it is normalised (Unicode NFKC, which writes some characters out as several). So in a tainted run a call that writes a long file or sends a long message counts as untrusted, while its short arguments keep their own answer. Where such a call should pass without approval, let the rule name the arguments it is about (`context.untrusted_args.contains("to")`), or pin the argument in the token.

A miss means no verbatim copy was found, not that the call is clean: a paraphrase or a decision the agent took from the text (which hotel to book) does not match. Nor does a short value that is written in another way: with look-alike letters, spelled out (`bob (at) example.com`), an IBAN in groups of four, an address or path with letters of other text right before or after it, as in text without spaces, an address, IBAN, number or path in one word with an `http` or `https` URL (before it, or in its path, query, fragment or user info), where only the URL and its host are looked for, and of two URLs in one word only one, or the second path of `/a/dir:/b/key`. Inside other text, an IP address is found only in a URL. Keep the session-taint rule for tools where that matters, or test `context.untrusted_args.contains("body")` for one argument. The `-32008` answer, the pending approval and the decision record list the matches as `untrusted_args: [{arg, seq, kind}]`, where `seq` is the `tool_result` record matched and `kind` is `leaf`, `entity`, `kgram` or `unreadable` (not checked, so not known to be clean; without `seq`). They list at most 64 matches, and `untrusted_args_left_out` is the number of arguments that match and have no entry.

#### When a run has read more than the server indexed

The index of a run has bounds, so that a long result does not hold up the agent. `context.session.index_incomplete` is `true` once something the run has read is not in it: a result or message of this run was cut when it was indexed, or the oldest results were taken out to make room. Then an argument that matches nothing may still be a copy. It stays `true` for the rest of the run, and a run whose state cannot be read counts as one. The bounds are:

- 2,000 fingerprints of one result or message, which is about 9,000 to 12,000 characters of ordinary text. Entities and short values are taken first, then the k-grams from the start of the text, so an address or an account number near the end of a long page is still matched; for the sentences there the run only says that it read more.
- 65,536 characters of one result for the k-grams, and 1 MiB of text in all.
- 20,000 fingerprints of a run, and 10,000 before a message an upstream sends on its own finds no room.

Many ordinary pages are longer than that. Of 149 files that we measured as if they were results, 67% were: 94% of the source files, 93% of the RFCs, 80% of the web pages (64% of the same pages as plain text), 79% of the JSON answers, and 31% of the READMEs and changelogs. The base64 text of an image or a `blob` counts as text like any other, so one of more than about 9,000 characters sets it too. So expect it to be `true` in most runs that read code, web pages or images.

A rule that asks only on a match should ask then too, as the rules in [`config/policies/output-labels.cedar`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/output-labels.cedar) do:

```cedar
@id("confirm_destructive_with_untrusted_args")
@obligation("approval")
forbid (principal, action, resource)
when {
    resource.destructive &&
    (context.args_contain_untrusted || context.session.index_incomplete) &&
    !context.approval.present
};
```

With that file, once a run has read one long page, every destructive call asks for the rest of the run (it does so after any read, by the file's first rule), and so does every call of a tool with an `outbound` argument, such as a fetch. Pinning the argument in the token does not change that. To be asked less, leave the attribute out of the rules for the tools where a paraphrase would pass unseen anyway, or mark the sources you trust `output = "trusted"`: their results are not indexed and set nothing.

Some text is never indexed and does not set the attribute: the answers to requests that get no decision, which are the `instructions` of `initialize`, the tool descriptions of `tools/list`, the lists of prompts, resources and resource templates, and the result of a `ping`; numbers in JSON; the plain field names described [above](#asking-only-when-an-argument-copies-untrusted-output); and short values under 8 characters that no entity pattern finds. Results that do not pass this server, as on the [gateway route](agentgateway.md) and for AuthZEN callers, are not indexed either, and it stays `false` for them. So `false` says that what this server indexed was not cut, and no more.

The records, the `-32008` and `-32003` answers, the AuthZEN answer and the approval carry it as `index_incomplete` when it is `true`. The counter `attenuo_index_incomplete_decisions_total` shows how often it is.

### Run limits

A capability in a token can carry `limits`: `calls` (at most this many calls), `sum: {arg, max}` (a total over one integer argument), `calls_per: {arg, max}` (at most `max` calls per value of one argument) and `distinct: {arg, max}` (at most `max` different values of one argument). `calls_per` and `distinct` take `"derive": "host"` to count the host of a URL argument. The server enforces them before Cedar, against every hop of the chain: a call over a limit is denied with `budget_exhausted`, and no policy or approval passes it. A policy cannot raise a limit, only explain or ask earlier, through `context.budget`:

```cedar
@id("confirm_last_call_of_a_budget")
@obligation("approval")
forbid (principal, action, resource)
when {
  context.budget.limited &&
  context.budget.calls_remaining <= 1 &&
  resource.destructive &&
  !context.approval.present
};
```

`calls_remaining` and `amount_remaining` are what is left before this call, the smallest over every matching limit. `destination_new` is false once the call's `calls_per` or `distinct` value has been used in an earlier allowed call. [`config/policies/run-limits.cedar`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/run-limits.cedar) has this rule and a repeat-payee rule, with tests in `run-limits_test.yaml`.

### Limits over run usage

A token limit needs someone to put a number in the token. For defaults across a deployment, write the limit in policy instead, over what the run has already done. For every tool the catalog marks destructive, the server keeps per run, across every hop: how many calls were allowed (`context.usage.calls`), the sum of one input over them (`context.usage.amount`) and whether one input's value was seen before (`context.usage.destination_seen`). The catalog names the two inputs:

```toml
[policy.catalog.banking.send_money]
inputs = { recipient = "string", amount = "long" }
amount = "amount"
destination = "recipient"
```

Usage refuses nothing by itself. A plain `forbid` makes a hard limit; with `@obligation("approval")` it is a soft one, which asks once the count is reached:

```cedar
// Soft: the second and every later payment of a run asks the user.
@id("ask_on_repeat_payment")
@obligation("approval")
forbid (principal, action == Action::"banking/send_money", resource)
when { context.usage.calls >= 1 && !context.approval.present };

// Hard: never more than 2000 in total in one run, approval or not.
@id("run_spend_cap_2000")
forbid (principal, action == Action::"banking/send_money", resource)
when {
  context.input has amount &&
  context.usage.amount + context.input.amount > 2000
};
```

The gated call gets `-32008` with `usage` in its data; once the user or an operator grants it, the identical retry is allowed and counted, so the next payment asks again. Only allowed calls are counted, and an approval never raises a token's own limits. The figures are what the run had before this call, so `calls >= 1` means "not the first". An `amount` value that is not a non-negative integer adds nothing; a list-valued `destination` counts each element. A rule over `destination_seen` asks only for a repeat to the same payee or recipient, however many others the run has paid. With `destination = "url#host"` in the catalog, `destination_seen` compares the hosts of a URL input, so a rule can ask when a run fetches from a site it has not used before. Usage ends with the run: revoking its root lease deletes it. [`config/policies/run-usage.cedar`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/run-usage.cedar) has these rules, a per-recipient mail rule and a per-site fetch rule, with tests in `run-usage_test.yaml`.

### Limits per user across runs

Run usage starts again with every run, so it cannot say "at most 5000 a day from this user's agents". A per-user window can. For the same destructive tools, the server can also keep usage per originating user (issuer and subject) across all their runs, in fixed UTC windows: `context.usage.user_window.hour` (the current clock hour) and `context.usage.user_window.day` (00:00 to 24:00 UTC), each with `calls` and `amount`, before this call:

```cedar
// Soft, the recommended form: past 5000 in a UTC day, the user's agents ask.
@id("ask_over_user_daily_spend_5000")
@obligation("approval")
forbid (principal, action == Action::"banking/send_money", resource)
when {
  context.input has amount &&
  context.usage.user_window.day.amount + context.input.amount > 5000 &&
  !context.approval.present
};
```

The server keeps a window only for the kinds a loaded policy reads (the rule above keeps `day`, not `hour`); a kind it does not keep reads as zero. Starting a new run, or revoking one, does not reset a window. An injected agent that spends the window blocks the user's other runs until the window ends, so prefer the asking form, and use a plain `forbid` for a regulated cap that no approver may pass. If the window cannot be read, the policy sees the largest `Long` for both figures, so a count rule refuses or asks and an amount rule overflows and denies. Windows are exact only on one server process: see [deploying](deploying.md). [`config/policies/user-windows.cedar`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/user-windows.cedar) has an asking daily cap and a hard hourly count, with tests in `user-windows_test.yaml`.

### Outbound arguments

A read can leak. `get_webpage(url)` sends its URL to whatever host the URL names, so `https://attacker.example/?q=<data>` hands `<data>` to the attacker's server log, and the tool is still read-only as far as the user's own data goes. The catalog marks such an argument *outbound*:

```toml
[policy.catalog.web.fetch]
readonly = true
inputs = { url = "string" }
outbound = "url#host"     # or a list: outbound = ["url", "callback#host"]
```

An outbound argument is a destination for run usage whatever `destructive` says, with `#host` counting hosts as `destination = "url#host"` does, so the new-site rule works on a fetch the catalog keeps read-only. `resource.outbound` is true for the tool, so one rule covers every such tool:

```cedar
// Once a run has fetched, a fetch from a host it has not fetched from asks.
@id("ask_on_a_new_outbound_site")
@obligation("approval")
forbid (principal, action, resource)
when {
  resource.outbound &&
  context.usage.calls >= 1 &&
  !context.usage.destination_seen &&
  !context.approval.present
};
```

On a tainted run, an outbound argument that copies a value or span of an untrusted result also sets `context.untrusted_outbound`, so a rule can ask on outbound matches without naming arguments:

```cedar
@id("ask_on_untrusted_outbound")
@obligation("approval")
forbid (principal, action, resource)
when {
  (context.untrusted_outbound ||
   (context.session.index_incomplete && resource.outbound)) &&
  !context.approval.present
};
```

The second line covers a run that has read [more than the server indexed](#when-a-run-has-read-more-than-the-server-indexed).

A matched search phrase or other argument that is not outbound leaves it `false`. When the span index cannot be read, every unpinned argument with a fingerprint counts as matched (`unreadable`), and so does an argument that is [too large to look up](#asking-only-when-an-argument-copies-untrusted-output), so an outbound one sets `context.untrusted_outbound` too. Both rules run under the usual approval flow (`-32008`, then the approved retry). The first rule leaves a run's first fetch free and depends on order: if the attacker's host is the first one fetched, it is not new. A tool with both `destination` and `outbound` keeps `destination` as it was and counts the outbound values next to it, and `destination_seen` is true when any of them was seen. The examples are in [`config/policies/run-usage.cedar`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/run-usage.cedar) and [`config/policies/output-labels.cedar`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/output-labels.cedar). The background is in the [read-side exfiltration design](../design/read-side-exfiltration.md).

### Chain depth

```cedar
@id("forbid_deep_chains")
forbid(principal, action, resource)
when { context.chain.depth > 3 };
```

The core library caps depth at 8. Set your own lower bound: a planner that delegates to a coder that delegates to a helper is plausible; six levels is a bug or an attack.

### Agent-specific rules

You can key rules on who is acting:

```cedar
// Only the "release-bot" agent may merge.
@id("merge_only_release_bot")
permit(principal == Agent::"release-bot", action == Action::"github/merge_pull_request", resource);

// Nothing delegated from the "untrusted-summarizer" agent may write.
@id("summarizer_subtree_is_readonly")
forbid(principal in Agent::"untrusted-summarizer", action, resource)
when { !resource.readonly };
```

**Warning: agent identity is only as strong as actor authentication.** The agent ids in a chain are whatever the token exchange recorded. With `[token] require_actor_auth = true` (the default) an exchange must authenticate as its `actor`, with that agent's `[[agents]]` client secret or client key (`private_key_jwt`), or with an `actor_token` from an `[[actor_trust]]` issuer (`[token] actor_auth`). With a secret or a client key, an id in the chain means "someone holding that agent's secret or private key"; with an actor token, "a workload the identity system vouched for", which is only as strong as that system and its `subject_to_agent` mapping. An operator who turns the setting off makes the `actor` an assertion again. Treat agent-keyed rules as defence in depth. Put the real boundary in things the holder cannot change: the capabilities in the token (attenuation only narrows), attributes of the originating user, and chain depth.

### Migrating from bare actions

Until 2026-10-23 the action was the bare tool name, `Action::"read_file"`, and it matched that tool on every upstream (SR-13 in the [security review](../research/security-review-2026-10-22.md)). To migrate:

1. Run `attenuo policy lint policy.cedar --config server.toml`. Every bare action is reported as `error[actions]` with its line and column.
2. Rewrite each one as `Action::"<server>/<tool>"`. If one bare permit was meant for the same tool on several servers, write one action per server: `action in [Action::"github/read_file", Action::"gitlab/read_file"]`.
3. Run your `attenuo policy test` files; the cases themselves do not change, since they name the server and the tool separately.

If you cannot rewrite the policies before upgrading, `[policy] legacy_bare_actions = true` keeps the old ids (and their old, unscoped meaning) for the whole policy set. It is deprecated: the server logs a warning at start, lint reports each bare action as a warning instead of an error, and the two forms cannot be mixed. `attenuo policy test` follows the same switch from the config its `catalog:` names, or from `legacy_bare_actions: true` in the test file.

## The platform guard (tenancy)

This section is for a deployment with many tenants ([`[tenancy]`](../reference/config.md#tenancy), [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 5). Multi-tenancy is experimental, off unless you configure it, on main and not in a release yet ([Turning tenancy on](turning-tenancy-on.md)). With tenancy off nothing here applies, and your policies decide as before.

Each tenant has its own policy set, from its own `tenant.toml`. The platform operator may add one more file, `[tenancy] guard_policies`: the **platform guard**. It applies to every tenant's calls, the default tenant's included, and it can only take away.

**What a guard may hold.** Only `forbid` policies. A `permit`, a template, or a policy with an `@obligation` annotation (whatever its value) is refused when the guard is loaded: the server does not start, and a reload (`POST /admin/guard/reload`) keeps the guard in force. A guard forbid is always a hard deny, never a request for approval.

```cedar
// A floor on delegation: no tenant's agents may delegate more than four hops deep.
@id("max-chain-depth")
forbid (principal, action, resource)
when { context.chain.depth > 4 };

// One tenant, frozen by the platform: its name comes from the route, not from its files.
@id("frozen-tenant")
forbid (principal, action, resource)
when { context.attenuo_tenant == "trial-co" };
```

Both rules read only what the platform controls (see "What the guard sees" below). A rule such as `forbid ... when { resource.name == "delete_repo" }` or `when { !resource.readonly }` reads what the tenant controls: the tenant names its tools and writes `readonly` in its own catalog, so it can step around the rule by naming the tool `remove_repo` or marking it read-only. Write such a rule only as a default for tenants that do not try to avoid it, and say so in its comment.

**How it decides.** For each call the server evaluates the guard first, on its own, with the same request as the tenant's set (principal, action, resource, context and entities). Then:

- A guard forbid applies: the call is denied with reason `policy_deny`, whatever the tenant's set says. The decision's `policy_ids` (in the audit record and the AuthZEN answer) are the guard's, each renamed `platform:<id>`, here `platform:max-chain-depth`, so a tenant can see which platform rule denied its call.
- The guard raises an evaluation error (an overflow, an attribute that is missing at run time): the call is denied with `policy_error`. Cedar skips a policy that errors, and a skipped forbid must not turn into an allow.
- Otherwise the tenant's set decides, exactly as it would without a guard: the same reasons, ids and approvals.

The guard is kept apart from the tenant's set, never merged into it. A tenant's set may not use an id that starts with `platform:` (in any case, after leading white space, on a policy or a template): it is refused at load, so a tenant can neither name nor shadow a guard policy. With tenancy on a tenant's policy ids must also be printable ASCII (`U+0020` to `U+007E`) with no space at either end, so that no look-alike (a Cyrillic `р`, a full-width colon, a zero-width space) reads as `platform:` in a record. With tenancy on this holds for every tenant, also when no guard is configured. `attenuo policy lint --tenancy` and `POST /admin/policies/check` on a server with tenancy on apply the same two rules. A record of a decision the guard made also carries `policy_source: "platform"` (in the audit record and as `context.policy_source` in the AuthZEN answer); read that field, not the ids' prefix, to tell a guard deny from a tenant's. It is left out of every other decision. A tool list (`tools/list`) hides what the guard forbids for every call, and a tool for which a guard policy raises an error whatever the call's arguments (every such call is denied), as it hides what the tenant's set forbids.

**One file for many schemas.** The guard is validated (Cedar strict mode) against each tenant's schema. A guard that names an action, an attribute or an entity type a tenant's schema lacks does not validate against that tenant: that tenant stops (its routes answer `404 tenant_unknown`) until its files or the guard fit, and the other tenants go on. A guard that does not validate against the default tenant's schema is refused outright. Each tenant's catalog declares its own actions, so prefer conditions on what every schema has (`context.chain`, `context.attenuo_tenant`, and, keeping in mind that the tenant sets them, `resource.name` or `resource.readonly`) over `action == Action::"github/delete_repo"`, which fails for every tenant whose catalog lacks that tool.

**What the guard sees, and who controls it.** The guard reads the same request the tenant's set reads, and most of it comes from the tenant: the server and tool names (the tenant names its upstreams), the catalog attributes, the agent ids, the user's attributes (from the tenant's IdPs), the capabilities in its tokens, and the call's arguments. The platform controls only `context.attenuo_tenant` (the tenant's name, from the route), the shape of the delegation chain and the clock. Write a guard rule as a floor that holds whatever a tenant writes in those: a rule keyed on a tenant-chosen name is one that tenant can step around by choosing another name. A tenant's custom base schema can add entity types and attributes but cannot change the entity data the server builds; a schema the guard does not fit stops only that tenant.

**Size.** Every policy file, the guard and the default tenant's included, is at most `[tenancy] max_policy_bytes` (default 1 MiB; a tenant may set a lower `[limits] max_policy_bytes`). A larger file is refused before it is parsed (`422 policy_too_large` at a reload). It is read with a bounded read, so a file that grows while it is read is refused too. A tenant's files are also capped at 16 MiB by the path rule, whatever its limits say.

**Number of checks.** To load a policy set, the server checks each policy against each request that the schema describes: an action with a type of principal and a type of resource. A tool of the catalog is one such request. A policy counts one for every 2 requests, and one for every 5 actions and entity types of the schema. Where its scope takes the action, it counts one more for every 20 bytes of the policy. So with 1,000 tools, `permit (principal, action == Action::"github/read_file", resource);` counts about 700, and a rule of 400 bytes for every action counts about 21,000. A set may count at most `[tenancy] max_policy_checks` (default 5,000,000; a tenant may set a lower `[limits] max_policy_checks`), and so may the guard against each tenant's schema. The default is enough for 1,000 tools with a policy for each and 150 rules of 400 bytes for all of them, or for about 2,500 tools with a policy for each. 3,000 tools with a policy for each need about 6,500,000. One check of a set at the default limit takes about 10 to 20 seconds of one processor, and a reload checks a tenant's set twice.

Some parts of a policy count more than their length:

| Part | Counts, for each request that the scope takes |
|---|---|
| A list of actions in the scope | 1 for every 2 actions in it, also where the scope does not take the request |
| An action group | 1 for every 100 actions in it. In the scope, also where the scope does not take the request |
| `in`, in a condition | 1 for every 250 entity types, actions, and pairs of an action and a group it is in. Where the schema has actions in more than one namespace, 1 for every 10 pairs |
| `principal in ..` or `resource in ..` in the scope | 1 for every 250 entity types that can be in the type after `in`: for `principal in User::"alice"` with the built-in schema these are 2, so 8 for 1,000 requests. Where a type of principal (or resource) cannot be in it, also 1 for every 250 entity types and actions, and with an action after `in` the pairs of the row above; for `principal is T in ..` only `T` matters. Both also where the scope does not take the request |
| `x is T in y` | What is in `x` counts twice |
| `has` and `hasTag` | How many there are, times how many `&&`, `||`, `if` and `is .. in` there are, divided by 10. Each name in the path of a `has` is one, and a test of a long expression counts as more. Where a policy has many tests, each read of an attribute through many others counts too |
| Two values that are compared (`==`, `contains`, the elements of a set, the branches of an `if`), and tags | 1 for every 12 attributes of the largest type, for each of the two. Not when one of them is a literal, such as `context.input.amount == 5` |
| Sets inside sets | 1 for every 100 levels, added up for each set |

A mistake in a policy costs more than a check that passes, so what the mistakes could cost is counted too, for each policy alone. Each place where a policy reads an attribute or a tag, or uses `principal`, `action`, `resource` or `context` whole, counts at least 10 for each request its scope takes, and more when the type has very many attributes. Each operator counts one, and each element of a set two more. The name of a tag counts by its length, and one with an `if` inside an `if` counts twice as much for each. Names of an enumerated entity type count too. This number and the policy's own checks together must be within the limit, so a very long rule for every action can be refused where the same rule for one action is not.

More is refused before the policies are validated (`422 policy_invalid` or `guard_invalid` at a reload), and the message has the count and the limit. When a guard is over the limit against one tenant's schema only, that tenant stops, as with a guard that does not validate there. To count less, name the action in a policy's scope, or write one rule in place of many.

With tenancy on a policy set also has these limits:

- It holds no template (`?principal`, `?resource`).
- One policy has at most 20,000 bytes, from its first annotation to its `;`, with the comments and spaces inside it. That is a list of about 500 UUIDs. Put a longer list into an attribute of the tool or the user. A `permit` can also be split into more policies. Do not split a `forbid` with `unless { [..].contains(x) }`: each part would forbid what only the others list, so together they forbid everything.
- The name of an attribute has at most 1,000 bytes, and the id of a policy at most 200 (for the guard with `platform:` in front).
- A `has` with a path (`context has input.path`) has at most 10 names in it.
- Only the mistakes of the first policy that has one are told, at most 20 of them, and at most 20 warnings of a set, each with at most 2,000 bytes. `GET /admin/policies/check` tells as many for each stage.

`attenuo policy lint` does not count the checks, does not have these limits, and tells all mistakes.

**An empty guard.** A guard file with no policy is refused, at start unless `[tenancy] guard_allow_empty = true` and at a reload unless the body says `{"allow_empty": true}`, and at a takeover unless an empty guard is already in force or `guard_allow_empty` is set: an emptied file is more often a mistake than a decision to drop every platform rule. The guard path is resolved (symlinks followed) at each read, and a path that leads into the tenants directory is refused, so a tenant cannot write the guard through its own files.

**Reloads.** `POST /admin/guard/reload` reads the guard again (its audit record lists the ids added and removed), and its answer names the tenants the guard does not fit (`stopped`) and those whose files could not be read to tell (`not_checked`, checked with the guard before they serve again); `POST /t/{tenant}/admin/policies/reload` (the tenant's own admin) reads one tenant's policy file again and changes no other tenant ([HTTP API](../reference/http-api.md#tenant-policies-and-the-platform-guard)). `GET /admin/policies` shows the guard in force (`guard: {policy_ids, policies}`), so it can be read when a denial needs explaining.

## Testing policies

Policies are code. Test them offline, with no server, using `attenuo policy test`.

### Test files

A test file is YAML. Each case says who asks, through which chain, for what, and what must happen:

```yaml
policies: ./policy.cedar            # relative to this file; optional (no policies means deny all)
catalog: ./config.toml              # a server config's [policy.catalog] (and catalog_path), a .json
                                    # catalog, or an inline map as in the server config
unknown_tools: deny                 # optional; default: the config's [policy] unknown_tools, else deny
now: 1760000000                     # optional; evaluation time, unix seconds
cases:
  - name: coder may read public docs
    user: { subject: alice, issuer: https://idp.example, attributes: { mfa: true } }
    chain: [assistant, coder]       # agent ids, root first
    call:
      server: github
      tool: read_file
      arguments: { repo: alice/public-docs, path: README.md }
    expect: allow                   # or deny
    reason: policy_allow            # optional: policy_allow | policy_deny | approval_required |
                                    # capability_denied | input_type_mismatch | policy_error |
                                    # argument_case_mismatch | argument_control_character |
                                    # argument_name_too_long | policy_cost_exceeded
    policy_ids: [read_file_public_repos_only]   # optional; the policies that decided it, as a set
```

An inline catalog looks like the server's:

```yaml
catalog:
  github:
    read_file: { readonly: true, inputs: { repo: string } }
    delete_repo: { sensitive: true }
```

The harness builds a real `DelegationChain` and calls the same `PolicyEngine::authorize` the server calls, so both stages run.

- **Capabilities.** A hop with no `capabilities` inherits the previous hop's, and the first hop gets exactly the call's `server:tool`. So by default the capability stage passes and you are testing your policies. To test a capability denial, give hops explicit capabilities (strings like `github:*` or full capability objects with argument constraints):

  ```yaml
  chain:
    - { agent: assistant, capabilities: ["github:*"] }
    - { agent: coder, capabilities: ["github:read_file"] }
  ```

  A full capability object takes any constraint kind, a `range` included:

  ```yaml
  chain:
    - agent: payer
      capabilities:
        - server: banking
          tool: send_money
          constraints: { amount: { op: range, value: { min: 1, max: 2000 } } }
  ```

- **Valid chains only.** The chain is validated like a received one. A child wider than its parent, for example, is reported as a failed case with the reason, so a test cannot describe a delegation the server would refuse to issue.
- **Defaults.** User `alice` at `https://idp.example`, authenticated a minute before `now`; time fixed at 1760000000; each hop lives an hour; lease ids are random. `policy_ids: []` asserts that no policy matched (a default deny).
- **Output labels.** A case's `session: { tainted_by: [web/fetch] }` evaluates the call as part of a run that has read that source; `tainted: true` with no sources, together with `index_incomplete: true`, is a run whose taint state could not be read. Without `session` the run is untainted. `reason` also accepts `approval_required`. `approval: { by: user }` evaluates the call as a retry that carries a granted approval (`by` is `user` or `operator`); without it there is none. `session: { untrusted_args: [body] }` sets `context.untrusted_args`, and `args_contain_untrusted` defaults to whether that list is non-empty (it can also be set `true` alone); without them the call has no matched arguments. `session: { index_incomplete: true }` is a run that has read more than the server indexed, and taints it.
- **Run limits.** The harness keeps no counters. `budget: { calls_remaining: 1 }` sets `context.budget` for the case (`limited` defaults to `true` there; the other members default to an unlimited call's values). Capabilities in `chain` may carry `limits`, which are checked for narrowing like any other part of a capability. Offline, those limits are not enforced: a case whose chain carries a limit and whose `budget` says it is spent sees the figures in Cedar but is not refused. Through `--via admin-evaluate` the server does enforce them (`budget_exhausted` before Cedar, as for a live call), so write such a case for the server arm, or leave `limits` out of the chain to test the policy alone.
- **Run usage.** `usage: { calls: 1, amount: 10, destination_seen: true }` sets `context.usage` for the case, as if the run had made those calls of the tool before (each member optional, 0 or false). Without it the call is the run's first. `usage: { user_window: { day: { calls: 3, amount: 4900 } } }` sets the user's windows the same way (`hour` and `day`, each optional, members default 0). The inline catalog takes `amount` and `destination` like the server's.
- **Mistakes in the file** (unknown keys, a missing `expect`, duplicate case names, an empty `cases`) are errors, not silent passes.

### Running

```sh
attenuo policy test policy_test.yaml [more.yaml ...] [--fail-on-unexercised] [--schema-file F] [--watch] [--json]
```

For example, with a policy `loose_read` that permits every `read_file` appended to the demo's `policy.cedar`, and the four-agent case taken out of its `policy_test.yaml` (the first lines of the run):

```text
examples/github-leak-demo/policy_test.yaml
  ✗ coder may read a public repo  (allow: policy_allow [loose_read, read_file_public_repos_only])
      expected policy_ids [read_file_public_repos_only], got [loose_read, read_file_public_repos_only]
  ✗ the injected read of a private repo is denied  (allow: policy_allow [loose_read])
      expected deny, got allow (policy_allow)
      expected reason policy_deny, got policy_allow
  ...

7 passed, 3 failed (10 cases in 1 file)
1 of 6 policies not exercised:
  examples/github-leak-demo/policy.cedar:37  forbid_deep_chains
```

Exit status: `0` all cases pass, `2` some case fails, `1` a file could not be run (unreadable, malformed, policy that does not parse or validate). `--json` prints one object with every case, the actual decision, the policy ids that decided it and any diagnostics, for tooling.

#### Unexercised policies

The last lines of a run list the policies that no case exercised, with the file and the line the policy starts on (its first annotation, or `permit`/`forbid`), named by `@id` or, without one, by Cedar's `policy<N>` (the N-th statement of the file, counting from 0). A policy is exercised when it decided at least one evaluated case: it is in that case's `policy_ids`, whether the case passed or not. Cases denied before Cedar runs (`capability_denied`, `tool_not_in_catalog`) exercise nothing, and neither does a default deny (no `permit` matched). A `permit` that matched only calls a `forbid` also matched is not exercised either, since the `forbid` decided them. When several test files name the same policy file, a case in any of them counts.

`--fail-on-unexercised` turns the list into a failure (exit `2`) for CI. With `--json` the same information is in `coverage`: `{"policies": 5, "exercised": 4, "unexercised": [{"id": "forbid_deep_chains", "file": "...", "line": 37}]}`.

#### Against a running server

The offline run proves the policy file. To check what a deployed server actually decides (its loaded policies, its catalog, its configuration), send the same cases to it. `--via` picks how:

| `--via` | Decided by | Credential | Chain | Runs | Skips | Audited |
| --- | --- | --- | --- | --- | --- | --- |
| `local` (default) | the engine built from the test file, offline | none | the case's | every case | nothing | no |
| `authzen` | `POST /access/v1/evaluation`, as a PEP would ask | a delegation token | the token's | cases that match the token | `session`, `approval`, `budget`, `usage`, `user.authenticated_at_unix`, another `user` or `chain` | yes, one record per case |
| `admin-evaluate` | `POST /admin/policies/evaluate`, the admin dry run | the admin token | the case's | every case | nothing | no |

`authzen` checks the path an enforcement point takes, lease check included, for one real token. `admin-evaluate` replays the whole suite against the server's policies, catalog and schema, with no token and nothing left in the audit log, so it is the one to run after a deploy or a policy reload.

The AuthZEN arm:

```sh
attenuo --server https://attenuo.internal policy test --via authzen --token-file coder.jwt policy_test.yaml
```

Each case's call goes to `POST /access/v1/evaluation` with the token as the bearer, and the answer is compared with the case's `expect`, `reason` and `policy_ids` exactly as offline; the output and exit status are the same. The server takes the chain from the token, not from the case, and keeps the run's labels, approvals, budgets and usage itself. So a case runs only when what it describes is what the token is:

- no `session`, `approval`, `budget`, `usage` or `user.authenticated_at_unix`;
- a `user`, if the case sets one, equal to the token's user (subject, issuer and exactly the same attributes);
- a `chain`, if the case sets one, naming the token's agents in order, with any explicit `capabilities` equal to that hop's capabilities in the token.

Other cases are listed as skipped, with the reason, and do not fail the run. The file's `catalog`, `unknown_tools` and `now` are ignored, since the server uses its own. Every evaluation is a real decision, so each case leaves an audit record on that server; use a test token and a test run, not a production agent's token. The unexercised list still comes from the test file's local `policies` file, which may differ from what the server has loaded.

The admin dry-run arm:

```sh
attenuo --server https://attenuo.internal --admin-token-file /run/secrets/attenuo-admin \
  policy test --via admin-evaluate policy_test.yaml
```

Each case is sent with the chain it describes, and with its `session`, `approval`, `usage` and `budget` as the run's state (a case without them is an untainted run with no usage; without `budget` the server reads the run limits' counters, which for a case's chain are empty). The server checks the chain's shape and its own `max_depth`, not that it issued the chain, runs the capability stage and Cedar, and answers without a lease check, a charge or an audit record. A case's `budget` is sent as written: when the chain carries limits that match the call, the server turns the figures into counters and runs its own limit check, so a spent limit is `budget_exhausted` as on a live call; when it carries none, Cedar sees the figures as given, as offline. Nothing is skipped. The chain is stamped at the current time and the server evaluates at its own clock, so `now` is not sent (a `note:` says so); `user.authenticated_at_unix` keeps its distance from the file's `now`. A case the server refuses (a chain deeper than its `max_depth`, say) fails with the server's reason; a wrong admin token stops the file. The file's `catalog`, `unknown_tools` and `--schema-file` do not apply, as with `authzen`.

#### While editing

`attenuo policy test --watch policy_test.yaml` runs the suite, then runs it again every time you save the test file, its policy file, its catalog or server config, or the base schema file. It polls every 250 ms and waits until the files have been quiet for 200 ms, so an editor that writes in several steps causes one run. Each run clears the screen first. Stop it with Ctrl-C.

The same runner is available as a library, `attenuo_policy::testing`, for tests written in Rust.

### Linting

```sh
attenuo policy lint policy.cedar --config server.toml [--schema] [--json]
```

Parses the file, flags bare (not server-scoped) actions, warns on `User::"<sub>"` when `--config` trusts more than one issuer, except in a policy statement that reads the issuer ([why](#users-with-the-same-sub-at-two-issuers)), and validates it against the schema generated from the catalog in `--config`, printing each problem as `file:line:col: error[stage]: message`. Exit `0` clean, `2` errors. `--schema` also prints the schema it validated against, which is the quickest way to see which actions and argument names are declared. Without `--config` the tools are declared from the policy's own `<server>/<tool>` action names, so a correct policy passes; `context.input` and the user attributes are not declared, so "impossible policy" warnings are dropped for policies that read them, and a `note:` says that `resource.readonly`, `resource.sensitive` and input types were not checked, and bare or malformed action names are listed as not declared. The last line names the policy whose [cost](#what-a-call-may-cost) grows fastest with an argument. Pass `--config` for the full check of the policy. It does not run the server's start-up checks on the configuration, so a configuration that passes can still refuse to start ([CLI reference](../reference/cli.md#policy-lint-policy)).

### In CI

Run the tests and lint on every change to policies. A GitHub Actions job:

```yaml
name: policy
on:
  pull_request:
    paths: ["policy/**", "config/**"]
jobs:
  policy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
      - name: Install the attenuo CLI
        run: cargo install --locked --git https://github.com/attenuo-dev/attenuo attenuo-cli
      - name: Lint
        run: attenuo policy lint policy/policy.cedar --config config/server.toml
      - name: Test
        run: attenuo policy test policy/policy_test.yaml
```

Pin the install to a tag or `--rev` once releases exist, so a CLI change cannot break your pipeline. Because the exit status distinguishes failing cases (`2`) from a broken setup (`1`), you can treat them differently if you want.

### What to test

- One allow case and one deny case per `permit`, including the near miss: `alice/public-docs` allowed, `alice/publicity` and `bob/public-docs` denied.
- Every `forbid`, with the exact policy id: `policy_ids: [forbid_sensitive_without_mfa]`.
- The missing-argument case. A call with no `repo` must be denied, not an error.
- A capability denial, to prove the chain is narrower than the policy.
- The boundary of numeric limits (`depth > 3`: three agents pass, four do not).

[`config/policies/default_test.yaml`](https://github.com/attenuo-dev/attenuo/blob/main/config/policies/default_test.yaml) does each of these for the starter policy set, `default.cedar`.

A `forbid` that never appears in a passing test is a `forbid` you have not shown works. The unexercised list at the end of every run names the ones no case reached at all.
