# Security review, pass 25

- Date: 2026-12-09
- Branch: `feat/tenant-limit-overrides` (base: `d65fbdcc` on main)
- Related: [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 8, [multi-tenancy plan](../design/multi-tenancy-plan.md#pr-11-per-tenant-limits-and-fair-shares), [config reference](../reference/config.md#tenancyoverridestenant), [threat model](../spec/threat-model.md)

## Scope and method

Two limits of the tenants, and nothing else: the per-tenant overrides of the platform config (`[tenancy.overrides.<tenant>]`, `crates/attenuo-server/src/config/tenancy.rs`, and where a tenant's load reads them, `tenancy/spec.rs` and `tenancy/mod.rs`), and each tenant's share of `[proxy] max_sessions` (`crates/attenuo-proxy/src/session.rs`, `crates/attenuo-server/src/session_shares.rs`, the proxy builds in `lib.rs` and `tenancy/proxy.rs`, and `AppState::serve_tenant_shares`). Tenancy cannot be turned on yet, so no running server reaches any of it; with `[tenancy]` absent the proxy is built exactly as before.

The questions asked:

1. Can a tenant raise its own limits, through its files, the environment or a reload?
2. Does the config refuse nonsense: a zero, a value above the platform's bound, an override for a tenant that does not exist, shares that cannot all be held at once?
3. Can one tenant take every session, or so many that another tenant cannot open its own share, or the default tenant none?
4. Can a count of places be left held, given back twice, or go below zero: on a removed or expired session, a refusal, a dropped proxy, a rebuilt tenant, a panic, a poisoned lock?
5. When a share gets smaller, are live sessions kept, and is the new share held for new ones?

Each rule got a test, and each was checked by breaking it in the smallest way and seeing a named test fail (table below). Six findings, numbered SR-190 to SR-195. Three are fixed on this branch; three are accepted.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 1 | 1 (SR-190) | 0 | 0 |
| Info | 5 | 2 (SR-191, SR-192) | 0 | 3 (SR-193 to SR-195) |
| **Total** | **6** | **3** | **0** | **3** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-190 | Low | `tenancy::proxy::mount` | Every tenant's proxy had the whole `[proxy] max_sessions` | Fixed: a share per tenant, inside a total for all tenants, inside the whole |
| SR-191 | Info | `[tenancy]` | A per-tenant cap could not be set by the platform; an override that named no tenant would have done nothing | Fixed: `[tenancy.overrides.<tenant>]`, checked at start |
| SR-192 | Info | `TenantCaps::in_force` | Default shares ignored the shares set by hand, so the two could add up to more than the tenants' total | Fixed: a default share is also at most an even part of what the shares set by hand leave |
| SR-193 | Info | `session_shares` | A rebuilt tenant's old proxy holds its sessions' places until it is dropped | Accepted |
| SR-194 | Info | `[tenancy.overrides]` | Overrides are read at start only | Accepted |
| SR-195 | Info | `[tenancy.overrides]` | `max_live_leases` and `max_pending_approvals` overrides have no upper bound | Accepted |

## Findings

### SR-190: each tenant's proxy had the whole of `[proxy] max_sessions` (Low, fixed)

- **What it was.** Each tenant has a proxy of its own, and each proxy's session table was bounded by `[proxy] max_sessions` alone (100000 by default). The tenants could not refuse each other (the tables were apart), but the server's session tables together could hold the number of tenants times `max_sessions`, so memory grew with the tenants and nothing held one tenant to a part of it.
- **Fix.** With tenancy on every binding takes a place in pools (`attenuo_proxy::SessionPool`): the tenant's share, inside the tenants' total (`[proxy] max_sessions` less one eighth, at least 1 less), inside the whole (`[proxy] max_sessions`), which the default tenant's proxy counts in too. A place is taken in every pool of the chain or in none, and a refusal is the answer of a full table, `503 session_registry_full`, with the upstream's new session ended there, as before. The share is `[tenancy] max_sessions`, an override, or by default an even part of the total. So one tenant at its share is refused alone, the tenants together leave the reserve to the default tenant, and the whole holds for all.
- **Places.** Each binding keeps its place as a guard (`SessionPlace`) in its registry entry, so removing the entry, its expiry (swept by a later bind or found by a check), dropping the proxy and unwinding a panic each give the place back, in every pool, exactly once. A count is changed only under its pool's lock and is never lowered below zero. A refused bind holds nothing in any pool. The registry's own lock goes on after a panic, as before.
- **A share that changes.** The share is kept by the tenant's name (`SessionShares`), so the old and the new proxy of a rebuilt tenant count in one share: a tenant cannot get a second share by having its state rebuilt. A changed share is set in place: a smaller one ends no live session, and refuses new ones until the tenant holds fewer than it.
- **Tests.** `session::tests::registries_in_pools_are_refused_alone_at_their_share`, `a_lower_most_keeps_live_bindings_and_admits_none_above_it`, `places_are_given_back_however_a_binding_ends` (remove, expiry by check and by sweep, drop, panic, poisoned lock), `pools_hold_under_concurrent_binds` (16 threads); `session_shares::tests`; and through the server, `a_tenant_at_its_session_share_leaves_others_their_sessions` (alpha at its share of 3 is refused; beta then opens all 4 of its own; the default tenant opens 5 beside them; alpha's open sessions go on), `a_lowered_session_share_keeps_live_sessions_and_admits_none_above_it` (a tenant added by a reload lowers alpha's share from 4 to 3: its 4 sessions go on, a new one is refused until it holds 2), `a_rebuilt_tenants_old_sessions_give_their_places_back` and `with_tenancy_absent_the_session_limit_is_unchanged`.

### SR-191: no per-tenant caps in the platform config (Info, fixed)

- **What it was.** ADR-0039 section 8 says the platform may lower or raise each cap per tenant. Only `[tenancy]`, for all tenants, and a tenant's own `[limits]`, to lower, existed.
- **Fix.** `[tenancy.overrides.<tenant>]` takes the cap keys of `[tenancy]` and `max_sessions`. The start refuses, with a message that names the tenant and the key: a name that is not a tenant's (`default` and `platform` included), an override for which `[tenancy] directory` has no directory (a misspelt name would otherwise leave the tenant at the `[tenancy]` caps without a word), a 0, a value above the bound of the `[tenancy]` key, and overrides whose shares of one pool add up to more than the tenants' total. A tenant's load starts from its override, and its own `[limits]` may only lower it.
- **Where they can be set.** Only in the platform's file. A `tenant.toml` with `[tenancy]` (its overrides included) or `[proxy]` is refused as platform-only; a tenant's `[limits]` above its override is refused; no `[tenancy]` key, the overrides included, can be set from an `ATTENUO__` variable.
- **Tests.** `config::tenancy::tests::nonsense_overrides_are_refused_naming_the_key` (21 cases), `an_override_raises_or_lowers_one_tenants_caps`, `an_override_for_an_unknown_tenant_is_refused`, `the_session_share_stays_within_the_proxys_sessions`; `registry_tests::a_tenant_cannot_raise_its_own_limits_or_set_its_override`; `config::overrides::tests::tenancy_keys_are_refused_even_when_the_file_has_the_section` (three new variables).

### SR-192: default shares beside shares set by hand (Info, fixed)

- **What it was.** A default share was the tenants' total divided by the number of tenants served, whatever shares other tenants had set by hand. With an override of most of a pool for one tenant, the default shares of the others plus the override added up to more than the total, so a tenant at its default share could be refused below it.
- **Fix.** `TenantCaps::in_force_among`: a default share is the smaller of the even part of the total and an even part of what the shares set by hand leave of it (at least 1). With no share set by hand it is the even part, as before, so nothing changes for a server without overrides. With overrides that pass the start's check, every tenant can hold its whole share at once. Shares set by hand in `[tenancy]` for every tenant, or in a tenant's `[limits]`, can still add up to more; the server logs it and `tenant_shares_oversubscribed` shows it, now for the session pool too.
- **Tests.** `default_shares_fit_in_what_the_shares_set_by_hand_leave`; the server test above checks the default share of the third tenant beside two overrides.

### SR-193: a rebuilt tenant's old sessions hold their places until the old proxy goes (Info, accepted)

When a tenant's state is rebuilt, its old proxy serves no new request, but its session table lives until the last holder of the old state lets go: at once without an open stream, at most `[proxy] stream_recheck_seconds` later with one. Its sessions keep their places in the tenant's share meanwhile, so the new state can open fewer for that time. Only the rebuilt tenant is affected, and never past its own share; dropping the old sessions at the rebuild would need the proxy to reach into another proxy's table. Test: `a_rebuilt_tenants_old_sessions_give_their_places_back`.

### SR-194: overrides are read at start only (Info, accepted)

The platform config is read at start; no reload reads it again. An override changes with a restart. A tenant removed from the directory after the start keeps its override unused, and the next start refuses the override until it is removed, as it refuses any override for a tenant with no directory.

### SR-195: no upper bound on the quota overrides (Info, accepted)

`max_live_leases` and `max_pending_approvals` have no platform bound in `[tenancy]` either (unset means no quota), so an override of them is checked to be at least 1 only. A tenant's own `[limits]` still only lowers them.

## Mutations

Each rule was broken in the smallest way, a named test failed, and the change was undone.

| Rule broken | Test that failed |
|---|---|
| A tenant's proxy built with no session pool | `a_tenant_at_its_session_share_leaves_others_their_sessions` |
| A place taken in the tenant's pool only, not in the parents | `session::tests::registries_in_pools_are_refused_alone_at_their_share` |
| A refused take keeps the places it took in the pools before | `session::tests::registries_in_pools_are_refused_alone_at_their_share` |
| A binding gives its place back at once instead of keeping it | `session::tests::places_are_given_back_however_a_binding_ends` |
| A changed share not set in place | `a_lowered_session_share_keeps_live_sessions_and_admits_none_above_it` |
| The share of an unserved tenant dropped while a proxy holds it | `session_shares::tests::a_share_lives_while_a_proxy_holds_it_or_its_tenant_is_served` |
| A new share for each proxy instead of one per tenant name | `a_rebuilt_tenants_old_sessions_give_their_places_back` |
| No check that the overrides of one pool fit in the tenants' total | `nonsense_overrides_are_refused_naming_the_key` |
| No upper bound on an override share | `nonsense_overrides_are_refused_naming_the_key` |
| No check that an override names a tenant directory | `an_override_for_an_unknown_tenant_is_refused` |
| A tenant's load ignores its override | `a_tenant_cannot_raise_its_own_limits_or_set_its_override` |
| A tenant's `[limits] max_sessions` may raise its share | `a_tenant_cannot_raise_its_own_limits_or_set_its_override` |
| The default tenant's proxy given a pool with tenancy off | `with_tenancy_absent_the_session_limit_is_unchanged` |
| Default shares ignore what the shares set by hand leave | `default_shares_fit_in_what_the_shares_set_by_hand_leave` |
| The default tenant's proxy not counted in the whole | `a_tenant_at_its_session_share_leaves_others_their_sessions` |

## Not changed

- No schema change, no new HTTP error code, no new route. The refusal of a session past a share is the existing `503 session_registry_full`.
- With `[tenancy]` absent the default tenant's proxy has no pool and every record, route, metric and limit is as before (`with_tenancy_absent_the_session_limit_is_unchanged`, and the existing tenancy-off tests).
- `max_sessions_per_principal` applies inside each tenant's proxy, as before.
